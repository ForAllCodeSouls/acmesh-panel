package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// DriftConfig 控制配置漂移的定时巡检。默认关闭，只读检测、不修改任何文件。
type DriftConfig struct {
	Enabled     bool `json:"enabled"`
	IntervalMin int  `json:"interval_min"` // 巡检间隔（分钟），10-1440
	Notify      bool `json:"notify"`       // 漂移集合变化时发送通知
}

func normalizeDrift(cfg DriftConfig) DriftConfig {
	if cfg.IntervalMin == 0 {
		cfg.IntervalMin = 60
	}
	cfg.IntervalMin = clampInt(cfg.IntervalMin, 10, 1440)
	return cfg
}

type driftItem struct {
	Kind   string `json:"kind"` // sync_file | account_email | eab_ca
	Name   string `json:"name"`
	Status string `json:"status"` // ok | drift | missing | info
	Detail string `json:"detail"`
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// acmeAccountEmail 只读解析 acme.sh account.conf 中的 ACCOUNT_EMAIL（不返回其它凭证）。
func acmeAccountEmail(acmeHome string) string {
	raw, err := os.ReadFile(filepath.Join(acmeHome, "account.conf"))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "ACCOUNT_EMAIL=") {
			continue
		}
		v := strings.TrimPrefix(line, "ACCOUNT_EMAIL=")
		v = strings.Trim(v, `"'`)
		return strings.TrimSpace(v)
	}
	return ""
}

// handleDrift 提供只读配置漂移检测：同步目标文件哈希、acme.sh 账户邮箱、EAB 所属 CA。
// 不修改任何状态，不解密、不回显任何凭证值。
func (s *Server) handleDrift(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"checked_at": time.Now(),
		"items":      s.collectDrift(),
	})
}

func (s *Server) handleDriftSettings(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.store.DriftConfig())
}

func (s *Server) handleDriftSettingsSave(w http.ResponseWriter, r *http.Request) {
	var req DriftConfig
	if err := readJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	cfg := normalizeDrift(req)
	before := s.store.DriftConfig()
	if err := s.store.SetDriftConfig(cfg); err != nil {
		writeErr(w, http.StatusInternalServerError, "保存失败")
		return
	}
	s.recordDiff(r, "drift_settings", "配置漂移巡检", jsonSnapshot(before), jsonSnapshot(cfg))
	writeJSON(w, http.StatusOK, cfg)
}

// collectDrift 执行只读漂移检测。同步目录中的符号链接一律跳过，避免把目录外文件纳入比对。
func (s *Server) collectDrift() []driftItem {
	st := s.store.Snapshot()
	items := []driftItem{}

	// 1. 同步目标文件与源证书内容 SHA-256 比对
	if len(s.cfg.SyncDirs) > 0 {
		all, err := s.certs.Scan()
		if err != nil {
			items = append(items, driftItem{Kind: "sync_file", Name: "证书目录", Status: "info", Detail: "读取本地证书失败: " + err.Error()})
		} else {
			claims := certExactClaims(all)
			checked := 0
			for _, dir := range s.cfg.SyncDirs {
				candidates, e := certCandidates(dir)
				if e != nil {
					items = append(items, driftItem{Kind: "sync_file", Name: dir, Status: "missing", Detail: "目录不可读：" + syncPermHint(dir)})
					continue
				}
				for _, name := range candidates {
					target := filepath.Join(dir, name)
					if info, e := os.Lstat(target); e != nil || info.Mode()&os.ModeSymlink != 0 {
						continue // 跳过符号链接，避免跟随到同步目录之外
					}
					got, e := os.ReadFile(target)
					if e != nil {
						continue
					}
					domain := certFileDomain(name)
					kind := syncFileKind(name)
					for _, ci := range all {
						if !s.sync.matchAnyEnabled(st.SyncRules, ci, name, domain, target, claims) {
							continue
						}
						var want string
						var ok bool
						switch kind {
						case "key":
							want, ok = s.sync.tryKey(ci.Name)
						case "chain", "ca":
							want, ok = s.sync.tryPEM(ci.Name, "chain")
							if !ok {
								want, ok = s.sync.tryPEM(ci.Name, "fullchain")
							}
						default:
							want, ok = s.sync.tryPEM(ci.Name, "fullchain")
						}
						if !ok {
							continue
						}
						checked++
						if sha256Hex([]byte(want)) != sha256Hex(got) {
							items = append(items, driftItem{
								Kind: "sync_file", Name: dir + "/" + name, Status: "drift",
								Detail: "与本地证书 " + ci.Name + " 内容不一致，可能被外部覆盖或尚未同步，可执行立即同步修复",
							})
						}
						break
					}
				}
			}
			if checked == 0 {
				items = append(items, driftItem{Kind: "sync_file", Name: "同步目录", Status: "info", Detail: "暂无可比对的已同步证书文件"})
			}
		}
	}

	// 2. 面板默认 ACME 邮箱与 acme.sh account.conf 比对
	acmeEmail := acmeAccountEmail(s.cfg.AcmeHome)
	if acmeEmail != "" || st.DefaultEmail != "" {
		if strings.EqualFold(acmeEmail, st.DefaultEmail) {
			items = append(items, driftItem{Kind: "account_email", Name: "ACME 账户邮箱", Status: "ok", Detail: "面板与 acme.sh 账户邮箱一致"})
		} else {
			items = append(items, driftItem{Kind: "account_email", Name: "ACME 账户邮箱", Status: "drift",
				Detail: "面板默认邮箱与 acme.sh account.conf 不一致；签发时如未指定邮箱将以 acme.sh 配置为准"})
		}
	}

	// 3. 已保存 EAB 凭证的 CA 使用情况（只读取键名，不解密）
	cas := map[string]bool{s.effectiveCA(): true}
	certs, _ := s.certs.Scan()
	for _, c := range certs {
		if c.CA != "" {
			cas[c.CA] = true
		}
	}
	eabKeys := make([]string, 0, len(st.EABCreds))
	for ca := range st.EABCreds {
		eabKeys = append(eabKeys, ca)
	}
	sort.Strings(eabKeys)
	for _, ca := range eabKeys {
		status := "info"
		detail := "当前默认 CA 与证书列表未使用该 EAB 凭证，签发对应 CA 时可在弹窗选用"
		if cas[ca] {
			status = "ok"
			detail = "对应 CA 正在使用，凭证可随时选用"
		}
		items = append(items, driftItem{Kind: "eab_ca", Name: ca, Status: status, Detail: detail})
	}

	return items
}

// driftLoop 按配置间隔执行只读漂移巡检；仅在漂移集合发生变化时写审计并发通知，
// 避免每分钟刷屏。不持久化巡检时间，重启后立即重新检测。
func (s *Server) driftLoop(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			cfg := s.store.DriftConfig()
			if !cfg.Enabled {
				continue
			}
			s.driftMu.Lock()
			if !s.lastDriftCheck.IsZero() && time.Since(s.lastDriftCheck) < time.Duration(cfg.IntervalMin)*time.Minute {
				s.driftMu.Unlock()
				continue
			}
			s.lastDriftCheck = time.Now()
			s.driftMu.Unlock()

			bad, sig := driftBadKeys(s.collectDrift())
			s.driftMu.Lock()
			changed := sig != s.lastDriftSig
			if changed {
				s.lastDriftSig = sig
			}
			s.driftMu.Unlock()
			if !changed {
				continue
			}
			if len(bad) > 0 {
				detail := "检测到 " + strconv.Itoa(len(bad)) + " 项配置漂移：" + strings.Join(bad, ", ")
				s.store.Audit("system", "127.0.0.1", "drift_detected", detail)
				if cfg.Notify && s.notify != nil {
					go s.notify.Send("drift_detected", "⚠ 检测到配置漂移", detail)
				}
			} else {
				s.store.Audit("system", "127.0.0.1", "drift_resolved", "此前检测到的配置漂移已恢复")
			}
		}
	}
}

// driftBadKeys 提取需要关注的漂移/缺失项并生成稳定签名，供定时巡检去重。
func driftBadKeys(items []driftItem) ([]string, string) {
	bad := []string{}
	for _, it := range items {
		if it.Status == "drift" || it.Status == "missing" {
			bad = append(bad, it.Kind+"|"+it.Name)
		}
	}
	sort.Strings(bad)
	return bad, strings.Join(bad, "\n")
}

// matchAnyEnabled 判断任一启用的同步规则是否命中该文件。
func (e *SyncEngine) matchAnyEnabled(rules []SyncRule, ci CertInfo, filename, domain, fullPath string, claims map[string]string) bool {
	for _, rule := range rules {
		if rule.Enabled && e.match(rule, ci, filename, domain, fullPath, claims) {
			return true
		}
	}
	return false
}
