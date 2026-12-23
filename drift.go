package main

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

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

	writeJSON(w, http.StatusOK, map[string]any{
		"checked_at": time.Now(),
		"items":      items,
	})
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
