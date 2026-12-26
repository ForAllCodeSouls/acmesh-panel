package main

// extras_sec.go — E 组（37-44：安全与权限）与 F 组（45-50：体验与工程）。
// 全部为可选增强，默认关闭；TOTP 密钥、二次验密票据与审计链均不回显敏感值。

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

// ---------- 41：高危操作二次验密票据 ----------

func (s *Server) checkReauth(w http.ResponseWriter, r *http.Request, action string) bool {
	if !s.store.ExtrasSnapshot().ReauthSensitive {
		return true
	}
	ticket := strings.TrimSpace(r.Header.Get("X-Reauth-Ticket"))
	if ticket == "" {
		writeErr(w, http.StatusForbidden, "「"+action+"」需要重新验证密码，请先完成二次确认")
		return false
	}
	s.reauthMu.Lock()
	defer s.reauthMu.Unlock()
	t, ok := s.reauth[ticket]
	if !ok || time.Now().After(t.ExpiresAt) || t.User != extraSessionUser(r) || t.IP != extraClientIP(r) {
		writeErr(w, http.StatusForbidden, "二次确认票据无效或已过期，请重新验证密码")
		return false
	}
	delete(s.reauth, ticket) // 一次性票据
	return true
}

func (s *Server) handleExtraReauthSettings(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := readJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	_ = s.store.UpdateExtras(func(e *ExtrasConfig) { e.ReauthSensitive = req.Enabled })
	s.store.ExtraAudit(extraSessionUser(r), extraClientIP(r), "reauth_settings", fmt.Sprintf("%t", req.Enabled))
	writeJSON(w, http.StatusOK, map[string]any{"enabled": req.Enabled})
}

func (s *Server) handleExtraAuditChainEnable(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := readJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	_ = s.store.UpdateExtras(func(e *ExtrasConfig) { e.AuditChain = req.Enabled })
	s.store.ExtraAudit(extraSessionUser(r), extraClientIP(r), "audit_chain", fmt.Sprintf("%t", req.Enabled))
	writeJSON(w, http.StatusOK, map[string]any{"enabled": req.Enabled,
		"note": "开启后新写入的审计记录会生成链式摘要；历史记录不追溯补链。"})
}

func (s *Server) handleExtraReauth(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Password string `json:"password"`
	}
	if err := readJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if !s.store.CheckPassword(req.Password) {
		s.store.ExtraAudit(extraSessionUser(r), extraClientIP(r), "reauth_fail", "")
		writeErr(w, http.StatusUnauthorized, "密码不正确")
		return
	}
	ticket := randToken(24)
	s.reauthMu.Lock()
	if s.reauth == nil {
		s.reauth = map[string]extraReauthTicket{}
	}
	s.reauth[ticket] = extraReauthTicket{
		User: extraSessionUser(r), IP: extraClientIP(r), ExpiresAt: time.Now().Add(5 * time.Minute),
	}
	s.reauthMu.Unlock()
	s.store.ExtraAudit(extraSessionUser(r), extraClientIP(r), "reauth_ok", "")
	writeJSON(w, http.StatusOK, map[string]any{"ticket": ticket, "expires_in": 300})
}

// ---------- 37：可选 TOTP 双因素 ----------

var totpAlphabet = base32.StdEncoding.WithPadding(base32.NoPadding)

func extraTOTPCode(secret string, t time.Time) string {
	raw, err := totpAlphabet.DecodeString(strings.ToUpper(strings.TrimSpace(secret)))
	if err != nil || len(raw) < 10 {
		return ""
	}
	counter := uint64(t.Unix() / 30)
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)
	mac := hmac.New(sha1.New, raw)
	_, _ = mac.Write(buf[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	code := (uint32(sum[off]&0x7f) << 24) | (uint32(sum[off+1]) << 16) | (uint32(sum[off+2]) << 8) | uint32(sum[off+3])
	return fmt.Sprintf("%06d", code%1000000)
}

func extraTOTPValid(secret, code string, now time.Time) bool {
	code = strings.TrimSpace(code)
	if len(code) != 6 {
		return false
	}
	for _, delta := range []int64{-1, 0, 1} {
		want := extraTOTPCode(secret, now.Add(time.Duration(delta*30)*time.Second))
		if want != "" && constantTimeEq(want, code) {
			return true
		}
	}
	return false
}

func (s *Server) handleExtraTOTPStatus(w http.ResponseWriter, r *http.Request) {
	e := s.store.ExtrasSnapshot().TOTP
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled": e.Enabled, "pending": e.SecretEnc != "" && !e.Enabled,
		"issuer": e.Issuer,
		"hint":   "开启后在登录密码之外还需输入 6 位动态验证码；密钥加密保存，绑定后不再显示。",
	})
}

func (s *Server) handleExtraTOTPSetup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action   string `json:"action"` // setup | disable
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if err := readJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if !s.store.CheckPassword(req.Password) {
		writeErr(w, http.StatusUnauthorized, "密码不正确")
		return
	}
	if req.Action == "disable" {
		if !extraTOTPValidFromStore(s.store, req.Code) {
			writeErr(w, http.StatusBadRequest, "动态验证码不正确")
			return
		}
		_ = s.store.UpdateExtras(func(x *ExtrasConfig) { x.TOTP = TOTPConfig{} })
		s.store.ExtraAudit(extraSessionUser(r), extraClientIP(r), "totp_disable", "")
		writeJSON(w, http.StatusOK, map[string]any{"enabled": false})
		return
	}
	key := make([]byte, 20)
	if _, err := rand.Read(key); err != nil {
		writeErr(w, http.StatusInternalServerError, "生成密钥失败")
		return
	}
	secret := totpAlphabet.EncodeToString(key)
	enc, err := s.store.SealForRetry([]byte(secret), "totp:"+s.store.Username())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "加密保存失败")
		return
	}
	issuer := "acmesh-panel"
	uri := fmt.Sprintf("otpauth://totp/%s:%s?secret=%s&issuer=%s&algorithm=SHA1&digits=6&period=30",
		issuer, s.store.Username(), secret, issuer)
	_ = s.store.UpdateExtras(func(x *ExtrasConfig) {
		x.TOTP = TOTPConfig{Enabled: false, SecretEnc: enc, Issuer: issuer}
	})
	s.store.ExtraAudit(extraSessionUser(r), extraClientIP(r), "totp_setup", "")
	// 明文 secret 只在这一次绑定响应里出现；此后永不下发。
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled": false, "pending": true, "secret": secret, "otpauth_uri": uri,
		"hint": "在验证器中添加后，输入 6 位验证码完成绑定。请妥善保存恢复方式，密钥不会再次显示。",
	})
}

func extraTOTPValidFromStore(store *Store, code string) bool {
	// SecretEnc 在 ExtrasSnapshot 中被清空，这里直接读取加密值。
	store.mu.RLock()
	enc := store.state.Extras.TOTP.SecretEnc
	store.mu.RUnlock()
	if enc == "" {
		return false
	}
	plain, err := store.OpenForRetry(enc, "totp:"+store.Username())
	if err != nil {
		return false
	}
	return extraTOTPValid(string(plain), code, time.Now())
}

func (s *Server) handleExtraTOTPVerify(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code string `json:"code"`
	}
	if err := readJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	s.store.mu.RLock()
	enc := s.store.state.Extras.TOTP.SecretEnc
	s.store.mu.RUnlock()
	if enc == "" || !extraTOTPValidFromStore(s.store, req.Code) {
		writeErr(w, http.StatusBadRequest, "验证码无效，请检查设备时间是否同步")
		return
	}
	_ = s.store.UpdateExtras(func(x *ExtrasConfig) { x.TOTP.Enabled = true })
	s.store.ExtraAudit(extraSessionUser(r), extraClientIP(r), "totp_enable", "")
	writeJSON(w, http.StatusOK, map[string]any{"enabled": true})
}

// ---------- 38：异常登录告警 ----------

func (s *Server) handleExtraLoginAlertGet(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"enabled": s.store.ExtrasSnapshot().LoginAlert})
}

func (s *Server) handleExtraLoginAlertSet(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := readJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	_ = s.store.UpdateExtras(func(e *ExtrasConfig) { e.LoginAlert = req.Enabled })
	s.store.ExtraAudit(extraSessionUser(r), extraClientIP(r), "login_alert", fmt.Sprintf("%t", req.Enabled))
	writeJSON(w, http.StatusOK, map[string]any{"enabled": req.Enabled})
}

// extraCheckNewLogin 在登录成功后调用：新 IP 登录发安全告警。
func (s *Server) extraCheckNewLogin(user, ip string) {
	if !s.store.ExtrasSnapshot().LoginAlert || s.notify == nil {
		return
	}
	rows, _ := s.store.AuditQuery(AuditFilter{Action: "login_ok", Limit: 100})
	known := map[string]bool{}
	for _, row := range rows {
		if a, _ := row["ip"].(string); a != "" && a != ip {
			known[a] = true
		}
	}
	if len(known) > 0 {
		go s.notify.Send("security_alert", "🔔 新 IP 登录面板",
			fmt.Sprintf("账号 %s 从新来源 %s 登录成功；如非本人操作，请立即修改密码并下线所有会话。", user, ip))
	}
}

// ---------- 39：只读 Token 有效期与休眠提醒 ----------

func extraTokenExpired(store *Store, id string) bool {
	store.mu.RLock()
	raw := store.state.Extras.TokenExpiry[id]
	store.mu.RUnlock()
	if raw == "" {
		return false
	}
	t, err := time.Parse(time.RFC3339, raw)
	return err == nil && time.Now().After(t)
}

func (s *Server) handleExtraTokenTTLGet(w http.ResponseWriter, r *http.Request) {
	e := s.store.ExtrasSnapshot()
	dormant := []string{}
	for _, t := range s.store.Snapshot().APITokens {
		if t.Enabled && !t.LastUsed.IsZero() && time.Since(t.LastUsed) > 30*24*time.Hour {
			dormant = append(dormant, t.Name)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ttl_days": e.TokenTTLDays, "expiry": e.TokenExpiry, "dormant_tokens": dormant,
		"tokens": s.store.TokenAuthViews(),
		"note":   "过期 Token 立即失效；超过 30 天未使用的启用 Token 会在此提示，便于及时吊销。",
	})
}

func (s *Server) handleExtraTokenTTLSet(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TTLDays int `json:"ttl_days"`
	}
	if err := readJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	req.TTLDays = clampExtra(req.TTLDays, 0, 365)
	// 先在锁外取令牌快照：UpdateExtras 内部持有写锁，回调里再调 Snapshot() 会自死锁。
	tokens := append([]APIToken(nil), s.store.Snapshot().APITokens...)
	_ = s.store.UpdateExtras(func(e *ExtrasConfig) {
		e.TokenTTLDays = req.TTLDays
		for _, t := range tokens {
			if req.TTLDays == 0 {
				delete(e.TokenExpiry, t.ID)
			} else {
				e.TokenExpiry[t.ID] = t.Created.AddDate(0, 0, req.TTLDays).Format(time.RFC3339)
			}
		}
	})
	s.store.ExtraAudit(extraSessionUser(r), extraClientIP(r), "token_ttl", fmt.Sprintf("%d", req.TTLDays))
	writeJSON(w, http.StatusOK, map[string]any{"ttl_days": req.TTLDays})
}

// ---------- 40：IP 白名单批量导入与命中测试 ----------

func (s *Server) handleExtraIPBulk(w http.ResponseWriter, r *http.Request) {
	var req struct {
		CIDRs []string `json:"cidrs"`
		Test  string   `json:"test"` // 非空时仅做批量命中测试，不改动白名单
	}
	if err := readJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if req.Test != "" {
		st := s.store.Snapshot()
		writeJSON(w, http.StatusOK, map[string]any{
			"ip": req.Test, "allowed": ipAllowed(req.Test, st.IPAllowlist, st.AllowLocalBypass),
			"count": len(st.IPAllowlist),
		})
		return
	}
	if len(req.CIDRs) > 200 {
		writeErr(w, http.StatusBadRequest, "单次最多 200 条")
		return
	}
	clean := []string{}
	seen := map[string]bool{}
	for _, raw := range req.CIDRs {
		v := strings.TrimSpace(raw)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		clean = append(clean, v)
	}
	if _, err := parseCIDRList(clean); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	st := s.store.Snapshot()
	merged := append(append([]string{}, st.IPAllowlist...), clean...)
	if len(merged) > 200 {
		writeErr(w, http.StatusBadRequest, "合并后超过 200 条上限")
		return
	}
	if err := s.store.SetIPAllowlist(merged); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.store.ExtraAudit(extraSessionUser(r), extraClientIP(r), "ip_bulk", fmt.Sprintf("added=%d", len(clean)))
	writeJSON(w, http.StatusOK, map[string]any{"added": len(clean), "total": len(merged)})
}

// ---------- 42：会话设备识别 ----------

func extraDeviceInfo(ua string) string {
	if ua == "" {
		return "未知设备"
	}
	browser := "浏览器"
	switch {
	case strings.Contains(ua, "Edg/"):
		browser = "Edge"
	case strings.Contains(ua, "Chrome/") && !strings.Contains(ua, "Chromium/"):
		browser = "Chrome"
	case strings.Contains(ua, "Firefox/"):
		browser = "Firefox"
	case strings.Contains(ua, "Safari/") && !strings.Contains(ua, "Chrome/"):
		browser = "Safari"
	case strings.Contains(ua, "curl/") || strings.Contains(ua, "Go-http-client"):
		browser = "命令行"
	}
	osName := "系统未知"
	switch {
	case strings.Contains(ua, "Android"):
		osName = "Android"
	case strings.Contains(ua, "iPhone") || strings.Contains(ua, "iPad"):
		osName = "iOS"
	case strings.Contains(ua, "Windows"):
		osName = "Windows"
	case strings.Contains(ua, "Mac OS X") || strings.Contains(ua, "Macintosh"):
		osName = "macOS"
	case strings.Contains(ua, "Linux"):
		osName = "Linux"
	}
	return browser + " · " + osName
}

func (s *Server) handleExtraSessionDevices(w http.ResponseWriter, r *http.Request) {
	curID := ""
	if c, err := r.Cookie(sessionCookie); err == nil {
		curID = c.Value
	}
	rows := []map[string]any{}
	for _, v := range s.sess.List() {
		rows = append(rows, map[string]any{
			"id": v.ID, "user": v.User, "ip": v.IP, "device": extraDeviceInfo(v.UA),
			"current": v.ID == curID, "created": v.Created, "last_seen": v.LastSeen,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"sessions": rows})
}

// ---------- 43：安全基线自检 ----------

func (s *Server) handleExtraSecurityBaseline(w http.ResponseWriter, r *http.Request) {
	e := s.store.ExtrasSnapshot()
	st := s.store.Snapshot()
	type check struct {
		Key    string `json:"key"`
		Title  string `json:"title"`
		OK     bool   `json:"ok"`
		Advice string `json:"advice"`
	}
	checks := []check{
		{"password", "已设置强密码", s.store.HasPassword() && st.CredSource != "generated", "在设置页修改为 12 位以上含大小写与数字的密码"},
		{"https", "已启用仅 HTTPS 访问", st.ForceHTTPS, "确认反代传递 X-Forwarded-Proto: https 后开启仅 HTTPS 访问"},
		{"ip_allowlist", "已配置访问来源白名单", len(st.IPAllowlist) > 0, "在安全中心添加管理机公网 IP 的 CIDR"},
		{"reauth", "高危操作二次验密已开启", e.ReauthSensitive, "在增强中心开启高危操作二次验密"},
		{"audit_chain", "审计链式哈希已开启", e.AuditChain, "开启审计链式哈希以校验日志完整性"},
		{"token_ttl", "只读 Token 已设置有效期", e.TokenTTLDays > 0, "为只读 Token 设置 30～90 天有效期"},
		{"totp", "双因素认证已开启", e.TOTP.Enabled, "绑定验证器 App 开启 TOTP"},
		{"secret_key", "密钥文件权限收紧", extraSecretKeySafe(filepath.Join(s.cfg.DataDir, "secret.key")), "确认 secret.key 仅属主可读（0600）"},
	}
	passed := 0
	for _, c := range checks {
		if c.OK {
			passed++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"score": passed * 100 / len(checks), "passed": passed, "total": len(checks), "checks": checks,
		"note": "基线检查为本地配置核查，不构成安全认证或法律意见。",
	})
}

func extraSecretKeySafe(path string) bool {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		return false
	}
	if runtime.GOOS == "windows" {
		return true // Windows 下 POSIX 权限位不可靠，跳过位判断
	}
	return info.Mode().Perm()&0o077 == 0
}

// ---------- 44：审计链式哈希 ----------

func extraAuditChainHash(prev, ts, user, ip, action, detail string) string {
	sum := sha256.Sum256([]byte(prev + "|" + ts + "|" + user + "|" + ip + "|" + action + "|" + detail))
	return hex.EncodeToString(sum[:])
}

func (s *Server) handleExtraAuditChain(w http.ResponseWriter, r *http.Request) {
	rows, err := s.store.DB().Query(`SELECT id, ts, prev_hash, hash FROM audit_chain ORDER BY id DESC LIMIT 30`)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"entries": []map[string]any{}, "enabled": false})
		return
	}
	defer rows.Close()
	entries := []map[string]any{}
	for rows.Next() {
		var id int64
		var ts, prev, hash string
		if rows.Scan(&id, &ts, &prev, &hash) == nil {
			entries = append(entries, map[string]any{"id": id, "ts": ts, "prev_hash": prev, "hash": hash})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"entries": entries, "enabled": s.store.ExtrasSnapshot().AuditChain,
	})
}

func (s *Server) handleExtraAuditChainVerify(w http.ResponseWriter, r *http.Request) {
	rows, err := s.store.DB().Query(`SELECT id, ts, user, ip, action, detail, prev_hash, hash FROM audit_chain ORDER BY id ASC`)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取审计链失败")
		return
	}
	defer rows.Close()
	prev := strings.Repeat("0", 64)
	checked := 0
	brokenAt := int64(0)
	for rows.Next() {
		var id int64
		var ts, user, ip, action, detail, prevHash, hash string
		if rows.Scan(&id, &ts, &user, &ip, &action, &detail, &prevHash, &hash) != nil {
			continue
		}
		checked++
		want := extraAuditChainHash(prev, ts, user, ip, action, detail)
		if prevHash != prev || want != hash {
			brokenAt = id
			break
		}
		prev = hash
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": brokenAt == 0, "checked": checked, "broken_at": brokenAt,
	})
}

// ---------- 45：全局命令面板索引 ----------

func (s *Server) handleExtraCommands(w http.ResponseWriter, r *http.Request) {
	certs, _ := s.certs.Scan()
	items := []map[string]any{}
	views := [][2]string{
		{"certs", "证书"}, {"jobs", "任务"}, {"notify", "通知"}, {"creds", "DNS 凭证"},
		{"sync", "证书同步"}, {"lifecycle", "生命周期"}, {"ops", "运维中心"},
		{"security", "安全中心"}, {"settings", "设置"}, {"extras", "增强中心"},
	}
	for _, v := range views {
		items = append(items, map[string]any{"kind": "page", "title": v[1], "target": v[0], "hint": "跳转页面"})
	}
	for _, ci := range certs {
		items = append(items, map[string]any{"kind": "cert", "title": ci.Domain, "target": ci.Name, "hint": "查看证书"})
	}
	items = append(items,
		map[string]any{"kind": "action", "title": "刷新当前页", "target": "refresh", "hint": "快捷键 R"},
		map[string]any{"kind": "action", "title": "签发证书", "target": "issue", "hint": "打开签发抽屉"},
	)
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

// ---------- 46：表格列显隐与排序偏好 ----------

func (s *Server) handleExtraColumnsGet(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"columns": s.store.ExtrasSnapshot().Columns})
}

func (s *Server) handleExtraColumnsSet(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Table   string   `json:"table"`
		Columns []string `json:"columns"`
	}
	if err := readJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if req.Table == "" || len(req.Table) > 32 || len(req.Columns) > 40 {
		writeErr(w, http.StatusBadRequest, "参数错误")
		return
	}
	clean := []string{}
	for _, c := range req.Columns {
		if c != "" && len(c) <= 40 && !containsExtra(clean, c) {
			clean = append(clean, c)
		}
	}
	_ = s.store.UpdateExtras(func(e *ExtrasConfig) { e.Columns[req.Table] = clean })
	writeJSON(w, http.StatusOK, map[string]any{"table": req.Table, "columns": clean})
}

// ---------- 48：脱敏环境快照 ----------

func (s *Server) handleExtraEnvSnapshot(w http.ResponseWriter, r *http.Request) {
	st := s.store.Snapshot()
	certs, _ := s.certs.Scan()
	writeJSON(w, http.StatusOK, map[string]any{
		"app_version": appVersion, "go_version": runtime.Version(),
		"default_ca": s.effectiveCA(), "ca_locked": env("ACME_PANEL_CA", "") != "",
		"cert_count": len(certs), "sync_dirs": len(s.cfg.SyncDirs),
		"sync_rules": len(st.SyncRules), "remote_hosts": len(st.RemoteHosts),
		"dns_credentials": len(st.Providers), "eab_credentials": len(st.EABCreds),
		"notifiers": len(st.Notifiers), "api_tokens": len(st.APITokens),
		"locale": st.Locale, "force_https": st.ForceHTTPS,
		"generated_at": time.Now().Format(time.RFC3339),
		"note":         "仅包含配置数量与版本信息，不含任何域名明细、私钥或凭证。",
	})
}

// ---------- 49：漂移修复建议单（只读，需人工确认） ----------

func (s *Server) handleExtraDriftFix(w http.ResponseWriter, r *http.Request) {
	items := s.collectDrift()
	bad, _ := driftBadKeys(items)
	out := []map[string]any{}
	for _, it := range items {
		if !containsExtra(bad, it.Key()) {
			continue
		}
		out = append(out, map[string]any{
			"key": it.Key(), "kind": it.Kind, "name": it.Name,
			"status": it.Status, "detail": it.Detail,
			"suggestion": extraDriftSuggestion(it),
		})
	}
	sort.Slice(out, func(i, j int) bool { return fmt.Sprint(out[i]["key"]) < fmt.Sprint(out[j]["key"]) })
	writeJSON(w, http.StatusOK, map[string]any{
		"items": out, "note": "仅输出差异与建议命令文本，不会自动修改配置或 acme.sh 目录。",
	})
}

func extraDriftItemKey(it driftItem) string {
	if it.Name != "" {
		return it.Kind + ":" + it.Name
	}
	return it.Kind
}

func (it driftItem) Key() string { return extraDriftItemKey(it) }

func extraDriftSuggestion(it driftItem) string {
	switch it.Kind {
	case "account_email", "eab_ca":
		return "核对 acme.sh 账户邮箱或 EAB 归属 CA；可在增强中心批量更新 ACME 账户邮箱。"
	case "sync_file":
		return "按审计记录核对同步规则与本地证书，再在证书同步页手工重新同步。"
	case "secret_key":
		return "确认 secret.key 权限为 0600 且属主正确，不要删除该文件（删除将导致加密凭证无法解密）。"
	default:
		return "请先核对配置差异，再按面板对应页面手工恢复；不要直接编辑 SQLite 文件。"
	}
}
