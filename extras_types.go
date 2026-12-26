package main

// extras_types.go — v0.1.87 50 项增强能力的配置模型、存储访问与路由注册。
// 设计约束：全部新增配置集中在 State.Extras（单条 JSON in SQLite），
// 记录类数据用独立表；默认值为安全关闭，不改变既有功能行为。

import (
	"net/http"
	"strings"
	"time"
)

// ReloadHook 是部署后 reload 白名单命令钩子。命令必须是预置字面量，禁止 shell 解释。
type ReloadHook struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Command string `json:"command"` // 仅允许白名单内的完整命令与参数
	Args    string `json:"args"`    // 仅允许固定目录参数，不接受任意用户输入
	Enabled bool   `json:"enabled"`
}

// HealthThresholds 是自检阈值配置。
type HealthThresholds struct {
	ExpiryDays int `json:"expiry_days"` // 临期提醒天数，10-180
	DiskPct    int `json:"disk_pct"`    // 磁盘告警百分比，50-99
}

// TOTPConfig 保存已加密的 TOTP 密钥与开启状态。
type TOTPConfig struct {
	Enabled   bool   `json:"enabled"`
	SecretEnc string `json:"secret_enc"` // AES-256-GCM，绝不回显
	Issuer    string `json:"issuer"`
}

// ExtrasConfig 集中承载 50 项增强能力的可持久化配置。
type ExtrasConfig struct {
	// A 组：证书与签发
	CertTags        map[string][]string `json:"cert_tags"`        // 7：证书业务标签
	ChainPreference string              `json:"chain_preference"` // 9：链偏好 default|compatible
	KeyAlgoDefault  string              `json:"key_algo_default"` // 2：默认密钥算法 ec256|rsa2048|rsa3072|rsa4096

	// B 组：DNS 与 ACME 账户
	DNSAutoMatch bool `json:"dns_auto_match"` // 12：按域名后缀自动匹配凭证
	DNSWaitSteps int  `json:"dns_wait_steps"` // 13：DNS 传播等待步数（0=沿用原 dns_sleep）

	// C 组：同步与远程部署
	HostGroups      map[string]string `json:"host_groups"`       // 20：主机 id -> 分组名
	ReloadHooks     []ReloadHook      `json:"reload_hooks"`      // 21：reload 白名单钩子
	ConflictGuard   bool              `json:"conflict_guard"`    // 22：冲突检测开关
	HostKeyTOFU     map[string]string `json:"host_key_tofu"`     // 24：host:port -> 可信指纹
	SyncDirTemplate string            `json:"sync_dir_template"` // 26：远端目录模板，{domain}/{root} 占位
	SyncExport      map[string]string `json:"sync_export"`       // 25：规则导出摘要（最近一次）

	// D 组：运维与可观测
	EventsMatrix     map[string][]string `json:"events_matrix"`     // 30：事件 -> 渠道 id 列表
	NotifyTemplates  map[string]string   `json:"notify_templates"`  // 31：通知标题/正文模板
	HealthChecks     map[string]bool     `json:"health_checks"`     // 32：自检项开关
	HealthThresholds HealthThresholds    `json:"health_thresholds"` // 32：自检阈值

	// E 组：安全与权限
	TOTP            TOTPConfig        `json:"totp"`             // 37：可选 TOTP
	LoginAlert      bool              `json:"login_alert"`      // 38：异常登录告警
	TokenTTLDays    int               `json:"token_ttl_days"`   // 39：只读 Token 有效期（0=不过期）
	TokenExpiry     map[string]string `json:"token_expiry"`     // 39：token id -> 到期时间 RFC3339
	ReauthSensitive bool              `json:"reauth_sensitive"` // 41：高危操作二次验密
	AuditChain      bool              `json:"audit_chain"`      // 44：审计链式哈希

	// F 组：体验与工程
	Columns map[string][]string `json:"columns"` // 46：表格列显隐与排序偏好
}

// Extras 挂在 State 上；load() 会从 SQLite 反序列化，老库自动得到零值。
func (e ExtrasConfig) normalized() ExtrasConfig {
	if e.CertTags == nil {
		e.CertTags = map[string][]string{}
	}
	if e.HostGroups == nil {
		e.HostGroups = map[string]string{}
	}
	if e.HostKeyTOFU == nil {
		e.HostKeyTOFU = map[string]string{}
	}
	if e.EventsMatrix == nil {
		e.EventsMatrix = map[string][]string{}
	}
	if e.NotifyTemplates == nil {
		e.NotifyTemplates = map[string]string{}
	}
	if e.HealthChecks == nil {
		e.HealthChecks = map[string]bool{}
	}
	if e.Columns == nil {
		e.Columns = map[string][]string{}
	}
	if e.TokenExpiry == nil {
		e.TokenExpiry = map[string]string{}
	}
	if e.ChainPreference != "compatible" {
		e.ChainPreference = "default"
	}
	if e.KeyAlgoDefault == "" {
		e.KeyAlgoDefault = "ec256"
	}
	e.DNSWaitSteps = clampExtra(e.DNSWaitSteps, 0, 8)
	if e.HealthThresholds.ExpiryDays == 0 {
		e.HealthThresholds.ExpiryDays = 30
	}
	e.HealthThresholds.ExpiryDays = clampExtra(e.HealthThresholds.ExpiryDays, 10, 180)
	if e.HealthThresholds.DiskPct == 0 {
		e.HealthThresholds.DiskPct = 90
	}
	e.HealthThresholds.DiskPct = clampExtra(e.HealthThresholds.DiskPct, 50, 99)
	e.TokenTTLDays = clampExtra(e.TokenTTLDays, 0, 365)
	return e
}

func clampExtra(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// ExtrasSnapshot 返回归一化后的配置副本；TOTP 密文不回到前端。
func (s *Store) ExtrasSnapshot() ExtrasConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	e := s.state.Extras.normalized()
	e.TOTP.SecretEnc = "" // 密钥密文永不下发
	return e
}

// UpdateExtras 以回调方式原子更新扩展配置并落库。
func (s *Store) UpdateExtras(fn func(*ExtrasConfig)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state.Extras = s.state.Extras.normalized()
	fn(&s.state.Extras)
	s.state.Extras = s.state.Extras.normalized()
	return s.saveLocked()
}

// ExtraAudit 记一条审计，action 统一使用 extras.* 前缀便于筛选。
func (s *Store) ExtraAudit(user, ip, action, detail string) {
	s.Audit(user, ip, "extras."+action, detail)
}

func extraClientIP(r *http.Request) string {
	return clientIP(r, requestFromTrustedProxy(r))
}

func extraSessionUser(r *http.Request) string {
	if v := sess(r); v != nil {
		return v.User
	}
	return "-"
}

// allowedReloadCommands 是 reload 钩子的唯一命令白名单（21）。
// 不接受任意 shell 命令、参数拼接或变量展开，避免把面板变成 RCE 入口。
var allowedReloadCommands = map[string][]string{
	"nginx -s reload":        {"nginx -s reload"},
	"systemctl reload nginx": {"systemctl reload nginx"},
	"caddy reload":           {"caddy reload"},
	"true":                   {"true"},
}

func extraSafeDetail(s string, max int) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\r", " "))
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) > max {
		s = s[:max] + "…"
	}
	return s
}

// extraReauthTicket 保存短期一次性二次验密票据（41），仅存内存、5 分钟有效。
type extraReauthTicket struct {
	User      string
	IP        string
	ExpiresAt time.Time
}

// registerExtraRoutes 把 50 项增强能力挂到统一 mux。
// 所有只读 GET 使用 requireRead（只读 Token 可见），所有写操作使用 requireAuth + CSRF。
func (s *Server) registerExtraRoutes(mux *http.ServeMux) {
	// A 组 1-10
	mux.HandleFunc("GET /api/x/cert/{name}/inspect", s.requireRead(s.handleExtraCertInspect))
	mux.HandleFunc("POST /api/x/cert/{name}/key-rotate", s.requireAuth(s.handleExtraKeyRotate))
	mux.HandleFunc("POST /api/x/cert/{name}/revoke-reason", s.requireAuth(s.handleExtraRevokeReason))
	mux.HandleFunc("GET /api/x/preflight", s.requireRead(s.handleExtraPreflight))
	mux.HandleFunc("GET /api/x/wildcard-suggest", s.requireRead(s.handleExtraWildcardSuggest))
	mux.HandleFunc("POST /api/x/import/preview", s.requireAuth(s.handleExtraImportPreview))
	mux.HandleFunc("GET /api/x/cert-tags", s.requireRead(s.handleExtraCertTagsGet))
	mux.HandleFunc("POST /api/x/cert-tags", s.requireAuth(s.handleExtraCertTagsSet))
	mux.HandleFunc("GET /api/x/renew-window", s.requireRead(s.handleExtraRenewWindow))
	mux.HandleFunc("GET /api/x/chain-pref", s.requireRead(s.handleExtraChainPrefGet))
	mux.HandleFunc("POST /api/x/chain-pref", s.requireAuth(s.handleExtraChainPrefSet))
	mux.HandleFunc("POST /api/x/cert/{name}/export", s.requireAuth(s.handleExtraCertExport))

	// B 组 11-18
	mux.HandleFunc("POST /api/x/provider/{name}/test", s.requireAuth(s.handleExtraProviderTest))
	mux.HandleFunc("GET /api/x/dns-match", s.requireRead(s.handleExtraDNSMatch))
	mux.HandleFunc("GET /api/x/dns-wait", s.requireRead(s.handleExtraDNSWaitGet))
	mux.HandleFunc("POST /api/x/dns-wait", s.requireAuth(s.handleExtraDNSWaitSet))
	mux.HandleFunc("GET /api/x/ca/impact", s.requireRead(s.handleExtraCAImpact))
	mux.HandleFunc("POST /api/x/ca/email-update", s.requireAuth(s.handleExtraCAEmailUpdate))
	mux.HandleFunc("GET /api/x/eab/rotation", s.requireRead(s.handleExtraEABRotation))
	mux.HandleFunc("POST /api/x/issue/fallback", s.requireAuth(s.handleExtraIssueFallback))
	mux.HandleFunc("GET /api/x/challenge-hint", s.requireRead(s.handleExtraChallengeHint))

	// C 组 19-26
	mux.HandleFunc("GET /api/x/sync/rules/{id}/hits", s.requireRead(s.handleExtraRuleHits))
	mux.HandleFunc("GET /api/x/host-groups", s.requireRead(s.handleExtraHostGroupsGet))
	mux.HandleFunc("POST /api/x/host-groups", s.requireAuth(s.handleExtraHostGroupsSet))
	mux.HandleFunc("POST /api/x/remote/push-group", s.requireAuth(s.handleExtraPushGroup))
	mux.HandleFunc("GET /api/x/reload-hooks", s.requireRead(s.handleExtraReloadHooksGet))
	mux.HandleFunc("POST /api/x/reload-hooks", s.requireAuth(s.handleExtraReloadHooksSet))
	mux.HandleFunc("POST /api/x/reload-hooks/{id}/run", s.requireAuth(s.handleExtraReloadHookRun))
	mux.HandleFunc("POST /api/x/sync/conflict-check", s.requireAuth(s.handleExtraConflictCheck))
	mux.HandleFunc("POST /api/x/sync/retry-failed", s.requireAuth(s.handleExtraSyncRetryFailed))
	mux.HandleFunc("GET /api/x/host-keys", s.requireRead(s.handleExtraHostKeysGet))
	mux.HandleFunc("POST /api/x/host-keys", s.requireAuth(s.handleExtraHostKeysSet))
	mux.HandleFunc("GET /api/x/sync/rules/export", s.requireAuth(s.handleExtraRulesExport))
	mux.HandleFunc("POST /api/x/sync/rules/import", s.requireAuth(s.handleExtraRulesImport))
	mux.HandleFunc("GET /api/x/sync/dir-template", s.requireRead(s.handleExtraDirTemplateGet))
	mux.HandleFunc("POST /api/x/sync/dir-template", s.requireAuth(s.handleExtraDirTemplateSet))

	// D 组 27-36
	mux.HandleFunc("GET /api/x/dashboard", s.requireRead(s.handleExtraDashboard))
	mux.HandleFunc("GET /api/x/audit/advanced", s.requireRead(s.handleExtraAuditAdvanced))
	mux.HandleFunc("GET /api/x/jobs/{id}/log.txt", s.requireRead(s.handleExtraJobLogTxt))
	mux.HandleFunc("GET /api/x/notify/matrix", s.requireRead(s.handleExtraNotifyMatrixGet))
	mux.HandleFunc("POST /api/x/notify/matrix", s.requireAuth(s.handleExtraNotifyMatrixSet))
	mux.HandleFunc("GET /api/x/notify/templates", s.requireRead(s.handleExtraNotifyTemplatesGet))
	mux.HandleFunc("POST /api/x/notify/templates", s.requireAuth(s.handleExtraNotifyTemplatesSet))
	mux.HandleFunc("GET /api/x/health/config", s.requireRead(s.handleExtraHealthConfigGet))
	mux.HandleFunc("POST /api/x/health/config", s.requireAuth(s.handleExtraHealthConfigSet))
	mux.HandleFunc("GET /api/x/trends", s.requireRead(s.handleExtraTrends))
	mux.HandleFunc("GET /api/x/storage/breakdown", s.requireRead(s.handleExtraStorageBreakdown))
	mux.HandleFunc("POST /api/x/backups/verify", s.requireAuth(s.handleExtraBackupVerify))
	mux.HandleFunc("GET /api/x/quiet/calendar", s.requireRead(s.handleExtraQuietCalendar))

	// E 组 37-44
	mux.HandleFunc("GET /api/x/totp", s.requireAuth(s.handleExtraTOTPStatus))
	mux.HandleFunc("POST /api/x/totp", s.requireAuth(s.handleExtraTOTPSetup))
	mux.HandleFunc("POST /api/x/totp/verify", s.requireAuth(s.handleExtraTOTPVerify))
	mux.HandleFunc("GET /api/x/login-alert", s.requireRead(s.handleExtraLoginAlertGet))
	mux.HandleFunc("POST /api/x/login-alert", s.requireAuth(s.handleExtraLoginAlertSet))
	mux.HandleFunc("GET /api/x/token-ttl", s.requireRead(s.handleExtraTokenTTLGet))
	mux.HandleFunc("POST /api/x/token-ttl", s.requireAuth(s.handleExtraTokenTTLSet))
	mux.HandleFunc("POST /api/x/ip-allowlist/bulk", s.requireAuth(s.handleExtraIPBulk))
	mux.HandleFunc("POST /api/x/reauth", s.requireAuth(s.handleExtraReauth))
	mux.HandleFunc("POST /api/x/reauth/settings", s.requireAuth(s.handleExtraReauthSettings))
	mux.HandleFunc("POST /api/x/audit/chain/enable", s.requireAuth(s.handleExtraAuditChainEnable))
	mux.HandleFunc("GET /api/x/sessions/devices", s.requireAuth(s.handleExtraSessionDevices))
	mux.HandleFunc("GET /api/x/security/baseline", s.requireRead(s.handleExtraSecurityBaseline))
	mux.HandleFunc("GET /api/x/audit/chain", s.requireRead(s.handleExtraAuditChain))
	mux.HandleFunc("POST /api/x/audit/chain", s.requireAuth(s.handleExtraAuditChainVerify))

	// F 组 45-50（50 为 CI 脚本，无 API）
	mux.HandleFunc("GET /api/x/commands", s.requireRead(s.handleExtraCommands))
	mux.HandleFunc("GET /api/x/columns", s.requireRead(s.handleExtraColumnsGet))
	mux.HandleFunc("POST /api/x/columns", s.requireAuth(s.handleExtraColumnsSet))
	mux.HandleFunc("GET /api/x/env-snapshot", s.requireAuth(s.handleExtraEnvSnapshot))
	mux.HandleFunc("GET /api/x/drift/fix-suggestions", s.requireRead(s.handleExtraDriftFix))
}
