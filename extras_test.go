package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestExtraTOTPC087(t *testing.T) {
	// RFC 6238 测试密钥 "12345678901234567890" 的 base32 编码。
	secret := totpAlphabet.EncodeToString([]byte("12345678901234567890"))
	code := extraTOTPCode(secret, time.Unix(59, 0))
	if code != "287082" {
		t.Fatalf("TOTP 向量错误: got %s want 287082", code)
	}
	if !extraTOTPValid(secret, "287082", time.Unix(59, 0)) {
		t.Fatal("当前窗口验证码应通过")
	}
	if extraTOTPValid(secret, "000000", time.Unix(59, 0)) {
		t.Fatal("错误验证码不应通过")
	}
	if extraTOTPValid(secret, "28708", time.Unix(59, 0)) {
		t.Fatal("位数不足不应通过")
	}
}

func TestExtrasNormalizeC087(t *testing.T) {
	e := ExtrasConfig{DNSWaitSteps: 99, TokenTTLDays: -5, HealthThresholds: HealthThresholds{ExpiryDays: 1, DiskPct: 10}}
	n := e.normalized()
	if n.DNSWaitSteps != 8 || n.TokenTTLDays != 0 || n.HealthThresholds.ExpiryDays != 10 || n.HealthThresholds.DiskPct != 50 {
		t.Fatalf("归一化边界错误: %+v", n)
	}
	if n.CertTags == nil || n.HostGroups == nil || n.TokenExpiry == nil || n.KeyAlgoDefault != "ec256" {
		t.Fatalf("默认值缺失: %+v", n)
	}
	st, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.UpdateExtras(func(x *ExtrasConfig) { x.TOTP = TOTPConfig{Enabled: true, SecretEnc: "secret-cipher"} }); err != nil {
		t.Fatal(err)
	}
	if snap := st.ExtrasSnapshot(); snap.TOTP.SecretEnc != "" {
		t.Fatal("TOTP 密文不得下发到前端快照")
	}
}

func TestExtraRegistrableC087(t *testing.T) {
	cases := map[string]string{
		"www.example.net":    "example.net",
		"a.b.example.net":    "example.net",
		"api.example.com.cn": "example.com.cn",
		"example.co.uk":      "example.co.uk",
		"*.sub.example.org":  "example.org",
	}
	for in, want := range cases {
		if got := extraRegistrable(in); got != want {
			t.Fatalf("extraRegistrable(%q)=%q want %q", in, got, want)
		}
	}
}

func TestExtraAuditChainC087(t *testing.T) {
	st, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.UpdateExtras(func(e *ExtrasConfig) { e.AuditChain = true }); err != nil {
		t.Fatal(err)
	}
	st.Audit("admin", "203.0.113.10", "login_ok", "登录成功")
	st.Audit("admin", "203.0.113.10", "issue", "demo.example.net")
	st.Audit("admin", "203.0.113.10", "renew", "demo.example.net")

	srv := &Server{store: st}
	verify := func() map[string]any {
		rec := httptest.NewRecorder()
		srv.handleExtraAuditChainVerify(rec, httptest.NewRequest(http.MethodPost, "/api/x/audit/chain/verify", nil))
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("解析校验结果失败: %v", err)
		}
		return out
	}
	if out := verify(); out["ok"] != true || out["checked"].(float64) != 3 {
		t.Fatalf("正常链应校验通过: %v", out)
	}
	// 篡改中间一条记录，链应在该条断开。
	if _, err := st.DB().Exec(`UPDATE audit_chain SET detail='tampered' WHERE id=2`); err != nil {
		t.Fatal(err)
	}
	if out := verify(); out["ok"] != false || out["broken_at"].(float64) != 2 {
		t.Fatalf("篡改后应定位到第 2 条: %v", out)
	}
}

func TestExtraAuditChainDisabledC087(t *testing.T) {
	st, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	st.Audit("admin", "203.0.113.10", "login_ok", "默认关闭不写链")
	var n int
	_ = st.DB().QueryRow(`SELECT COUNT(*) FROM audit_chain`).Scan(&n)
	if n != 0 {
		t.Fatalf("默认关闭时不应写 audit_chain，得到 %d", n)
	}
}

func TestExtraDirTemplateC087(t *testing.T) {
	got := extraRenderDirTemplate("{root}/{domain}/{year}", "demo.example.net")
	if !strings.HasPrefix(got, "/etc/acmesh/certs/demo.example.net/") || strings.Contains(got, "..") {
		t.Fatalf("目录模板渲染异常: %s", got)
	}
	if got := extraRenderDirTemplate("../../etc/{domain}", "demo.example.net"); strings.Contains(got, "..") {
		t.Fatalf("目录穿越未清理: %s", got)
	}
}

func TestExtraDeviceInfoC087(t *testing.T) {
	if got := extraDeviceInfo("Mozilla/5.0 (Windows NT 10.0) Chrome/120 Safari/537"); got != "Chrome · Windows" {
		t.Fatalf("设备识别错误: %s", got)
	}
	if got := extraDeviceInfo("curl/8.0"); got != "命令行 · 系统未知" {
		t.Fatalf("命令行识别错误: %s", got)
	}
	if got := extraDeviceInfo(""); got != "未知设备" {
		t.Fatalf("空 UA 兜底错误: %s", got)
	}
}

func TestExtraNotifyRenderAndMatrixC087(t *testing.T) {
	st, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	_ = st.UpdateExtras(func(e *ExtrasConfig) {
		e.NotifyTemplates["title"] = "[{event}] {title}"
		e.NotifyTemplates["body"] = "{message}（{domain}）"
	})
	title, body := extraRenderNotify(st, "证书到期", "还有 7 天", "cert_expiring", "demo.example.net")
	if title != "[cert_expiring] 证书到期" || body != "还有 7 天（demo.example.net）" {
		t.Fatalf("模板渲染错误: %q / %q", title, body)
	}
	all := []NotifierView{{ID: "a"}, {ID: "b"}}
	_ = st.UpdateExtras(func(e *ExtrasConfig) { e.EventsMatrix["cert_expiring"] = []string{"b"} })
	got := extraAllowedNotifiers(st, "cert_expiring", all)
	if len(got) != 1 || got[0].ID != "b" {
		t.Fatalf("事件矩阵过滤错误: %+v", got)
	}
	if got := extraAllowedNotifiers(st, "issue_failed", all); len(got) != 2 {
		t.Fatalf("未配置事件应沿用全部渠道: %+v", got)
	}
}

func TestExtraTokenExpiredC087(t *testing.T) {
	st, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	_ = st.UpdateExtras(func(e *ExtrasConfig) {
		e.TokenExpiry["old"] = time.Now().Add(-time.Hour).Format(time.RFC3339)
		e.TokenExpiry["new"] = time.Now().Add(time.Hour).Format(time.RFC3339)
	})
	if !extraTokenExpired(st, "old") {
		t.Fatal("过期令牌应判定为失效")
	}
	if extraTokenExpired(st, "new") || extraTokenExpired(st, "unknown") {
		t.Fatal("有效或未设置期限的令牌不应被判定过期")
	}
}

func TestExtraHandlersTagsAndHooksC087(t *testing.T) {
	st, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv := &Server{store: st}

	body := `{"name":"demo.example.net","tags":["生产","网关","bad tag!"]}`
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/x/cert-tags", strings.NewReader(body))
	srv.handleExtraCertTagsSet(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("保存标签失败: %d %s", rec.Code, rec.Body.String())
	}
	tags := st.ExtrasSnapshot().CertTags["demo.example.net"]
	if len(tags) != 2 || tags[0] != "生产" || tags[1] != "网关" {
		t.Fatalf("非法标签未过滤: %v", tags)
	}

	// reload 钩子：非白名单命令必须拒绝
	bad := `{"hooks":[{"id":"x","name":"rm","command":"rm -rf /","enabled":true}]}`
	rec = httptest.NewRecorder()
	srv.handleExtraReloadHooksSet(rec, httptest.NewRequest(http.MethodPost, "/api/x/reload-hooks", strings.NewReader(bad)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("非白名单命令应被拒绝，得到 %d", rec.Code)
	}
	good := `{"hooks":[{"id":"n1","name":"重载 nginx","command":"nginx -s reload","enabled":true}]}`
	rec = httptest.NewRecorder()
	srv.handleExtraReloadHooksSet(rec, httptest.NewRequest(http.MethodPost, "/api/x/reload-hooks", strings.NewReader(good)))
	if rec.Code != http.StatusOK {
		t.Fatalf("白名单钩子应保存成功: %d %s", rec.Code, rec.Body.String())
	}
	if hooks := st.ExtrasSnapshot().ReloadHooks; len(hooks) != 1 || hooks[0].Command != "nginx -s reload" {
		t.Fatalf("钩子保存异常: %+v", hooks)
	}
	// 白名单命令不接受额外参数
	args := `{"hooks":[{"id":"n2","name":"x","command":"nginx -s reload","args":"; rm -rf /","enabled":true}]}`
	rec = httptest.NewRecorder()
	srv.handleExtraReloadHooksSet(rec, httptest.NewRequest(http.MethodPost, "/api/x/reload-hooks", strings.NewReader(args)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("带额外参数的钩子应被拒绝，得到 %d", rec.Code)
	}
}

func TestExtraReauthFlowC087(t *testing.T) {
	st, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.SetPassword("StrongPass12345Ab"); err != nil {
		t.Fatal(err)
	}
	srv := &Server{store: st}

	// 默认关闭时直接放行
	rec := httptest.NewRecorder()
	if !srv.checkReauth(rec, httptest.NewRequest(http.MethodPost, "/x", nil), "测试") {
		t.Fatal("默认关闭时应放行")
	}
	_ = st.UpdateExtras(func(e *ExtrasConfig) { e.ReauthSensitive = true })

	rec = httptest.NewRecorder()
	if srv.checkReauth(rec, httptest.NewRequest(http.MethodPost, "/x", nil), "测试") {
		t.Fatal("开启后缺少票据必须拒绝")
	}
	if rec.Code != http.StatusForbidden {
		t.Fatalf("缺少票据应返回 403，得到 %d", rec.Code)
	}

	// 正确密码换取一次性票据
	rec = httptest.NewRecorder()
	srv.handleExtraReauth(rec, httptest.NewRequest(http.MethodPost, "/api/x/reauth", strings.NewReader(`{"password":"StrongPass12345Ab"}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("换取票据失败: %d %s", rec.Code, rec.Body.String())
	}
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	ticket, _ := out["ticket"].(string)
	if ticket == "" {
		t.Fatal("票据为空")
	}
	r1 := httptest.NewRequest(http.MethodPost, "/x", nil)
	r1.Header.Set("X-Reauth-Ticket", ticket)
	if !srv.checkReauth(httptest.NewRecorder(), r1, "测试") {
		t.Fatal("有效票据应通过")
	}
	// 一次性：再次使用同票据应被拒
	r2 := httptest.NewRequest(http.MethodPost, "/x", nil)
	r2.Header.Set("X-Reauth-Ticket", ticket)
	if srv.checkReauth(httptest.NewRecorder(), r2, "测试") {
		t.Fatal("票据不应可复用")
	}

	// 错误密码不发票
	rec = httptest.NewRecorder()
	srv.handleExtraReauth(rec, httptest.NewRequest(http.MethodPost, "/api/x/reauth", strings.NewReader(`{"password":"wrong-password"}`)))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("错误密码应 401，得到 %d", rec.Code)
	}
}

// v0.1.89：同步写入成功后自动执行启用的 reload 白名单钩子；无成功事件不执行，非白名单/未启用忽略。
func TestExtraReloadHooksAutoRunC089(t *testing.T) {
	st, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.UpdateExtras(func(e *ExtrasConfig) {
		e.ReloadHooks = []ReloadHook{
			{ID: "a", Name: "可执行白名单", Command: "true", Enabled: true},
			{ID: "b", Name: "非白名单", Command: "rm -rf /", Enabled: true},
			{ID: "c", Name: "未启用", Command: "true", Enabled: false},
		}
	}); err != nil {
		t.Fatal(err)
	}
	srv := &Server{store: st}
	if got := srv.runEnabledReloadHooks("admin", "127.0.0.1", []SyncEvent{{Result: "fail"}}); len(got) != 0 {
		t.Fatalf("没有成功写入事件时不应执行钩子: %v", got)
	}
	got := srv.runEnabledReloadHooks("admin", "127.0.0.1", []SyncEvent{{Result: "ok"}})
	if len(got) != 1 || got[0]["id"] != "a" || got[0]["ok"] != true {
		t.Fatalf("只应执行启用的白名单钩子: %v", got)
	}
}
