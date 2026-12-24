package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNormalizeTLSProbeV086(t *testing.T) {
	cfg := normalizeTLSProbe(TLSProbeConfig{
		Timeout:      99,
		AllowPrivate: true,
		AfterSync:    true,
		Targets:      []string{" acme.example.net ", "bad host:x", "127.0.0.1:8443", ""},
	})
	if cfg.Timeout != 10 || !cfg.AllowPrivate || !cfg.AfterSync {
		t.Fatalf("归一化丢失配置: %+v", cfg)
	}
	if len(cfg.Targets) != 2 || cfg.Targets[0] != "acme.example.net:443" || cfg.Targets[1] != "127.0.0.1:8443" {
		t.Fatalf("非法目标未丢弃或格式未规范化: %v", cfg.Targets)
	}
}

func TestParseTLSProbeTargetV086(t *testing.T) {
	cases := []struct {
		raw, fallback, host, port string
		bad                       bool
	}{
		{"", "example.net", "example.net", "443", false},
		{"[::1]:8443", "", "::1", "8443", false},
		{"example.net:0", "", "", "", true},
		{"example.net:65536", "", "", "", true},
		{"user@example.net:443", "", "", "", true},
		{"https://example.net", "", "", "", true},
	}
	for _, c := range cases {
		h, p, err := parseTLSProbeTarget(c.raw, c.fallback)
		if c.bad {
			if err == nil {
				t.Fatalf("%q 应被拒绝，得到 %s:%s", c.raw, h, p)
			}
			continue
		}
		if err != nil || h != c.host || p != c.port {
			t.Fatalf("%q 解析错误: %s:%s %v", c.raw, h, p, err)
		}
	}
}

func TestProbeTargetPrivateGuardV086(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	// 非回环私网地址在 allow_private=false 时必须被直接拒绝，不发起建连。
	_, _, err := probeTarget(ctx, TLSProbeConfig{}, "10.255.255.1", "443", "example.net", 200*time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "私网") {
		t.Fatalf("私网目标应被拦截并给出明确原因，得到 %v", err)
	}
	if _, _, err := probeTarget(ctx, TLSProbeConfig{}, "nonexistent.invalid", "443", "example.net", 200*time.Millisecond); err == nil {
		t.Fatal("无法解析的主机应返回错误")
	}
}

func TestTLSProbeHandshakeMatchV086(t *testing.T) {
	httpCalled := false
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpCalled = true
	}))
	defer ts.Close()

	leaf := ts.Certificate()
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})
	home := t.TempDir()
	dir := filepath.Join(home, "probe.example.net")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "fullchain.cer"), certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	scanner := NewCertScanner(home)
	localFP, err := localCertFingerprint(scanner, "probe.example.net")
	if err != nil {
		t.Fatal(err)
	}
	host, port, err := net.SplitHostPort(ts.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	// 回环始终允许，即使 allow_private=false。
	_, liveFP, err := probeTarget(ctx, TLSProbeConfig{}, host, port, "probe.example.net", 2*time.Second)
	if err != nil {
		t.Fatalf("回环 TLS 握手失败: %v", err)
	}
	if !strings.EqualFold(localFP, liveFP) {
		t.Fatalf("指纹应一致: local=%s live=%s", localFP, liveFP)
	}
	if httpCalled {
		t.Fatal("探针仅应完成 TLS 握手，不应发送 HTTP 请求")
	}
	// 验证 ClientHello 使用指定 SNI。
	conn, err := tls.Dial("tcp", net.JoinHostPort(host, port), &tls.Config{
		ServerName:         "probe.example.net",
		InsecureSkipVerify: true,
	})
	if err != nil || conn.ConnectionState().ServerName != "probe.example.net" {
		t.Fatalf("SNI 未按预期传递: %v", err)
	}
	_ = conn.Close()
}

func TestDriftConfigV086(t *testing.T) {
	if got := normalizeDrift(DriftConfig{}); got.IntervalMin != 60 {
		t.Fatalf("默认间隔应为 60 分钟，得到 %d", got.IntervalMin)
	}
	if got := normalizeDrift(DriftConfig{IntervalMin: 9999}); got.IntervalMin != 1440 {
		t.Fatalf("间隔上限应截断为 1440，得到 %d", got.IntervalMin)
	}
	s, st := newBackupTestServer(t)
	if err := st.SetDriftConfig(DriftConfig{Enabled: true, IntervalMin: 15, Notify: true}); err != nil {
		t.Fatal(err)
	}
	got := s.store.DriftConfig()
	if !got.Enabled || got.IntervalMin != 15 || !got.Notify {
		t.Fatalf("漂移配置未正确持久化: %+v", got)
	}
}

func TestDriftBadKeysV086(t *testing.T) {
	items := []driftItem{
		{Kind: "account_email", Name: "邮箱", Status: "ok"},
		{Kind: "sync_file", Name: "b", Status: "drift"},
		{Kind: "sync_file", Name: "a", Status: "missing"},
		{Kind: "eab_ca", Name: "zerossl", Status: "info"},
	}
	bad, sig := driftBadKeys(items)
	if len(bad) != 2 || bad[0] != "sync_file|a" || bad[1] != "sync_file|b" {
		t.Fatalf("排序或筛选错误: %v", bad)
	}
	if _, sig2 := driftBadKeys(append(items, driftItem{Kind: "account_email", Name: "邮箱", Status: "ok"})); sig2 != sig {
		t.Fatal("正常项不应影响漂移签名")
	}
}

func TestDriftSymlinkSkippedV086(t *testing.T) {
	s, st := newBackupTestServer(t)
	home := t.TempDir()
	certPEM, _, _ := writeSelfSignedCert(t, home, "sym.example.net")
	syncDir := t.TempDir()
	extFile := filepath.Join(t.TempDir(), "outside.cer")
	if err := os.WriteFile(extFile, []byte("TAMPERED"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(extFile, filepath.Join(syncDir, "sym.example.net.cer")); err != nil {
		t.Skipf("当前文件系统不支持符号链接: %v", err)
	}
	if err := st.PutSyncRule(SyncRule{ID: "r1", Name: "all", Enabled: true, Mode: syncExact}); err != nil {
		t.Fatal(err)
	}
	s.cfg.AcmeHome = home
	s.cfg.SyncDirs = []string{syncDir}
	s.certs = NewCertScanner(home)
	s.sync = NewSyncEngine(st, s.certs, nil, s.cfg.SyncDirs)
	_ = certPEM

	items := s.collectDrift()
	for _, it := range items {
		if it.Kind == "sync_file" && it.Status == "drift" {
			t.Fatalf("符号链接不应被纳入漂移比对: %+v", it)
		}
	}
}

func TestSettingsEndpointsPreserveProbeTargetsV086(t *testing.T) {
	s, _ := newBackupTestServer(t)
	body := []byte(`{"enabled":true,"after_sync":true,"allow_private":false,"timeout":4,"targets":["acme.example.net:443","bad host","127.0.0.1:8443"]}`)
	w := httptest.NewRecorder()
	s.handleTLSProbeSettingsSave(w, backupReq(http.MethodPost, "/api/tls/probe/settings", body))
	if w.Code != http.StatusOK {
		t.Fatalf("保存探针设置失败: %d %s", w.Code, w.Body.String())
	}
	var got TLSProbeConfig
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if !got.AfterSync || len(got.Targets) != 2 || got.Targets[0] != "acme.example.net:443" {
		t.Fatalf("after_sync 或 targets 未正确保存: %+v", got)
	}
	// GET 回显必须与保存一致（前端此前不回传 targets 导致静默清空）。
	w2 := httptest.NewRecorder()
	s.handleTLSProbeSettings(w2, backupReq(http.MethodGet, "/api/tls/probe/settings", nil))
	if !strings.Contains(w2.Body.String(), "127.0.0.1:8443") || !strings.Contains(w2.Body.String(), `"after_sync":true`) {
		t.Fatalf("回显丢失配置: %s", w2.Body.String())
	}

	w3 := httptest.NewRecorder()
	s.handleDriftSettingsSave(w3, backupReq(http.MethodPost, "/api/drift/settings", []byte(`{"enabled":true,"interval_min":25,"notify":true}`)))
	if w3.Code != http.StatusOK || !strings.Contains(w3.Body.String(), `"interval_min":25`) {
		t.Fatalf("漂移设置保存失败: %d %s", w3.Code, w3.Body.String())
	}
	w4 := httptest.NewRecorder()
	s.handleDriftSettings(w4, backupReq(http.MethodGet, "/api/drift/settings", nil))
	if !strings.Contains(w4.Body.String(), `"enabled":true`) {
		t.Fatalf("漂移设置回显失败: %s", w4.Body.String())
	}
}

func TestSyncAfterHookInvokedV086(t *testing.T) {
	st, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	home := t.TempDir()
	certPEM, _, _ := writeSelfSignedCert(t, home, "hook.example.net")
	syncDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(syncDir, "hook.example.net.cer"), []byte(certPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := st.PutSyncRule(SyncRule{ID: "r1", Name: "all", Enabled: true, Mode: syncExact}); err != nil {
		t.Fatal(err)
	}
	e := NewSyncEngine(st, NewCertScanner(home), nil, []string{syncDir})
	called := 0
	e.onAfterSync = func(r SyncRunResult) { called++ }
	_ = e.run("test", true)
	if called != 1 {
		t.Fatalf("同步后钩子应被调用一次，得到 %d", called)
	}
}
