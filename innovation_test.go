package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeSelfSignedCert(t *testing.T, home, domain string) (string, string, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(20261224),
		Subject:      pkix.Name{CommonName: domain, Organization: []string{"Test, Inc.; CA"}},
		DNSNames:     []string{domain},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(0, 3, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	dir := filepath.Join(home, domain)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{domain + ".cer", "fullchain.cer"} {
		if err := os.WriteFile(filepath.Join(dir, name), certPEM, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, domain+".key"), keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return string(certPEM), string(keyPEM), cert
}

func TestCalendarICSExport(t *testing.T) {
	s, _ := newBackupTestServer(t)
	s.certs = NewCertScanner(filepath.Join(t.TempDir(), "acme"))
	w := httptest.NewRecorder()
	s.handleCalendarICS(w, backupReq(http.MethodGet, "/api/export/calendar.ics", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "END:VCALENDAR") {
		t.Fatalf("空证书列表应输出合法空日历: code=%d", w.Code)
	}

	home := filepath.Join(t.TempDir(), "acme")
	writeSelfSignedCert(t, home, "cal.example.net")
	s.certs = NewCertScanner(home)
	w = httptest.NewRecorder()
	s.handleCalendarICS(w, backupReq(http.MethodGet, "/api/export/calendar.ics", nil))
	text := w.Body.String()
	for _, needle := range []string{"BEGIN:VEVENT", "SUMMARY:证书到期：cal.example.net", "TRIGGER:-P30D", "TRIGGER:-P7D", `颁发者：cal.example.net\n剩余`} {
		if !strings.Contains(text, needle) {
			t.Fatalf("ICS 缺少 %q:\n%s", needle, text)
		}
	}
	if got := icsEscape("a,b;c\\d\ne"); got != `a\,b\;c\\d\ne` {
		t.Fatalf("ICS 转义不符: %q", got)
	}
	if !strings.HasPrefix(w.Header().Get("Content-Type"), "text/calendar") {
		t.Fatalf("Content-Type 不符: %q", w.Header().Get("Content-Type"))
	}
	for _, line := range strings.Split(text, "\r\n") {
		if len(line) > 75 {
			t.Fatalf("ICS 行超过 75 字节: %d %q", len(line), line)
		}
	}
}

func TestTLSProbeTargetParsing(t *testing.T) {
	cases := []struct {
		raw, fallback, host, port, errPart string
	}{
		{"", "a.example.net", "a.example.net", "443", ""},
		{"b.example.net:8443", "a.example.net", "b.example.net", "8443", ""},
		{"[::1]:443", "a.example.net", "::1", "443", ""},
		{"bad host:443", "a.example.net", "", "", "不合法"},
		{"a.example.net:0", "a.example.net", "", "", "端口"},
		{"a.example.net:65536", "a.example.net", "", "", "端口"},
		{"https://a.example.net", "a.example.net", "", "", "不合法"},
	}
	for _, c := range cases {
		h, p, err := parseTLSProbeTarget(c.raw, c.fallback)
		if c.errPart != "" {
			if err == nil || !strings.Contains(err.Error(), c.errPart) {
				t.Fatalf("%q 应返回含 %q 的错误，得到 %v", c.raw, c.errPart, err)
			}
			continue
		}
		if err != nil || h != c.host || p != c.port {
			t.Fatalf("%q 解析不符: host=%q port=%q err=%v", c.raw, h, p, err)
		}
	}
}

func TestTLSProbeHandshakeAndGuard(t *testing.T) {
	s, st := newBackupTestServer(t)
	home := filepath.Join(t.TempDir(), "acme")
	certPEM, keyPEM, leaf := writeSelfSignedCert(t, home, "probe.example.net")
	s.certs = NewCertScanner(home)
	s.cfg = Config{AcmeHome: home}

	keyBlock, _ := pem.Decode([]byte(keyPEM))
	priv, err := x509.ParseECPrivateKey(keyBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	ts.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leaf.Raw}, PrivateKey: priv}}}
	ts.StartTLS()
	defer ts.Close()
	_, port, err := net.SplitHostPort(strings.TrimPrefix(ts.URL, "https://"))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(leaf.Raw)
	wantFP := hex.EncodeToString(sum[:])

	// 默认关闭：探针接口必须拒绝。
	body, _ := json.Marshal(tlsProbeReq{Name: "probe.example.net", Target: "127.0.0.1:" + port})
	w := httptest.NewRecorder()
	s.handleTLSProbe(w, backupReq(http.MethodPost, "/api/tls/probe", body))
	if w.Code != http.StatusForbidden {
		t.Fatalf("默认关闭时应返回 403，得到 %d: %s", w.Code, w.Body.String())
	}

	if err := st.SetTLSProbe(TLSProbeConfig{Enabled: true, Timeout: 3}); err != nil {
		t.Fatal(err)
	}
	// 正常流程：回环目标握手并比对本地指纹。
	w = httptest.NewRecorder()
	s.handleTLSProbe(w, backupReq(http.MethodPost, "/api/tls/probe", body))
	if w.Code != http.StatusOK {
		t.Fatalf("回环 TLS 握手应成功: %d %s", w.Code, w.Body.String())
	}
	var out tlsProbeResult
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if !out.Match || out.LiveFP != wantFP || out.LocalFP != wantFP {
		t.Fatalf("指纹比对不符: %+v want=%s", out, wantFP)
	}
	if _, err := localCertFingerprint(s.certs, "probe.example.net"); err != nil {
		t.Fatalf("本地指纹读取失败: %v", err)
	}
	if !strings.Contains(certPEM, "BEGIN CERTIFICATE") {
		t.Fatal("测试证书内容异常")
	}

	// 异常输入：私网目标在未开启 allow_private 时应拒绝。
	privBody, _ := json.Marshal(tlsProbeReq{Name: "probe.example.net", Target: "10.0.0.5:" + port})
	w = httptest.NewRecorder()
	s.handleTLSProbe(w, backupReq(http.MethodPost, "/api/tls/probe", privBody))
	if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "allow_private") {
		t.Fatalf("私网目标应拒绝并提示 allow_private: %d %s", w.Code, w.Body.String())
	}
	// 极端边界：不存在的证书应返回 404。
	missingBody, _ := json.Marshal(tlsProbeReq{Name: "missing.example.net"})
	w = httptest.NewRecorder()
	s.handleTLSProbe(w, backupReq(http.MethodPost, "/api/tls/probe", missingBody))
	if w.Code != http.StatusNotFound {
		t.Fatalf("不存在证书应返回 404，得到 %d", w.Code)
	}
}

func TestDriftDetectionReadOnly(t *testing.T) {
	s, st := newBackupTestServer(t)
	home := filepath.Join(t.TempDir(), "acme")
	certPEM, _, _ := writeSelfSignedCert(t, home, "drift.example.net")
	s.certs = NewCertScanner(home)
	s.cfg = Config{AcmeHome: home}
	s.sync = NewSyncEngine(st, s.certs, nil, nil)

	// 同步目录中的文件被外部覆盖 → 应报 drift。
	dir := filepath.Join(t.TempDir(), "sync")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "drift.example.net.cer"), []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	s.cfg.SyncDirs = []string{dir}
	if err := st.PutSyncRule(SyncRule{ID: "r1", Name: "all", Enabled: true, Mode: "cert"}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "account.conf"), []byte("ACCOUNT_EMAIL='old@example.net'\nACCOUNT_KEY='SECRET-SHOULD-NOT-LEAK'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := st.SetDefaultEmail("new@example.net"); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.handleDrift(w, backupReq(http.MethodGet, "/api/drift", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("漂移检测应返回 200: %d %s", w.Code, w.Body.String())
	}
	text := w.Body.String()
	if !strings.Contains(text, "sync_file") || !strings.Contains(text, "account_email") {
		t.Fatalf("未检出同步或邮箱漂移: %s", text)
	}
	if strings.Contains(text, "SECRET-SHOULD-NOT-LEAK") || !strings.Contains(certPEM, "BEGIN CERTIFICATE") {
		t.Fatal("漂移接口不得回显 account.conf 中的凭证")
	}
	// 重启状态不应被漂移检测修改。
	if len(st.Snapshot().SyncEvents) != 0 {
		t.Fatal("漂移检测应为纯只读操作")
	}
}
