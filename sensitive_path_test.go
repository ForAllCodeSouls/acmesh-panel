package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRejectSensitivePaths(t *testing.T) {
	pass := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("passed"))
	})
	h := rejectSensitivePaths(pass)

	blocked := []string{
		"/.git/config",
		"/.svn/entries",
		"/.svn/wc.db",
		"/.svn/format",
		"/.hg/requires",
		"/.hg/store/requires",
		"/.env",
		"/.env.local",
		"/.env.production",
		"/.GIT/CONFIG",
		"/.git%2fconfig",
		"/%2e%67%69%74/config",
		"/%252egit/config",
	}
	for _, path := range blocked {
		w := &silentDropWriter{}
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if !w.closed || w.code != 0 || w.body.Len() != 0 {
			t.Fatalf("%s 应静默断连（无响应），得到 closed=%v code=%d body=%q", path, w.closed, w.code, w.body.String())
		}
	}

	allowed := []string{
		"/",
		"/index.html",
		"/app.js",
		"/assets/icon.png",
		"/api/health",
		"/api/session",
		"/api/certs/example.com/pem/cert",
		"/.well-known/acme-challenge/token",
	}
	for _, path := range allowed {
		w := &silentDropWriter{}
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.closed || w.code != http.StatusOK || w.body.String() != "passed" {
			t.Fatalf("%s 不应被拦截，得到 closed=%v code=%d body=%q", path, w.closed, w.code, w.body.String())
		}
	}
}

func TestSensitivePathBeforeSecurityHeaders(t *testing.T) {
	srv, _ := newHTTPSTestServer(t)
	pass := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	h := rejectSensitivePaths(srv.securityHeaders(pass))

	w := &silentDropWriter{}
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/.git/config", nil))
	if !w.closed || len(w.header) != 0 {
		t.Fatalf("拦截应发生在安全响应头之前，得到 closed=%v headers=%v", w.closed, w.header)
	}
}

func TestIsSensitivePathNormalization(t *testing.T) {
	for _, p := range []string{`/.git\config`, `\.svn\entries`, "/a/.hg/store/requires", "/.env.dev.local"} {
		if !isSensitivePath(p) {
			t.Fatalf("应识别为敏感路径: %s", p)
		}
	}
	for _, p := range []string{"/api/certs/git.example.com/pem/cert", "/users/.envuser", "/.well-known/pki-validation"} {
		if isSensitivePath(p) {
			t.Fatalf("不应误判为敏感路径: %s", p)
		}
	}
}
