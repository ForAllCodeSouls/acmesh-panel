package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// TLSProbeConfig 控制「部署后 TLS 握手探针」。默认关闭：仅在管理员主动开启后可用。
type TLSProbeConfig struct {
	Enabled      bool     `json:"enabled"`
	Targets      []string `json:"targets"`       // 可选额外 host:port，用于手动探测自定义入口
	Timeout      int      `json:"timeout"`       // 秒，1-10
	AllowPrivate bool     `json:"allow_private"` // 允许探测非回环私网地址；回环始终允许（同机反代）
	AfterSync    bool     `json:"after_sync"`    // 本地同步写入后自动按证书主域:443 核验线上指纹
}

type tlsProbeReq struct {
	Name   string `json:"name"`
	Target string `json:"target"`
	SNI    string `json:"sni"`
}

type tlsProbeResult struct {
	Target       string `json:"target"`
	SNI          string `json:"sni"`
	LocalFP      string `json:"local_fp"`
	LiveFP       string `json:"live_fp"`
	Match        bool   `json:"match"`
	LiveSerial   string `json:"live_serial,omitempty"`
	LiveIssuer   string `json:"live_issuer,omitempty"`
	LiveNotAfter string `json:"live_not_after,omitempty"`
	Hint         string `json:"hint,omitempty"`
}

func normalizeTLSProbe(cfg TLSProbeConfig) TLSProbeConfig {
	cfg.Timeout = clampInt(cfg.Timeout, 1, 10)
	if cfg.Timeout == 0 {
		cfg.Timeout = 5
	}
	targets := make([]string, 0, len(cfg.Targets))
	for _, t := range cfg.Targets {
		if len(targets) >= 20 {
			break
		}
		host, port, err := parseTLSProbeTarget(t, "")
		if err != nil {
			continue // 保存时丢弃非法目标，避免探测时才报错
		}
		targets = append(targets, net.JoinHostPort(host, port))
	}
	cfg.Targets = targets
	return cfg
}

// parseTLSProbeTarget 解析 host[:port]，限制端口与主机字符集。
func parseTLSProbeTarget(raw, fallback string) (host, port string, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		raw = fallback
	}
	if raw == "" {
		return "", "", errors.New("缺少探测目标")
	}
	if strings.ContainsAny(raw, " \t\r\n/\\@#?") {
		return "", "", errors.New("探测目标格式不合法")
	}
	if strings.HasPrefix(raw, "[") {
		h, p, e := net.SplitHostPort(raw)
		if e != nil {
			return "", "", errors.New("探测目标格式不合法")
		}
		host, port = h, p
	} else if strings.Count(raw, ":") == 1 {
		h, p, e := net.SplitHostPort(raw)
		if e != nil {
			return "", "", errors.New("探测目标格式不合法")
		}
		host, port = h, p
	} else {
		host, port = raw, "443"
	}
	if host == "" || len(host) > 253 {
		return "", "", errors.New("探测主机不合法")
	}
	n, e := strconv.Atoi(port)
	if e != nil || n < 1 || n > 65535 {
		return "", "", errors.New("探测端口必须在 1-65535 之间")
	}
	return host, port, nil
}

// probeTLSHandshake 仅完成 TLS 握手并读取对端证书指纹，不发送 HTTP 数据。
// 连接使用预先解析并校验过的 pinned IP，避免校验与建连之间发生 DNS rebinding。
func probeTLSHandshake(ctx context.Context, ip net.IP, port, sni string, timeout time.Duration) (*x509.Certificate, string, error) {
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), port))
	if err != nil {
		return nil, "", err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	// InsecureSkipVerify 是刻意设置：探针目的是读取线上实际提供的证书指纹，
	// 而不是替管理员做信任链校验；握手不发送任何应用层请求。
	tlsConn := tls.Client(conn, &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true, //nolint:gosec // 读取线上证书指纹，非信任验证
		MinVersion:         tls.VersionTLS12,
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return nil, "", err
	}
	peers := tlsConn.ConnectionState().PeerCertificates
	if len(peers) == 0 {
		return nil, "", errors.New("对端未返回证书")
	}
	leaf := peers[0]
	sum := sha256.Sum256(leaf.Raw)
	return leaf, hex.EncodeToString(sum[:]), nil
}

func localCertFingerprint(scanner *CertScanner, name string) (string, error) {
	pemText, err := scanner.ReadPEM(name, "fullchain")
	if err != nil {
		pemText, err = scanner.ReadPEM(name, "cert")
	}
	if err != nil {
		return "", errors.New("本地证书文件不可读")
	}
	block, _ := pem.Decode([]byte(pemText))
	if block == nil {
		return "", errors.New("本地证书 PEM 解析失败")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", errors.New("本地证书解析失败")
	}
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:]), nil
}

func (s *Server) handleTLSProbeSettings(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, normalizeTLSProbe(s.store.Snapshot().TLSProbe))
}

func (s *Server) handleTLSProbeSettingsSave(w http.ResponseWriter, r *http.Request) {
	var req TLSProbeConfig
	if err := readJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	cfg := normalizeTLSProbe(req)
	before := s.store.Snapshot().TLSProbe
	if err := s.store.SetTLSProbe(cfg); err != nil {
		writeErr(w, http.StatusInternalServerError, "保存失败")
		return
	}
	s.recordDiff(r, "tls_probe_settings", "TLS 探针", jsonSnapshot(before), jsonSnapshot(cfg))
	writeJSON(w, http.StatusOK, cfg)
}

func (s *Server) handleTLSProbe(w http.ResponseWriter, r *http.Request) {
	cfg := normalizeTLSProbe(s.store.Snapshot().TLSProbe)
	if !cfg.Enabled {
		writeErr(w, http.StatusForbidden, "TLS 握手探针未启用，请先在设置中开启")
		return
	}
	var req tlsProbeReq
	if err := readJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	certs, err := s.certs.Scan()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取证书失败: "+err.Error())
		return
	}
	var chosen *CertInfo
	for i := range certs {
		if certs[i].Name == req.Name {
			chosen = &certs[i]
			break
		}
	}
	if chosen == nil {
		writeErr(w, http.StatusNotFound, "证书不存在")
		return
	}
	localFP, err := localCertFingerprint(s.certs, chosen.Name)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	host, port, err := parseTLSProbeTarget(req.Target, chosen.Domain+":443")
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	sni := strings.TrimSpace(req.SNI)
	if sni == "" {
		sni = chosen.Domain
	}
	if strings.ContainsAny(sni, " \t\r\n") || len(sni) > 253 {
		writeErr(w, http.StatusBadRequest, "SNI 不合法")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Duration(cfg.Timeout)*time.Second)
	defer cancel()
	live, liveFP, err := probeTarget(ctx, cfg, host, port, sni, time.Duration(cfg.Timeout)*time.Second)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "TLS 握手失败: "+err.Error())
		return
	}
	out := tlsProbeResult{
		Target:       net.JoinHostPort(host, port),
		SNI:          sni,
		LocalFP:      localFP,
		LiveFP:       liveFP,
		Match:        strings.EqualFold(localFP, liveFP),
		LiveSerial:   live.SerialNumber.String(),
		LiveIssuer:   live.Issuer.CommonName,
		LiveNotAfter: live.NotAfter.Format(time.RFC3339),
	}
	if !out.Match {
		out.Hint = "线上证书与本地不一致：可能尚未同步到目标目录、nginx 未 reload，或 CDN 仍在使用旧证书。"
	}
	writeJSON(w, http.StatusOK, out)
}

// probeTarget 解析 host 并对校验过的 IP 发起 TLS 握手；使用 pinned-IP 防止 DNS rebinding。
// 私网拦截优先于握手错误，避免后续地址握手失败掩盖安全拒绝原因。
func probeTarget(ctx context.Context, cfg TLSProbeConfig, host, port, sni string, timeout time.Duration) (*x509.Certificate, string, error) {
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil || len(addrs) == 0 {
		return nil, "", errors.New("目标主机无法解析: " + host)
	}
	if len(addrs) > 16 {
		addrs = addrs[:16]
	}
	var live *x509.Certificate
	var liveFP string
	var lastErr error
	privateBlocked := false
	for _, a := range addrs {
		ip := a.IP
		if ip.IsUnspecified() || ip.IsMulticast() {
			continue
		}
		if !ip.IsLoopback() && (ip.IsPrivate() || ip.IsLinkLocalUnicast()) && !cfg.AllowPrivate {
			privateBlocked = true
			continue
		}
		live, liveFP, lastErr = probeTLSHandshake(ctx, ip, port, sni, timeout)
		if lastErr == nil {
			return live, liveFP, nil
		}
	}
	if privateBlocked && lastErr == nil {
		return nil, "", errors.New("目标指向私网地址，如需探测请开启 allow_private")
	}
	if lastErr != nil {
		return nil, "", lastErr
	}
	return nil, "", errors.New("目标主机无可用地址")
}

// probeAfterSync 在本地同步实际写入证书后，按证书主域:443 核验线上证书指纹。
// 仅在管理员同时开启 enabled 与 after_sync 时运行；总预算 12s、最多 5 张证书，
// 不发送 HTTP 请求，不回显凭证，结果写入审计并在指纹不一致时通知。
func (s *Server) probeAfterSync(result SyncRunResult) {
	cfg := normalizeTLSProbe(s.store.Snapshot().TLSProbe)
	if !cfg.Enabled || !cfg.AfterSync {
		return
	}
	written := map[string]bool{}
	for _, ev := range result.Events {
		if ev.Scope != "remote" && ev.Result == "ok" && ev.Source != "" {
			written[ev.Source] = true
		}
	}
	if len(written) == 0 {
		return
	}
	certs, err := s.certs.Scan()
	if err != nil {
		return
	}
	type probeJob struct{ host, port, sni, certName string }
	jobs := make([]probeJob, 0, 5)
	seen := map[string]bool{}
	for _, ci := range certs {
		if !written[ci.Name] || ci.Domain == "" {
			continue
		}
		key := ci.Domain + ":443|" + ci.Name
		if seen[key] {
			continue
		}
		seen[key] = true
		jobs = append(jobs, probeJob{host: ci.Domain, port: "443", sni: ci.Domain, certName: ci.Name})
		if len(jobs) >= 5 {
			break
		}
	}
	if len(jobs) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	perProbe := time.Duration(cfg.Timeout) * time.Second
	if perProbe > 3*time.Second {
		perProbe = 3 * time.Second
	}
	var mismatches, failures []string
	for _, job := range jobs {
		localFP, e := localCertFingerprint(s.certs, job.certName)
		if e != nil {
			failures = append(failures, job.host+": "+e.Error())
			continue
		}
		_, liveFP, e := probeTarget(ctx, cfg, job.host, job.port, job.sni, perProbe)
		if e != nil {
			failures = append(failures, job.host+": "+e.Error())
			continue
		}
		if !strings.EqualFold(localFP, liveFP) {
			mismatches = append(mismatches, net.JoinHostPort(job.host, job.port)+" (SNI "+job.sni+")")
		}
	}
	if len(mismatches) > 0 {
		detail := "同步后 TLS 指纹不一致：" + strings.Join(mismatches, ", ")
		s.store.Audit("system", "127.0.0.1", "tls_probe_mismatch", detail)
		if s.notify != nil {
			go s.notify.Send("tls_probe_mismatch", "⚠ 线上证书与本地不一致",
				detail+"；请检查 nginx 是否已 reload，或 CDN 是否仍在使用旧证书。")
		}
	}
	if len(failures) > 0 {
		s.store.Audit("system", "127.0.0.1", "tls_probe_failed",
			"同步后 TLS 探针未能完成："+strings.Join(failures, "；"))
	}
}
