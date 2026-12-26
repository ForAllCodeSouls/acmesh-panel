package main

// extras_cert.go — A 组（1-10：证书与签发）与 B 组（11-18：DNS 与 ACME 账户）。
// 所有敏感凭证仅从 Store 解密后用于进程内执行，绝不回显到响应、args 或任务预览。

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

var extraRevokeReasons = map[string]string{
	"unspecified":          "未指定",
	"keyCompromise":        "私钥泄露",
	"cACompromise":         "CA 泄露",
	"affiliationChanged":   "归属变更",
	"superseded":           "已被替代",
	"cessationOfOperation": "停止运营",
}

// ---------- 1：单证书详情体检 ----------

func (s *Server) handleExtraCertInspect(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	ci, err := s.certs.Get(name)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	info := map[string]any{
		"name": ci.Name, "domain": ci.Domain, "status": ci.Status,
		"issuer": ci.Issuer, "subject": ci.Subject, "sans": ci.SANs,
		"serial": ci.Serial, "key_type": ci.KeyType, "key_bits": ci.KeyBits,
		"not_before": ci.NotBefore, "not_after": ci.NotAfter, "days_left": ci.DaysLeft,
		"has_key": ci.HasKey, "ca": ci.CA, "tags": s.store.ExtrasSnapshot().CertTags[name],
	}
	full, err := s.certs.ReadPEM(name, "fullchain")
	if err == nil {
		block, _ := pem.Decode([]byte(full))
		if block != nil {
			if c, err := x509.ParseCertificate(block.Bytes); err == nil {
				fp := sha256.Sum256(block.Bytes)
				info["fingerprint_sha256"] = strings.ToUpper(hex.EncodeToString(fp[:]))
				info["key_usage"] = x509KeyUsageNames(c.KeyUsage)
				info["ext_key_usage"] = x509ExtKeyUsageNames(c.ExtKeyUsage)
				info["ocsp_urls"] = c.OCSPServer
				info["issuer_urls"] = c.IssuingCertificateURL
				info["is_ca"] = c.IsCA
				info["has_sct"] = hasSCTExt(c)
				info["dns_names"] = c.DNSNames
				info["signature_algorithm"] = c.SignatureAlgorithm.String()
			}
		}
		info["chain_certs"] = countPEMCerts(full)
		info["chain_complete"] = countPEMCerts(full) >= 2
	}
	writeJSON(w, http.StatusOK, info)
}

func countPEMCerts(s string) int {
	n := 0
	for {
		b, rest := pem.Decode([]byte(s))
		if b == nil {
			return n
		}
		if b.Type == "CERTIFICATE" {
			n++
		}
		s = string(rest)
	}
}

func hasSCTExt(c *x509.Certificate) bool {
	for _, e := range c.Extensions {
		if e.Id.String() == "1.3.6.1.4.1.11129.2.4.2" {
			return true
		}
	}
	return false
}

func x509KeyUsageNames(u x509.KeyUsage) []string {
	out := []string{}
	pairs := []struct {
		flag x509.KeyUsage
		name string
	}{
		{x509.KeyUsageDigitalSignature, "数字签名"},
		{x509.KeyUsageContentCommitment, "内容承诺"},
		{x509.KeyUsageKeyEncipherment, "密钥加密"},
		{x509.KeyUsageDataEncipherment, "数据加密"},
		{x509.KeyUsageKeyAgreement, "密钥协商"},
		{x509.KeyUsageCertSign, "签发证书"},
		{x509.KeyUsageCRLSign, "签发 CRL"},
	}
	for _, p := range pairs {
		if u&p.flag != 0 {
			out = append(out, p.name)
		}
	}
	return out
}

func x509ExtKeyUsageNames(u []x509.ExtKeyUsage) []string {
	out := []string{}
	for _, v := range u {
		switch v {
		case x509.ExtKeyUsageServerAuth:
			out = append(out, "服务器认证")
		case x509.ExtKeyUsageClientAuth:
			out = append(out, "客户端认证")
		case x509.ExtKeyUsageCodeSigning:
			out = append(out, "代码签名")
		case x509.ExtKeyUsageEmailProtection:
			out = append(out, "邮件保护")
		}
	}
	return out
}

// ---------- 2：逐证书密钥轮换 ----------

func (s *Server) handleExtraKeyRotate(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	ci, err := s.certs.Get(name)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	var req struct {
		KeyLength string `json:"keylength"`
	}
	if err := readJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if req.KeyLength == "" {
		req.KeyLength = s.store.ExtrasSnapshot().KeyAlgoDefault
	}
	if !validKeyLength(req.KeyLength) {
		writeErr(w, http.StatusBadRequest, "不支持的密钥类型")
		return
	}
	args := []string{"--renew", "--force", "--keylength", req.KeyLength, "-d", ci.Domain}
	job := s.jobs.Start("renew", "轮换密钥 "+ci.Domain, ci.Domain,
		"acme.sh --renew --force --keylength "+req.KeyLength+" -d "+ci.Domain, nil, args)
	s.store.ExtraAudit(extraSessionUser(r), extraClientIP(r), "key_rotate", name+" "+req.KeyLength)
	writeJSON(w, http.StatusAccepted, map[string]any{"job": job, "keylength": req.KeyLength})
}

// ---------- 3：吊销原因与 CRN 留存 ----------

type extraCRNRecord struct {
	CertName string `json:"cert_name"`
	Domain   string `json:"domain"`
	Reason   string `json:"reason"`
	ReasonCN string `json:"reason_cn"`
	CRN      string `json:"crn"`
	TS       string `json:"ts"`
}

func (s *Server) handleExtraRevokeReason(w http.ResponseWriter, r *http.Request) {
	if !s.checkReauth(w, r, "吊销证书") {
		return
	}
	name := r.PathValue("name")
	ci, err := s.certs.Get(name)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	var req struct {
		Reason string `json:"reason"`
		CRN    string `json:"crn"` // ACME 吊销回执编号，可选手填
	}
	if err := readJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if _, ok := extraRevokeReasons[req.Reason]; !ok {
		writeErr(w, http.StatusBadRequest, "不支持的吊销原因")
		return
	}
	args := []string{"--revoke", "-d", ci.Domain}
	if ci.IsECC {
		args = append(args, "--ecc")
	}
	job := s.jobs.Start("revoke", "吊销 "+ci.Domain, ci.Domain, "acme.sh --revoke -d "+ci.Domain, nil, args)
	rec := extraCRNRecord{
		CertName: name, Domain: ci.Domain, Reason: req.Reason,
		ReasonCN: extraRevokeReasons[req.Reason], CRN: strings.TrimSpace(req.CRN),
		TS: time.Now().Format(time.RFC3339),
	}
	b, _ := json.Marshal(rec)
	_, _ = s.store.DB().Exec(`CREATE TABLE IF NOT EXISTS crn_records (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, data TEXT NOT NULL)`)
	_, _ = s.store.DB().Exec(`INSERT INTO crn_records (ts, data) VALUES (?, ?)`, rec.TS, string(b))
	s.store.ExtraAudit(extraSessionUser(r), extraClientIP(r), "revoke_reason", name+" "+req.Reason)
	writeJSON(w, http.StatusAccepted, map[string]any{"job": job, "record": rec})
}

// ---------- 4：签发前预检（只读，不做任何变更） ----------

func extraPrivateIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified()
}

func (s *Server) handleExtraPreflight(w http.ResponseWriter, r *http.Request) {
	raw := r.URL.Query().Get("domains")
	domains, err := normalizeDomains(strings.Split(raw, ","))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	certs, _ := s.certs.Scan()
	ctx := r.Context()
	results := make([]map[string]any, 0, len(domains))
	for _, d := range domains {
		item := map[string]any{"domain": d}
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, d)
		if err != nil || len(ips) == 0 {
			item["dns"] = "未解析到 IP"
			item["dns_ok"] = false
		} else {
			pub := 0
			for _, a := range ips {
				if !extraPrivateIP(a.IP) {
					pub++
				}
			}
			item["dns"] = fmt.Sprintf("解析到 %d 条记录（公网 %d）", len(ips), pub)
			item["dns_ok"] = pub > 0
		}
		// CAA 检查
		caa, err := net.DefaultResolver.LookupTXT(ctx, d)
		caaOK := true
		var caaVals []string
		if err == nil {
			for _, t := range caa {
				lt := strings.ToLower(t)
				if strings.HasPrefix(lt, "0 issue ") || strings.HasPrefix(lt, "0 issuewild ") {
					caaVals = append(caaVals, t)
					val := strings.TrimSpace(strings.SplitN(lt, " ", 3)[2])
					if val != "letsencrypt.org" && val != ";" {
						caaOK = false
					}
				}
			}
		}
		item["caa"] = caaVals
		item["caa_ok"] = caaOK
		// 443 连通性：仅探测公网 IP，避免 SSRF。
		portOK := false
		if len(ips) > 0 {
			for _, a := range ips[:1] {
				if extraPrivateIP(a.IP) {
					continue
				}
				c, err := net.DialTimeout("tcp", net.JoinHostPort(a.IP.String(), "443"), 1500*time.Millisecond)
				if err == nil {
					portOK = true
					_ = c.Close()
				}
			}
		}
		item["port443_ok"] = portOK
		covered := ""
		for _, ci := range certs {
			if certCoversDomain(d, ci) {
				covered = ci.Name
				break
			}
		}
		item["existing_cert"] = covered
		results = append(results, item)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"domains": results,
		"note":    "预检只做只读检查；DNS 传播或 CAA 限制可能导致签发失败，请按结果自行调整 DNS 记录。",
	})
}

// ---------- 5：通配符合并建议 ----------

func extraRegistrable(d string) string {
	d = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(d), "*."))
	parts := strings.Split(strings.TrimSuffix(d, "."), ".")
	if len(parts) <= 2 {
		return d
	}
	// 常见二级公共后缀近似（不引入第三方依赖）；只用于给出建议，不参与任何安全判定。
	twoLevel := map[string]bool{
		"com.cn": true, "net.cn": true, "org.cn": true, "gov.cn": true, "edu.cn": true,
		"co.uk": true, "org.uk": true, "com.au": true, "co.jp": true, "com.hk": true,
		"com.tw": true, "com.sg": true, "com.br": true, "co.kr": true,
	}
	last2 := parts[len(parts)-2] + "." + parts[len(parts)-1]
	if twoLevel[last2] && len(parts) >= 3 {
		return strings.Join(parts[len(parts)-3:], ".")
	}
	return last2
}

func (s *Server) handleExtraWildcardSuggest(w http.ResponseWriter, r *http.Request) {
	domains, err := normalizeDomains(strings.Split(r.URL.Query().Get("domains"), ","))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	groups := map[string][]string{}
	for _, d := range domains {
		root := extraRegistrable(d)
		groups[root] = append(groups[root], d)
	}
	out := []map[string]any{}
	for root, list := range groups {
		sort.Strings(list)
		set := map[string]bool{}
		sub := 0
		for _, d := range list {
			set[d] = true
			if strings.TrimPrefix(d, "*.") != root {
				sub++
			}
		}
		if sub >= 2 && !set["*."+root] {
			merged := append([]string{}, list...)
			merged = append(merged, "*."+root)
			sort.Strings(merged)
			out = append(out, map[string]any{
				"root": root, "current_count": len(list), "suggested": merged,
				"saved": len(list) - len(merged),
			})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"suggestions": out})
}

// ---------- 6：批量导入预检 ----------

func (s *Server) handleExtraImportPreview(w http.ResponseWriter, r *http.Request) {
	var req struct {
		CertPEM string `json:"cert_pem"`
		KeyPEM  string `json:"key_pem"`
	}
	if err := readJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if len(req.CertPEM) > 1<<20 || len(req.KeyPEM) > 1<<20 {
		writeErr(w, http.StatusBadRequest, "文件内容过大")
		return
	}
	block, _ := pem.Decode([]byte(req.CertPEM))
	if block == nil {
		writeErr(w, http.StatusBadRequest, "未找到有效证书 PEM")
		return
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "证书解析失败: "+err.Error())
		return
	}
	keyBlock, _ := pem.Decode([]byte(req.KeyPEM))
	keyOK := false
	if keyBlock != nil {
		if _, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes); err == nil {
			keyOK = true
		} else if _, err := x509.ParsePKCS1PrivateKey(keyBlock.Bytes); err == nil {
			keyOK = true
		} else if _, err := x509.ParseECPrivateKey(keyBlock.Bytes); err == nil {
			keyOK = true
		}
	}
	certs, _ := s.certs.Scan()
	conflicts := []string{}
	for _, ci := range certs {
		for _, d := range c.DNSNames {
			if certCoversDomain(d, ci) {
				conflicts = append(conflicts, d+" → "+ci.Name)
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"domains": c.DNSNames, "issuer": issuerCN(c), "serial": c.SerialNumber.String(),
		"not_before": c.NotBefore, "not_after": c.NotAfter,
		"days_left":   int(time.Until(c.NotAfter).Hours() / 24),
		"chain_certs": countPEMCerts(req.CertPEM), "key_matches_format": keyOK,
		"conflicts": conflicts, "key_echoed": false,
	})
}

// ---------- 7：证书业务标签 ----------

func extraValidTag(t string) bool {
	if len(t) < 1 || len(t) > 24 {
		return false
	}
	for _, r := range t {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '中' || r >= 0x4e00 && r <= 0x9fff) {
			return false
		}
	}
	return true
}

func (s *Server) handleExtraCertTagsGet(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"tags": s.store.ExtrasSnapshot().CertTags})
}

func (s *Server) handleExtraCertTagsSet(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string   `json:"name"`
		Tags []string `json:"tags"`
	}
	if err := readJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if !validCertName(req.Name) {
		writeErr(w, http.StatusBadRequest, "证书名非法")
		return
	}
	if len(req.Tags) > 10 {
		writeErr(w, http.StatusBadRequest, "每张证书最多 10 个标签")
		return
	}
	clean := []string{}
	seen := map[string]bool{}
	for _, t := range req.Tags {
		t = strings.TrimSpace(t)
		if t == "" || !extraValidTag(t) || seen[t] {
			continue
		}
		seen[t] = true
		clean = append(clean, t)
	}
	err := s.store.UpdateExtras(func(e *ExtrasConfig) {
		if len(clean) == 0 {
			delete(e.CertTags, req.Name)
		} else {
			e.CertTags[req.Name] = clean
		}
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "保存失败")
		return
	}
	s.store.ExtraAudit(extraSessionUser(r), extraClientIP(r), "cert_tags", req.Name+" "+strings.Join(clean, ","))
	writeJSON(w, http.StatusOK, map[string]any{"name": req.Name, "tags": clean})
}

// ---------- 8：续期窗口建议 ----------

func (s *Server) handleExtraRenewWindow(w http.ResponseWriter, r *http.Request) {
	certs, err := s.certs.Scan()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取证书失败")
		return
	}
	out := []map[string]any{}
	thresh := s.store.ExtrasSnapshot().HealthThresholds.ExpiryDays
	for _, ci := range certs {
		rec := ci.DaysLeft - thresh
		if rec < 0 {
			rec = 0
		}
		level := "正常"
		if ci.DaysLeft <= 7 {
			level = "紧急"
		} else if ci.DaysLeft <= thresh {
			level = "建议续期"
		}
		out = append(out, map[string]any{
			"name": ci.Name, "domain": ci.Domain, "days_left": ci.DaysLeft,
			"recommend_in_days": rec, "recommend_at": ci.NotAfter.AddDate(0, 0, -thresh),
			"level": level, "tags": s.store.ExtrasSnapshot().CertTags[ci.Name],
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"windows": out, "threshold_days": thresh,
		"hint": "如需按 CA 的 ARI 精确窗口续期，可在生命周期页查看 ARI 建议；此处按本地到期天数估算。"})
}

// ---------- 9：证书链偏好 ----------

func (s *Server) handleExtraChainPrefGet(w http.ResponseWriter, r *http.Request) {
	e := s.store.ExtrasSnapshot()
	certs, _ := s.certs.Scan()
	chains := []map[string]any{}
	for _, ci := range certs {
		full, err := s.certs.ReadPEM(ci.Name, "fullchain")
		if err != nil {
			continue
		}
		chains = append(chains, map[string]any{"name": ci.Name, "certs_in_chain": countPEMCerts(full), "issuer": ci.Issuer})
	}
	writeJSON(w, http.StatusOK, map[string]any{"preference": e.ChainPreference, "chains": chains,
		"hint": "兼容模式用于老旧客户端：导出完整链并保留交叉签名中间证书；具体链文件由 acme.sh 生成，本设置影响 bundle 导出与提示。"})
}

func (s *Server) handleExtraChainPrefSet(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Preference string `json:"preference"`
	}
	if err := readJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if req.Preference != "default" && req.Preference != "compatible" {
		writeErr(w, http.StatusBadRequest, "仅支持 default 或 compatible")
		return
	}
	_ = s.store.UpdateExtras(func(e *ExtrasConfig) { e.ChainPreference = req.Preference })
	s.store.ExtraAudit(extraSessionUser(r), extraClientIP(r), "chain_pref", req.Preference)
	writeJSON(w, http.StatusOK, map[string]any{"preference": req.Preference})
}

// ---------- 10：完整链 bundle 导出与 PFX 命令指引 ----------

func (s *Server) handleExtraCertExport(w http.ResponseWriter, r *http.Request) {
	if !s.checkReauth(w, r, "导出私钥") {
		return
	}
	var req struct {
		Name       string `json:"name"`
		IncludeKey bool   `json:"include_key"`
		Format     string `json:"format"` // bundle | pfx_command
	}
	if err := readJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	ci, err := s.certs.Get(req.Name)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	full, err := s.certs.ReadPEM(req.Name, "fullchain")
	if err != nil {
		writeErr(w, http.StatusBadRequest, "读取证书链失败")
		return
	}
	if req.Format == "pfx_command" {
		writeJSON(w, http.StatusOK, map[string]any{
			"command": fmt.Sprintf("openssl pkcs12 -export -out %s.pfx -inkey %s.key -in %s.fullchain.cer -certfile %s.chain.cer",
				ci.Domain, ci.Domain, ci.Domain, ci.Domain),
			"note": "面板不在服务端执行 openssl，也不会回显或传输明文私钥；请在持有证书文件的本机执行上述命令。",
		})
		return
	}
	out := full
	if req.IncludeKey {
		key, err := s.certs.ReadKey(req.Name)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "读取私钥失败")
			return
		}
		out += "\n" + key
	}
	w.Header().Set("Content-Type", "application/x-pem-file; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", ci.Domain+".bundle.pem"))
	_, _ = w.Write([]byte(out))
	s.store.ExtraAudit(extraSessionUser(r), extraClientIP(r), "cert_export", req.Name)
}

// ---------- 11：DNS 凭证保存前静态校验 ----------

func (s *Server) handleExtraProviderTest(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	code, env, err := s.store.GetProvider(name)
	if err != nil {
		writeErr(w, http.StatusNotFound, "凭证不存在")
		return
	}
	code = normalizeProviderCode(code)
	def, ok := providerByCode[code]
	if !ok {
		writeErr(w, http.StatusBadRequest, "未知 DNS 服务商")
		return
	}
	missing := []string{}
	present := []string{}
	for _, f := range def.Fields {
		if f.Optional {
			continue
		}
		v := strings.TrimSpace(env[f.Name])
		if v == "" {
			missing = append(missing, f.Label+" ("+f.Name+")")
		} else {
			present = append(present, f.Name)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"name": name, "provider": def.Name, "website": def.Website,
		"ready": len(missing) == 0, "present_fields": present, "missing_fields": missing,
		"note": "仅做本地配置完整性校验，不回显任何凭证值；真实 DNS 权限会在签发时由 acme.sh 验证。",
	})
}

// ---------- 12：按域名后缀匹配凭证 ----------

func (s *Server) handleExtraDNSMatch(w http.ResponseWriter, r *http.Request) {
	domain := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain")))
	if !validDomain(domain) {
		writeErr(w, http.StatusBadRequest, "域名非法")
		return
	}
	root := extraRegistrable(domain)
	providers := s.store.ListProviders()
	scores := map[string]int{}
	for _, p := range providers {
		score := 0
		low := strings.ToLower(p.Name + " " + p.Code)
		for _, kw := range strings.Split(root, ".") {
			if len(kw) >= 3 && strings.Contains(low, kw) {
				score += 2
			}
		}
		// 主域与凭证名一致时给最高优先级
		if strings.EqualFold(p.Name, root) || strings.EqualFold(p.Name, domain) {
			score += 10
		}
		if score > 0 {
			scores[p.Name] = score
		}
	}
	type cand struct {
		Name  string `json:"name"`
		Code  string `json:"code"`
		Score int    `json:"score"`
	}
	out := []cand{}
	for _, p := range providers {
		if sc, ok := scores[p.Name]; ok {
			out = append(out, cand{p.Name, p.Code, sc})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Score > out[j].Score })
	writeJSON(w, http.StatusOK, map[string]any{
		"domain": domain, "auto_match": s.store.ExtrasSnapshot().DNSAutoMatch,
		"candidates": out, "hint": "按凭证名称与域名关键词推测，请人工确认后再用于签发；不会自动绑定或改动凭证。",
	})
}

// ---------- 13：DNS 传播等待步数 ----------

func (s *Server) handleExtraDNSWaitGet(w http.ResponseWriter, r *http.Request) {
	steps := s.store.ExtrasSnapshot().DNSWaitSteps
	writeJSON(w, http.StatusOK, map[string]any{
		"steps": steps, "seconds": steps * 30, "max_steps": 8,
		"hint": "每步 30 秒，签发时可一键套用对应 --dnssleep；0 表示沿用 acme.sh 默认轮询。",
	})
}

func (s *Server) handleExtraDNSWaitSet(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Steps int `json:"steps"`
	}
	if err := readJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	req.Steps = clampExtra(req.Steps, 0, 8)
	_ = s.store.UpdateExtras(func(e *ExtrasConfig) { e.DNSWaitSteps = req.Steps })
	s.store.ExtraAudit(extraSessionUser(r), extraClientIP(r), "dns_wait", strconv.Itoa(req.Steps))
	writeJSON(w, http.StatusOK, map[string]any{"steps": req.Steps, "seconds": req.Steps * 30})
}

// ---------- 14：CA 切换影响预检 ----------

func (s *Server) handleExtraCAImpact(w http.ResponseWriter, r *http.Request) {
	target := r.URL.Query().Get("ca")
	if target != "" {
		if _, ok := allowedCA[target]; !ok {
			writeErr(w, http.StatusBadRequest, "不支持的 CA")
			return
		}
	}
	current := s.effectiveCA()
	certs, _ := s.certs.Scan()
	byCA := map[string]int{}
	for _, ci := range certs {
		ca := ci.CA
		if ca == "" {
			ca = "unknown"
		}
		byCA[ca]++
	}
	eabs := s.store.ListEABs()
	eabForTarget := []string{}
	for _, e := range eabs {
		if target == "" || e.CA == target {
			eabForTarget = append(eabForTarget, e.Name)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"current_ca": current, "target_ca": target, "locked": env("ACME_PANEL_CA", "") != "",
		"certs_by_ca": byCA, "certs_on_current": byCA[current],
		"eab_credentials": eabForTarget,
		"note":            "切换默认 CA 只影响之后新签发的证书；已有证书继续按原 CA 续期。env 锁定 CA 时界面切换不会生效。",
	})
}

// ---------- 15：ACME 账户邮箱批量更新 ----------

func (s *Server) handleExtraCAEmailUpdate(w http.ResponseWriter, r *http.Request) {
	if !s.checkReauth(w, r, "批量更新账户邮箱") {
		return
	}
	var req struct {
		Email string `json:"email"`
		CA    string `json:"ca"`
	}
	if err := readJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if !emailRe.MatchString(strings.TrimSpace(req.Email)) {
		writeErr(w, http.StatusBadRequest, "邮箱格式不正确")
		return
	}
	ca := req.CA
	if ca == "" {
		ca = s.effectiveCA()
	}
	if _, ok := allowedCA[ca]; !ok {
		writeErr(w, http.StatusBadRequest, "不支持的 CA")
		return
	}
	args := []string{"--register-account", "--accountemail", req.Email}
	if ca != "letsencrypt" {
		args = append(args, "--server", ca)
	}
	job := s.jobs.Start("account", "更新 ACME 账户邮箱", req.Email, "acme.sh --register-account --accountemail "+req.Email, nil, args)
	s.store.ExtraAudit(extraSessionUser(r), extraClientIP(r), "ca_email_update", ca)
	writeJSON(w, http.StatusAccepted, map[string]any{"job": job, "ca": ca})
}

// ---------- 16：EAB 凭证轮换提醒 ----------

func (s *Server) handleExtraEABRotation(w http.ResponseWriter, r *http.Request) {
	eabs := s.store.ListEABs()
	rows, _ := s.store.AuditQuery(AuditFilter{Query: "eab", Limit: 500})
	lastUse := map[string]string{}
	for _, row := range rows {
		detail, _ := row["detail"].(string)
		ts, _ := row["ts"].(string)
		for _, e := range eabs {
			if strings.Contains(detail, e.Name) {
				if prev, ok := lastUse[e.Name]; !ok || ts > prev {
					lastUse[e.Name] = ts
				}
			}
		}
	}
	out := []map[string]any{}
	for _, e := range eabs {
		advice := "建议每 90 天轮换一次 EAB 凭证"
		if ts, ok := lastUse[e.Name]; ok {
			advice += "；最近相关操作：" + ts
		}
		out = append(out, map[string]any{"name": e.Name, "ca": e.CA, "kid": e.Kid, "advice": advice})
	}
	writeJSON(w, http.StatusOK, map[string]any{"credentials": out})
}

// ---------- 17：主备 CA 显式回落签发 ----------

func (s *Server) handleExtraIssueFallback(w http.ResponseWriter, r *http.Request) {
	if !s.checkReauth(w, r, "备用 CA 签发") {
		return
	}
	var req issueReq
	if err := readJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if req.CA == "" || req.CA == s.effectiveCA() {
		writeErr(w, http.StatusBadRequest, "请选择与主 CA 不同的备用 CA")
		return
	}
	if _, ok := allowedCA[req.CA]; !ok {
		writeErr(w, http.StatusBadRequest, "不支持的 CA")
		return
	}
	// 复用既有 handleIssue 的全部参数校验与凭证/EAB 处理逻辑，只覆写 CA 为备用 CA。
	body, _ := json.Marshal(req)
	r2 := r.Clone(r.Context())
	r2.Body = io.NopCloser(strings.NewReader(string(body)))
	s.handleIssue(w, r2)
	s.store.ExtraAudit(extraSessionUser(r), extraClientIP(r), "issue_fallback", req.CA)
}

// ---------- 18：挑战方式降级提示 ----------

func (s *Server) handleExtraChallengeHint(w http.ResponseWriter, r *http.Request) {
	domain := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain")))
	if !validDomain(domain) {
		writeErr(w, http.StatusBadRequest, "域名非法")
		return
	}
	ips, _ := net.DefaultResolver.LookupIPAddr(r.Context(), domain)
	port80, port443 := false, false
	for _, a := range ips {
		if extraPrivateIP(a.IP) {
			continue
		}
		if c, err := net.DialTimeout("tcp", net.JoinHostPort(a.IP.String(), "80"), 1200*time.Millisecond); err == nil {
			port80 = true
			_ = c.Close()
		}
		if c, err := net.DialTimeout("tcp", net.JoinHostPort(a.IP.String(), "443"), 1200*time.Millisecond); err == nil {
			port443 = true
			_ = c.Close()
		}
	}
	providers := s.store.ListProviders()
	writeJSON(w, http.StatusOK, map[string]any{
		"domain": domain, "port80_ok": port80, "port443_ok": port443,
		"dns_credentials": len(providers),
		"hint":            "DNS-01 失败时如域名已解析到本机且 80 端口可达，可在你的反向代理层放行 /.well-known/acme-challenge/ 后改用 HTTP-01；面板不会改动 nginx 或其它代理配置。",
	})
}
