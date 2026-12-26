package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/smtp"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// ---------------- 事件与渠道目录 ----------------

type NotifyEvent struct {
	Code string `json:"code"`
	Name string `json:"name"`
}

var notifyEvents = []NotifyEvent{
	{"cert_issued", "签发成功"},
	{"issue_failed", "签发失败"},
	{"cert_renewed", "续期成功"},
	{"renew_failed", "续期失败"},
	{"cert_expiring", "证书临期（≤30 天，每天一次）"},
	{"cert_revoked", "证书吊销"},
	{"cert_removed", "证书移除"},
	{"cert_deployed", "证书部署"},
	{"action_failed", "吊销 / 移除 / 部署失败"},
	{"cert_synced", "证书同步成功"},
	{"sync_failed", "证书同步失败"},
	{"security_alert", "安全告警（私钥查看 / 改密 / 登录锁定）"},
	{"update_available", "面板新版本（自动检测发现）"},
	{"backup_failed", "自动备份失败（含补跑耗尽）"},
	{"tls_probe_mismatch", "同步后线上证书指纹不一致"},
	{"drift_detected", "配置漂移巡检发现异常"},
}

var notifyEventCodes = func() map[string]bool {
	m := map[string]bool{}
	for _, e := range notifyEvents {
		m[e.Code] = true
	}
	return m
}()

type NotifierField struct {
	Key         string   `json:"key"`
	Label       string   `json:"label"`
	Placeholder string   `json:"placeholder,omitempty"`
	Type        string   `json:"type"` // text | email | select
	Options     []string `json:"options,omitempty"`
}

type NotifierKind struct {
	Code           string          `json:"code"`
	Name           string          `json:"name"`
	NeedTarget     bool            `json:"need_target"`
	NeedSecret     bool            `json:"need_secret"`
	OptionalSecret bool            `json:"optional_secret"` // 展示密钥输入框但允许留空（如无认证 SMTP 中继）
	TargetLabel    string          `json:"target_label"`
	SecretLabel    string          `json:"secret_label"`
	Hint           string          `json:"hint"`
	Fields         []NotifierField `json:"fields,omitempty"`
}

var notifierKinds = []NotifierKind{
	{Code: "gotify", Name: "Gotify", NeedTarget: true, NeedSecret: true, TargetLabel: "服务地址", SecretLabel: "应用 Token", Hint: "例如 https://push.example.com，面板会 POST /message?token=..."},
	{Code: "generic", Name: "通用 Webhook", NeedTarget: true, TargetLabel: "完整 URL", SecretLabel: "Bearer Token（可选）", Hint: "POST JSON：{title, message, event, time, level}"},
	{Code: "generic_hmac", Name: "通用 Webhook（HMAC 签名）", NeedTarget: true, NeedSecret: true, TargetLabel: "完整 URL", SecretLabel: "HMAC 密钥", Hint: "POST JSON，附 X-ACMESH-Panel-Timestamp 与 X-ACMESH-Panel-Signature: sha256=<hex>"},
	{Code: "serverchan", Name: "Server 酱³", NeedSecret: true, SecretLabel: "SendKey", Hint: "通过 sctapi.ftqq.com 发送微信通知"},
	{Code: "dingtalk", Name: "钉钉群机器人", NeedTarget: true, NeedSecret: true, TargetLabel: "Webhook 完整 URL", SecretLabel: "加签 Secret（可选）", Hint: "支持加签与不加签两种模式"},
	{Code: "feishu", Name: "飞书群机器人", NeedTarget: true, NeedSecret: true, TargetLabel: "Webhook 完整 URL", SecretLabel: "签名密钥（可选）", Hint: "支持签名校验"},
	{Code: "bark", Name: "Bark (iOS)", NeedSecret: true, SecretLabel: "Bark Key", Hint: "通过 api.day.app 推送到 iPhone"},
	{Code: "telegram", Name: "Telegram 机器人", NeedTarget: true, NeedSecret: true, TargetLabel: "Chat ID", SecretLabel: "Bot Token", Hint: "通过 api.telegram.org 发送，需先把机器人拉进群或发起对话"},
	{Code: "wecom", Name: "企业微信群机器人", NeedTarget: true, TargetLabel: "Webhook 完整 URL", Hint: "从群机器人的 Webhook 地址复制，面板会 POST markdown 消息"},
	{
		Code: "smtp", Name: "SMTP 邮件", NeedTarget: true, OptionalSecret: true,
		TargetLabel: "SMTP 主机（ host:port，端口可省略）", SecretLabel: "SMTP 密码 / 应用专用密码（无认证可留空）",
		Hint: "STARTTLS 默认端口 587，SSL/TLS 默认 465；无加密仅建议用于本机中继。",
		Fields: []NotifierField{
			{Key: "user", Label: "SMTP 用户名", Placeholder: "通常是邮箱地址；无认证可留空", Type: "text"},
			{Key: "from", Label: "发件邮箱", Placeholder: "alerts@example.com", Type: "email"},
			{Key: "to", Label: "收件邮箱", Placeholder: "you@example.com，多个用逗号分隔", Type: "text"},
			{Key: "tls", Label: "加密方式", Type: "select", Options: []string{"starttls", "tls", "none"}},
		},
	},
}

var notifierKindByCode = func() map[string]NotifierKind {
	m := map[string]NotifierKind{}
	for _, k := range notifierKinds {
		m[k.Code] = k
	}
	return m
}()

// ---------------- 发送引擎 ----------------

type NotifyMessage struct {
	Title   string `json:"title"`
	Message string `json:"message"`
	Event   string `json:"event"`
	Time    string `json:"time"`
	Level   string `json:"level"` // info | warn | error
}

type NotifyEngine struct {
	store  *Store
	client *http.Client
}

// dialIPKey 让 post 把「已校验过的 IP」传给 DialContext，避免校验与连接各解析一次 DNS
// 造成 DNS rebinding（校验时公网、连接时内网）。
type dialIPKey struct{}

func NewNotifyEngine(store *Store) *NotifyEngine {
	return &NotifyEngine{
		store: store,
		client: &http.Client{
			Timeout: 10 * time.Second,
			// Webhook 不做重定向：safeURL 只校验了初始 URL，跟随 307/308 会把
			// 请求（含 body）带到未校验的地址，形成 SSRF。通知场景不需要跳转。
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					if ip, ok := ctx.Value(dialIPKey{}).(net.IP); ok {
						_, port, err := net.SplitHostPort(addr)
						if err != nil {
							return nil, err
						}
						return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(
							ctx, network, net.JoinHostPort(ip.String(), port))
					}
					return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, addr)
				},
			},
		},
	}
}

// Send 向所有订阅了 event 的已启用渠道推送。返回成功发送数。
// v0.1.71：维护窗口内暂停自动通知；关键安全事件按配置可放行。
// 手动「发送测试」走 SendTest，不受静默窗口影响。
func (e *NotifyEngine) Send(event, title, message string) int {
	if !notifyEventCodes[event] {
		return 0
	}
	q := e.store.Snapshot().QuietHours
	if inQuietWindow(q, time.Now()) && !quietAllows(q, event) {
		log.Printf("通知静默：跳过事件 %s（%s）", event, title)
		return 0
	}
	title, message = extraRenderNotify(e.store, title, message, event, "")
	msg := NotifyMessage{
		Title:   title,
		Message: message,
		Event:   event,
		Time:    time.Now().Format(time.RFC3339),
		Level:   levelForEvent(event),
	}
	sent := 0
	for _, view := range extraAllowedNotifiers(e.store, event, e.store.ListNotifiers()) {
		if !view.Enabled {
			continue
		}
		has := false
		for _, ev := range view.Events {
			if ev == event {
				has = true
				break
			}
		}
		if !has {
			continue
		}
		n, err := e.store.GetNotifier(view.ID)
		if err != nil {
			log.Printf("通知渠道 %s 读取失败: %v", view.Name, err)
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		err = e.sendOne(ctx, n, msg)
		cancel()
		if err != nil {
			log.Printf("通知渠道 %s 推送失败: %v", n.Name, err)
			e.store.AddNotifyFailure(n, msg, err)
		} else {
			sent++
			e.store.ClearNotifyFailure(n.ID, msg.Event, msg.Title)
		}
	}
	return sent
}

// SendTest 忽略事件订阅，直接测试某个渠道是否可用。
func (e *NotifyEngine) SendTest(n Notifier) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return e.sendOne(ctx, n, NotifyMessage{
		Title:   "✅ acmesh-panel 通知测试",
		Message: "如果你收到这条消息，说明通知渠道配置正确。\n时间：" + time.Now().Format(time.RFC3339),
		Event:   "test",
		Time:    time.Now().Format(time.RFC3339),
		Level:   "info",
	})
}

func levelForEvent(event string) string {
	switch event {
	case "issue_failed", "renew_failed", "action_failed", "security_alert", "backup_failed",
		"tls_probe_mismatch", "drift_detected":
		return "error"
	case "cert_expiring", "cert_revoked", "cert_removed", "update_available":
		return "warn"
	default:
		return "info"
	}
}

func (e *NotifyEngine) sendOne(ctx context.Context, n Notifier, msg NotifyMessage) error {
	def, ok := notifierKindByCode[n.Kind]
	if !ok {
		return fmt.Errorf("未知通知渠道类型: %s", n.Kind)
	}
	if def.NeedTarget && n.Target == "" {
		return fmt.Errorf("%s 缺少目标地址", def.Name)
	}
	if def.NeedSecret && n.Secret == "" {
		return fmt.Errorf("%s 缺少密钥", def.Name)
	}

	switch n.Kind {
	case "gotify":
		base, err := safeURL(n.Target)
		if err != nil {
			return err
		}
		u := *base
		u.Path = strings.TrimSuffix(u.Path, "/") + "/message"
		q := u.Query()
		q.Set("token", n.Secret)
		u.RawQuery = q.Encode()
		endpoint := u.String()
		payload := map[string]any{
			"title":    msg.Title,
			"message":  msg.Message,
			"priority": priorityFor(msg.Level),
			"extras": map[string]any{
				"client::display": map[string]string{"contentType": "text/markdown"},
			},
		}
		return e.postJSON(ctx, endpoint, payload, nil)

	case "generic":
		endpoint, err := safeURL(n.Target)
		if err != nil {
			return err
		}
		var headers map[string]string
		if n.Secret != "" {
			headers = map[string]string{"Authorization": "Bearer " + n.Secret}
		}
		return e.postJSON(ctx, endpoint.String(), msg, headers)

	case "generic_hmac":
		endpoint, err := safeURL(n.Target)
		if err != nil {
			return err
		}
		body, err := json.Marshal(msg)
		if err != nil {
			return err
		}
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		return e.post(ctx, endpoint.String(), body, genericHMACHeaders(n.Secret, ts, body))

	case "serverchan":
		endpoint := "https://sctapi.ftqq.com/" + url.PathEscape(n.Secret) + ".send"
		form := url.Values{}
		form.Set("title", msg.Title)
		form.Set("desp", msg.Message)
		return e.postForm(ctx, endpoint, form)

	case "dingtalk":
		endpoint, err := signedWebhook(n.Target, n.Secret)
		if err != nil {
			return err
		}
		payload := map[string]any{
			"msgtype": "markdown",
			"markdown": map[string]string{
				"title": msg.Title,
				"text":  "### " + msg.Title + "\n\n" + strings.ReplaceAll(msg.Message, "\n", "\n\n"),
			},
		}
		return e.postJSON(ctx, endpoint, payload, nil)

	case "feishu":
		endpoint, err := signedWebhook(n.Target, n.Secret)
		if err != nil {
			return err
		}
		payload := map[string]any{
			"msg_type": "text",
			"content":  map[string]string{"text": msg.Title + "\n" + msg.Message},
		}
		return e.postJSON(ctx, endpoint, payload, nil)

	case "bark":
		endpoint := "https://api.day.app/" + url.PathEscape(n.Secret) + "/" +
			url.PathEscape(msg.Title) + "/" + url.PathEscape(msg.Message)
		return e.postJSON(ctx, endpoint, map[string]any{}, nil)

	case "telegram":
		// Bot Token 属于凭证，放在路径里；Chat ID 是目标。两端都做转义，
		// 域名固定为 Telegram 官方 API，避免 Secret 被发往任意主机。
		endpoint := "https://api.telegram.org/bot" + url.PathEscape(n.Secret) + "/sendMessage"
		payload := map[string]any{
			"chat_id": n.Target,
			"text":    msg.Title + "\n" + msg.Message,
		}
		return e.postJSON(ctx, endpoint, payload, nil)

	case "wecom":
		// 企业微信 Webhook 的 key 本身就在 URL 里，必须走 safeURL 做 SSRF 校验。
		endpoint, err := safeURL(n.Target)
		if err != nil {
			return err
		}
		payload := map[string]any{
			"msgtype": "markdown",
			"markdown": map[string]string{
				"content": "### " + msg.Title + "\n\n" + strings.ReplaceAll(msg.Message, "\n", "\n\n"),
			},
		}
		return e.postJSON(ctx, endpoint.String(), payload, nil)

	case "smtp":
		return e.sendSMTP(ctx, n, msg)
	}
	return fmt.Errorf("不支持的通知类型: %s", n.Kind)
}

// smtpTarget 解析 host[:port]，端口省略时按加密方式给默认值。
func smtpTarget(target, tlsMode string) (string, string, error) {
	value := strings.TrimSpace(target)
	if strings.ContainsAny(value, " \t\r\n/@?#") {
		return "", "", fmt.Errorf("SMTP 主机格式错误：只填 host 或 host:port，不要带 http:// 等前缀")
	}
	host, port := value, ""
	if strings.HasPrefix(value, "[") {
		end := strings.Index(value, "]")
		if end < 0 {
			return "", "", fmt.Errorf("SMTP IPv6 地址缺少右方括号")
		}
		host = value[1:end]
		if rest := strings.TrimSpace(value[end+1:]); rest != "" {
			if !strings.HasPrefix(rest, ":") {
				return "", "", fmt.Errorf("SMTP 主机格式错误")
			}
			port = rest[1:]
		}
	} else if i := strings.LastIndex(value, ":"); i > 0 {
		host, port = value[:i], value[i+1:]
	}
	if host == "" || len(host) > 253 || strings.Contains(host, ":") && net.ParseIP(host) == nil {
		return "", "", fmt.Errorf("SMTP 主机格式错误：IPv6 请用 [地址]:端口")
	}
	for _, r := range host {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_' || r == ':') {
			return "", "", fmt.Errorf("SMTP 主机包含非法字符")
		}
	}
	if port == "" {
		port = "587"
		if tlsMode == "tls" {
			port = "465"
		}
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return "", "", fmt.Errorf("SMTP 端口需在 1～65535 之间")
	}
	return host, net.JoinHostPort(host, port), nil
}

// normalizedNotifierFields 只保留该渠道类型允许的字段，避免把任意 JSON 塞进加密记录。
func normalizedNotifierFields(kind string, in map[string]string) (map[string]string, error) {
	out := map[string]string{}
	if kind != "smtp" {
		return out, nil
	}
	for _, key := range []string{"user", "from", "to", "tls"} {
		v := strings.TrimSpace(in[key])
		if len(v) > 254 || strings.ContainsAny(v, "\r\n") {
			return nil, fmt.Errorf("SMTP 字段 %s 过长或包含换行", key)
		}
		out[key] = v
	}
	if out["tls"] == "" {
		out["tls"] = "starttls"
	}
	if out["tls"] != "starttls" && out["tls"] != "tls" && out["tls"] != "none" {
		return nil, fmt.Errorf("SMTP 加密方式必须为 starttls / tls / none")
	}
	if out["from"] != "" && !emailRe.MatchString(out["from"]) {
		return nil, fmt.Errorf("发件邮箱格式不合法")
	}
	for _, rcpt := range strings.Split(out["to"], ",") {
		v := strings.TrimSpace(rcpt)
		if v != "" && !emailRe.MatchString(v) {
			return nil, fmt.Errorf("收件邮箱格式不合法: %s", v)
		}
	}
	return out, nil
}

// smtpMessage 组装带 UTF-8 标题与 base64 正文的纯文本邮件；所有头字段先校验，
// 不接受 CRLF，避免把通知正文拼进邮件头造成注入。
func smtpMessage(msg NotifyMessage, from string, recipients []string) ([]byte, error) {
	if !emailRe.MatchString(from) {
		return nil, fmt.Errorf("发件邮箱格式不合法")
	}
	for _, rcpt := range recipients {
		if !emailRe.MatchString(rcpt) {
			return nil, fmt.Errorf("收件邮箱格式不合法: %s", rcpt)
		}
	}
	subject := base64.StdEncoding.EncodeToString([]byte(msg.Title))
	body := fmt.Sprintf("%s\r\n\r\n%s\r\n\r\n时间：%s\r\n事件：%s", msg.Title, msg.Message, msg.Time, msg.Event)
	encoded := base64.StdEncoding.EncodeToString([]byte(body))
	var wrapped strings.Builder
	for len(encoded) > 76 {
		wrapped.WriteString(encoded[:76])
		wrapped.WriteString("\r\n")
		encoded = encoded[76:]
	}
	wrapped.WriteString(encoded)
	head := "From: <" + from + ">\r\n" +
		"To: " + strings.Join(recipients, ", ") + "\r\n" +
		"Subject: =?utf-8?B?" + subject + "?=\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: text/plain; charset=UTF-8\r\n" +
		"Content-Transfer-Encoding: base64\r\n\r\n"
	return []byte(head + wrapped.String() + "\r\n"), nil
}

func (e *NotifyEngine) sendSMTP(ctx context.Context, n Notifier, msg NotifyMessage) error {
	f := n.Fields
	user, from, to, tlsMode := f["user"], f["from"], f["to"], f["tls"]
	if tlsMode == "" {
		tlsMode = "starttls"
	}
	if tlsMode != "starttls" && tlsMode != "tls" && tlsMode != "none" {
		return fmt.Errorf("SMTP 加密方式必须为 starttls / tls / none")
	}
	if strings.ContainsAny(user+from+to+n.Secret, "\r\n") {
		return fmt.Errorf("SMTP 字段不能包含换行")
	}
	if n.Secret != "" && user == "" {
		return fmt.Errorf("填写 SMTP 密码时必须同时填写用户名")
	}
	recipients := []string{}
	for _, item := range strings.Split(to, ",") {
		if v := strings.TrimSpace(item); v != "" {
			recipients = append(recipients, v)
		}
	}
	if len(recipients) == 0 {
		return fmt.Errorf("请填写收件邮箱")
	}
	host, addr, err := smtpTarget(n.Target, tlsMode)
	if err != nil {
		return err
	}
	mail, err := smtpMessage(msg, from, recipients)
	if err != nil {
		return err
	}

	var conn net.Conn
	if tlsMode == "tls" {
		d := &tls.Dialer{Config: &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}}
		conn, err = d.DialContext(ctx, "tcp", addr)
	} else {
		conn, err = (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return fmt.Errorf("连接 SMTP 服务器失败: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	client, err := smtp.NewClient(conn, host)
	if err != nil {
		return fmt.Errorf("SMTP 握手失败: %v", err)
	}
	defer func() { _ = client.Quit() }()
	if tlsMode == "starttls" {
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return fmt.Errorf("SMTP 服务器不支持 STARTTLS，请改用 SSL/TLS 或本机无加密中继")
		}
		if err := client.StartTLS(&tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}); err != nil {
			return fmt.Errorf("SMTP STARTTLS 失败: %v", err)
		}
	}
	if n.Secret != "" {
		if ok, _ := client.Extension("AUTH"); !ok {
			return fmt.Errorf("SMTP 服务器不支持 AUTH")
		}
		if err := client.Auth(smtp.PlainAuth("", user, n.Secret, host)); err != nil {
			return fmt.Errorf("SMTP 认证失败: %v", err)
		}
	}
	if err := client.Mail(from); err != nil {
		return err
	}
	for _, rcpt := range recipients {
		if err := client.Rcpt(rcpt); err != nil {
			return err
		}
	}
	w, err := client.Data()
	if err != nil {
		return err
	}
	if _, err := io.WriteString(w, string(mail)); err != nil {
		_ = w.Close()
		return err
	}
	return w.Close()
}

func priorityFor(level string) int {
	switch level {
	case "error":
		return 8
	case "warn":
		return 5
	default:
		return 3
	}
}

// blockedTargetIP 拒绝私网/环回/链路本地/云元数据等地址，防止 Webhook 变成 SSRF 入口。
func blockedTargetIP(ip net.IP) bool {
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast()
}

// allowLocalWebhook 仅供本地端到端测试显式开启，默认关闭。
func allowLocalWebhook() bool {
	v := os.Getenv("ACME_PANEL_ALLOW_LOCAL_WEBHOOK")
	return v == "1" || strings.EqualFold(v, "true") || strings.EqualFold(v, "yes")
}

// safeURL 只允许 http(s)，并拒绝指向内网 / 元数据服务的地址（防 SSRF）。
func safeURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("URL 格式错误: %v", err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("Webhook 地址必须是完整的 http(s) URL")
	}
	if allowLocalWebhook() {
		return u, nil
	}
	host := u.Hostname()
	if ip := net.ParseIP(host); ip != nil {
		if blockedTargetIP(ip) {
			return nil, fmt.Errorf("Webhook 地址不能指向本机或内网 IP")
		}
		return u, nil
	}
	ips, err := net.LookupIP(host)
	if err != nil || len(ips) == 0 {
		return nil, fmt.Errorf("Webhook 域名无法解析: %s", host)
	}
	for _, ip := range ips {
		if blockedTargetIP(ip) {
			return nil, fmt.Errorf("Webhook 域名解析到内网地址，已拒绝")
		}
	}
	return u, nil
}

// safeResolvedIP 返回 safeURL 校验时实际使用的 IP，供 post 固定连接目标，
// 消除校验与连接两次 DNS 解析之间的 rebinding 窗口。
// 返回 nil 表示由 Transport 正常解析（仅本地测试开关开启时）。
func safeResolvedIP(u *url.URL) (net.IP, error) {
	if allowLocalWebhook() {
		return nil, nil
	}
	host := u.Hostname()
	if ip := net.ParseIP(host); ip != nil {
		return ip, nil
	}
	ips, err := net.LookupIP(host)
	if err != nil || len(ips) == 0 {
		return nil, fmt.Errorf("Webhook 域名无法解析: %s", host)
	}
	for _, ip := range ips {
		if blockedTargetIP(ip) {
			return nil, fmt.Errorf("Webhook 域名解析到内网地址，已拒绝")
		}
	}
	return ips[0], nil
}

// genericHMACHeaders 生成通用 Webhook 的验签头：HMAC-SHA256(timestamp + "." + body)。
// 抽出成纯函数，便于测试接收方能否用同一密钥复算签名。
func genericHMACHeaders(secret, ts string, body []byte) map[string]string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(ts + "." + string(body)))
	return map[string]string{
		"Content-Type":             "application/json",
		"X-ACMESH-Panel-Timestamp": ts,
		"X-ACMESH-Panel-Signature": "sha256=" + hex.EncodeToString(mac.Sum(nil)),
	}
}

// signedWebhook 为钉钉/飞书追加 timestamp + sign（Secret 为空时原样返回）。
func signedWebhook(webhook, secret string) (string, error) {
	u, err := safeURL(webhook)
	if err != nil {
		return "", err
	}
	if secret == "" {
		return u.String(), nil
	}
	ts := strconv.FormatInt(time.Now().UnixMilli(), 10)
	h := hmac.New(sha256.New, []byte(secret))
	_, _ = h.Write([]byte(ts + "\n" + secret))
	sig := base64.StdEncoding.EncodeToString(h.Sum(nil))
	q := u.Query()
	q.Set("timestamp", ts)
	q.Set("sign", sig)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func (e *NotifyEngine) postJSON(ctx context.Context, endpoint string, payload any, headers map[string]string) error {
	b, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	h := map[string]string{"Content-Type": "application/json"}
	for k, v := range headers {
		h[k] = v
	}
	return e.post(ctx, endpoint, b, h)
}

func (e *NotifyEngine) postForm(ctx context.Context, endpoint string, form url.Values) error {
	return e.post(ctx, endpoint, []byte(form.Encode()), map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	})
}

func (e *NotifyEngine) post(ctx context.Context, endpoint string, body []byte, headers map[string]string) error {
	u, err := safeURL(endpoint)
	if err != nil {
		return err
	}
	fixedIP, err := safeResolvedIP(u)
	if err != nil {
		return err
	}
	if fixedIP != nil {
		// 保留 URL 里的 Host 头（证书/虚拟主机的 SNI 依赖它），只把连接目标钉在已校验的 IP。
		ctx = context.WithValue(ctx, dialIPKey{}, fixedIP)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	return nil
}

// ---------------- 由任务 / 定时检查触发 ----------------

// eventForJob 根据任务类型与结果决定推送哪个事件。
func eventForJob(j *Job) string {
	// 未到续期时间而跳过：不是失败，也不推送通知（自动调度尤其要保持静默）。
	if j.Status == "skipped" {
		return ""
	}
	failed := j.Status == "failed" || j.Status == "canceled"
	switch j.Kind {
	case "issue":
		if failed {
			return "issue_failed"
		}
		return "cert_issued"
	case "renew", "cron":
		if failed {
			return "renew_failed"
		}
		return "cert_renewed"
	case "revoke":
		if failed {
			return "action_failed"
		}
		return "cert_revoked"
	case "remove":
		if failed {
			return "action_failed"
		}
		return "cert_removed"
	case "install":
		if failed {
			return "action_failed"
		}
		return "cert_deployed"
	}
	return ""
}

func (e *NotifyEngine) OnJob(j *Job) {
	event := eventForJob(j)
	if event == "" {
		return
	}
	domain := j.Domain
	if domain == "" {
		domain = "全部证书"
	}
	icon := "✅"
	if j.Status == "failed" || j.Status == "canceled" {
		icon = "❌"
	} else if j.Status == "success" && j.Kind == "cron" {
		icon = "🔁"
	}
	titles := map[string]string{
		"cert_issued":   "证书签发成功",
		"issue_failed":  "证书签发失败",
		"cert_renewed":  "证书续期完成",
		"renew_failed":  "证书续期失败",
		"cert_revoked":  "证书已吊销",
		"cert_removed":  "证书已移除",
		"cert_deployed": "证书已部署",
	}
	label := titles[event]
	if label == "" {
		label = j.Title
	}
	title := icon + " " + label + " · " + domain

	var b strings.Builder
	fmt.Fprintf(&b, "**任务**：%s\n", j.Title)
	fmt.Fprintf(&b, "**域名**：%s\n", domain)
	fmt.Fprintf(&b, "**状态**：%s\n", j.Status)
	fmt.Fprintf(&b, "**时间**：%s\n", j.Ended.Format("2006-01-02 15:04:05"))
	if j.Error != "" {
		fmt.Fprintf(&b, "**错误**：%s\n", j.Error)
	}
	lines := j.logs
	if len(lines) > 6 {
		lines = lines[len(lines)-6:]
	}
	if len(lines) > 0 {
		b.WriteString("\n```\n")
		b.WriteString(strings.Join(lines, "\n"))
		b.WriteString("\n```")
	}
	e.Send(event, title, b.String())
}

// CheckExpiring 每天对临期证书提醒一次（去重状态存在 state.json）。
func (e *NotifyEngine) CheckExpiring(certs []CertInfo) {
	day := time.Now().UTC().Format("2006-01-02")
	for _, c := range certs {
		if c.Status == "expired" || c.DaysLeft > 30 || c.DaysLeft < 0 {
			continue
		}
		if e.store.NotifiedToday(c.Name, day) {
			continue
		}
		e.Send("cert_expiring", fmt.Sprintf("⚠ 证书临期 · %s", c.Domain), fmt.Sprintf(
			"**域名**：%s\n**剩余**：%d 天\n**到期时间**：%s\n**签发者**：%s\n\n请及时续期。",
			c.Domain, c.DaysLeft, c.NotAfter.Format("2006-01-02 15:04:05"), c.Issuer))
		_ = e.store.MarkNotified(c.Name, day)
	}
}
