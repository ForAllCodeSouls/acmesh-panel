package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestSMTPTargetAndFields(t *testing.T) {
	cases := []struct {
		target  string
		tlsMode string
		addr    string
		bad     bool
	}{
		{"smtp.example.com", "starttls", "smtp.example.com:587", false},
		{"smtp.example.com:465", "tls", "smtp.example.com:465", false},
		{"[2001:db8::1]", "tls", "[2001:db8::1]:465", false},
		{"https://smtp.example.com", "starttls", "", true},
		{"smtp.example.com:70000", "starttls", "", true},
		{"smtp.example.com:abc", "starttls", "", true},
	}
	for _, c := range cases {
		host, addr, err := smtpTarget(c.target, c.tlsMode)
		if c.bad {
			if err == nil {
				t.Errorf("target %q 应被拒绝，得到 host=%q addr=%q", c.target, host, addr)
			}
			continue
		}
		if err != nil || addr != c.addr {
			t.Errorf("target %q: got addr=%q err=%v, want %q", c.target, addr, err, c.addr)
		}
	}

	fields, err := normalizedNotifierFields("smtp", map[string]string{
		"from": "alerts@example.net", "to": "a@example.net, b@example.net",
	})
	if err != nil || fields["tls"] != "starttls" || fields["from"] != "alerts@example.net" {
		t.Fatalf("默认字段错误: %#v err=%v", fields, err)
	}
	if _, err := normalizedNotifierFields("smtp", map[string]string{"from": "bad\r\nBcc: x@example.net"}); err == nil {
		t.Fatal("含换行的字段必须被拒绝")
	}
	if _, err := normalizedNotifierFields("smtp", map[string]string{"tls": "ssl"}); err == nil {
		t.Fatal("未知加密方式必须被拒绝")
	}
	other, err := normalizedNotifierFields("generic", map[string]string{"from": "x@example.net"})
	if err != nil || len(other) != 0 {
		t.Fatalf("非 SMTP 渠道不应携带额外字段: %#v err=%v", other, err)
	}
}

func TestSMTPMessageEncoding(t *testing.T) {
	msg := NotifyMessage{
		Title:   "证书临期",
		Message: "域名 example.net 还有 7 天到期",
		Event:   "cert_expiring",
		Time:    "2026-11-30T10:00:00+08:00",
	}
	raw, err := smtpMessage(msg, "alerts@example.net", []string{"a@example.net"})
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if !strings.Contains(text, "Subject: =?utf-8?B?") || !strings.Contains(text, "Content-Transfer-Encoding: base64") {
		t.Fatalf("邮件头缺少 UTF-8 主题或 base64 声明: %s", text)
	}
	body := strings.SplitN(text, "\r\n\r\n", 2)[1]
	body = strings.ReplaceAll(body, "\r\n", "")
	decoded, err := base64.StdEncoding.DecodeString(body)
	if err != nil {
		t.Fatalf("正文不是合法 base64: %v", err)
	}
	if !strings.Contains(string(decoded), msg.Title) || !strings.Contains(string(decoded), msg.Message) {
		t.Fatalf("解码后缺少正文: %s", decoded)
	}
	if _, err := smtpMessage(msg, "bad\r\nBcc: x@example.net", []string{"a@example.net"}); err == nil {
		t.Fatal("发件人含换行必须被拒绝")
	}
}

func TestSMTPSendToLocalServer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	data := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			data <- ""
			return
		}
		defer conn.Close()
		reader := bufio.NewReader(conn)
		writer := bufio.NewWriter(conn)
		reply := func(line string) {
			_, _ = writer.WriteString(line + "\r\n")
			_ = writer.Flush()
		}
		reply("220 localhost ESMTP test")
		inData := false
		lines := []string{}
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				break
			}
			line = strings.TrimRight(line, "\r\n")
			if inData {
				if line == "." {
					inData = false
					reply("250 OK")
					data <- strings.Join(lines, "\n")
					continue
				}
				lines = append(lines, line)
				continue
			}
			upper := strings.ToUpper(line)
			switch {
			case strings.HasPrefix(upper, "EHLO"), strings.HasPrefix(upper, "HELO"):
				reply("250-localhost")
				reply("250 AUTH PLAIN")
			case strings.HasPrefix(upper, "AUTH PLAIN"):
				reply("235 OK")
			case strings.HasPrefix(upper, "MAIL FROM"), strings.HasPrefix(upper, "RCPT TO"):
				reply("250 OK")
			case upper == "DATA":
				reply("354 Go ahead")
				inData = true
			case upper == "QUIT":
				reply("221 Bye")
				return
			default:
				reply("250 OK")
			}
		}
	}()

	n := Notifier{
		Kind:   "smtp",
		Target: "localhost:" + strconv.Itoa(port),
		Secret: "app-password",
		Fields: map[string]string{
			"user": "user@example.net", "from": "alerts@example.net",
			"to": "one@example.net,two@example.net", "tls": "none",
		},
	}
	e := &NotifyEngine{}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := e.sendSMTP(ctx, n, NotifyMessage{
		Title: "签发成功", Message: "example.net 已签发", Event: "cert_issued",
		Time: "2026-11-30T10:00:00+08:00", Level: "info",
	}); err != nil {
		t.Fatalf("SMTP 发送失败: %v", err)
	}
	select {
	case payload := <-data:
		if !strings.Contains(payload, "Subject: =?utf-8?B?") || !strings.Contains(payload, "Content-Transfer-Encoding: base64") {
			t.Fatalf("未收到完整邮件头: %q", payload)
		}
	case <-ctx.Done():
		t.Fatal("未收到 SMTP DATA")
	}
}
