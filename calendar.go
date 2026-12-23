package main

import (
	"fmt"
	"net/http"
	"strings"
	"time"
)

// icsEscape 按 RFC 5545 转义 TEXT 字段中的特殊字符与换行。
func icsEscape(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, ";", `\;`)
	s = strings.ReplaceAll(s, ",", `\,`)
	s = strings.ReplaceAll(s, "\r\n", `\n`)
	s = strings.ReplaceAll(s, "\r", `\n`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	return s
}

// icsFold 将单行折成不超过 75 字节的 RFC 5545 行（续行以一个空格开头）。
func icsFold(line string) string {
	if len(line) <= 75 {
		return line
	}
	var b strings.Builder
	col := 0
	for _, r := range line {
		n := len(string(r))
		if col+n > 75 {
			b.WriteString("\r\n ")
			col = 1
		}
		b.WriteRune(r)
		col += n
	}
	return b.String()
}

// handleCalendarICS 输出可用于手机日历订阅的到期提醒（RFC 5545）。
// 每张证书一个全天事件，附带提前 30 天与 7 天两次提醒，不依赖邮件通道。
func (s *Server) handleCalendarICS(w http.ResponseWriter, r *http.Request) {
	certs, err := s.certs.Scan()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取证书失败: "+err.Error())
		return
	}
	stamp := time.Now().UTC().Format("20060102T150405Z")
	var b strings.Builder
	b.WriteString("BEGIN:VCALENDAR\r\n")
	b.WriteString("VERSION:2.0\r\n")
	b.WriteString("PRODID:-//acmesh-panel//Certificate Expiry//ZH\r\n")
	b.WriteString("CALSCALE:GREGORIAN\r\n")
	b.WriteString("METHOD:PUBLISH\r\n")
	b.WriteString("X-WR-CALNAME:acmesh-panel 证书到期\r\n")
	for _, c := range certs {
		day := c.NotAfter.Format("20060102")
		next := c.NotAfter.AddDate(0, 0, 1).Format("20060102")
		desc := fmt.Sprintf("证书：%s\\n颁发者：%s\\n剩余：%d 天\\n类型：%s",
			icsEscape(c.Domain), icsEscape(c.Issuer), c.DaysLeft, icsEscape(c.KeyType))
		lines := []string{
			"BEGIN:VEVENT",
			"UID:" + icsEscape(c.Name) + "@acmesh-panel",
			"DTSTAMP:" + stamp,
			"DTSTART;VALUE=DATE:" + day,
			"DTEND;VALUE=DATE:" + next,
			"SUMMARY:证书到期：" + icsEscape(c.Domain),
			"DESCRIPTION:" + desc,
			"BEGIN:VALARM",
			"ACTION:DISPLAY",
			"DESCRIPTION:证书将在 30 天后到期：" + icsEscape(c.Domain),
			"TRIGGER:-P30D",
			"END:VALARM",
			"BEGIN:VALARM",
			"ACTION:DISPLAY",
			"DESCRIPTION:证书将在 7 天后到期：" + icsEscape(c.Domain),
			"TRIGGER:-P7D",
			"END:VALARM",
			"END:VEVENT",
		}
		for _, l := range lines {
			b.WriteString(icsFold(l))
			b.WriteString("\r\n")
		}
	}
	b.WriteString("END:VCALENDAR\r\n")
	w.Header().Set("Content-Type", "text/calendar; charset=utf-8")
	w.Header().Set("Content-Disposition", `inline; filename="acmesh-panel-expiry.ics"`)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(b.String()))
}
