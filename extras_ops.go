package main

// extras_ops.go — D 组（27-36：运维与可观测增强）。
// 所有统计只读，所有模板与矩阵配置写入 State.Extras，不改变原有通知/健康/备份行为。

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// ---------- 27：首页今日概览 ----------

func (s *Server) handleExtraDashboard(w http.ResponseWriter, r *http.Request) {
	certs, _ := s.certs.Scan()
	urgent, expiring := 0, 0
	thresh := s.store.ExtrasSnapshot().HealthThresholds.ExpiryDays
	for _, ci := range certs {
		if ci.DaysLeft <= 7 {
			urgent++
		} else if ci.DaysLeft <= thresh {
			expiring++
		}
	}
	jobs := s.jobs.List()
	failedJobs := 0
	runningJobs := 0
	for _, j := range jobs {
		if j.Status == "failed" {
			failedJobs++
		} else if j.Status == "running" || j.Status == "queued" {
			runningJobs++
		}
	}
	nf := 0
	_ = s.store.DB().QueryRow(`SELECT COUNT(*) FROM notify_failures WHERE status='pending'`).Scan(&nf)
	bad, _ := driftBadKeys(s.collectDrift())
	driftCount := len(bad)
	score := 100
	score -= urgent * 15
	score -= expiring * 4
	score -= failedJobs * 3
	score -= driftCount * 5
	if score < 0 {
		score = 0
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"cert_total": len(certs), "urgent": urgent, "expiring": expiring,
		"jobs_failed": failedJobs, "jobs_running": runningJobs,
		"notify_failures": nf, "drift_items": driftCount, "health_score": score,
		"updated_at": time.Now().Format(time.RFC3339),
		"hint":       "健康分仅作本地概览参考，按临期、失败任务与配置漂移加权估算。",
	})
}

// ---------- 28：审计高级筛选与导出 ----------

func (s *Server) handleExtraAuditAdvanced(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	offset, _ := strconv.Atoi(q.Get("offset"))
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	f := AuditFilter{
		Query: q.Get("q"), Action: q.Get("action"), User: q.Get("user"), IP: q.Get("ip"),
		From: q.Get("from"), To: q.Get("to"), Limit: limit, Offset: offset,
	}
	if q.Get("format") == "csv" {
		rows := s.store.AuditExport(f)
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="acmesh-audit.csv"`)
		cw := csv.NewWriter(w)
		_ = cw.Write([]string{"时间", "账号", "来源 IP", "动作", "详情"})
		for _, row := range rows {
			_ = cw.Write([]string{
				fmt.Sprint(row["ts"]), fmt.Sprint(row["user"]), fmt.Sprint(row["ip"]),
				fmt.Sprint(row["action"]), fmt.Sprint(row["detail"]),
			})
		}
		cw.Flush()
		return
	}
	entries, total := s.store.AuditQuery(f)
	writeJSON(w, http.StatusOK, map[string]any{
		"entries": entries, "total": total, "limit": limit, "offset": offset,
		"actions": s.store.AuditActions(), "users": s.store.AuditUsers(),
	})
}

// ---------- 29：任务日志下载 ----------

func (s *Server) handleExtraJobLogTxt(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.jobs.mu.Lock()
	j := s.jobs.jobs[id]
	if j == nil {
		s.jobs.mu.Unlock()
		writeErr(w, http.StatusNotFound, "任务不存在")
		return
	}
	logs := append([]string{}, j.logs...)
	s.jobs.mu.Unlock()
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", "job-"+id+".log"))
	_, _ = w.Write([]byte(strings.Join(logs, "\n") + "\n"))
}

// ---------- 30：事件订阅矩阵 ----------

func (s *Server) handleExtraNotifyMatrixGet(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"events": notifyEvents, "notifiers": s.store.ListNotifiers(),
		"matrix": s.store.ExtrasSnapshot().EventsMatrix,
		"note":   "留空的事件沿用全部已启用渠道；配置后只推送到该事件所选渠道。",
	})
}

func (s *Server) handleExtraNotifyMatrixSet(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Matrix map[string][]string `json:"matrix"`
	}
	if err := readJSONLimit(w, r, &req, 128<<10); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	validNotifier := map[string]bool{}
	for _, n := range s.store.ListNotifiers() {
		validNotifier[n.ID] = true
	}
	clean := map[string][]string{}
	for ev, ids := range req.Matrix {
		if !notifyEventCodes[ev] || len(ids) > 50 {
			continue
		}
		out := []string{}
		for _, id := range ids {
			if validNotifier[id] && !containsExtra(out, id) {
				out = append(out, id)
			}
		}
		if len(out) > 0 {
			clean[ev] = out
		}
	}
	_ = s.store.UpdateExtras(func(e *ExtrasConfig) { e.EventsMatrix = clean })
	s.store.ExtraAudit(extraSessionUser(r), extraClientIP(r), "notify_matrix", fmt.Sprintf("events=%d", len(clean)))
	writeJSON(w, http.StatusOK, map[string]any{"matrix": clean})
}

// ---------- 31：通知模板 ----------

func (s *Server) handleExtraNotifyTemplatesGet(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"templates": s.store.ExtrasSnapshot().NotifyTemplates,
		"vars":      []string{"{title}", "{message}", "{event}", "{time}", "{domain}"},
		"note":      "模板仅影响自定义通知文案；留空沿用默认文案。",
	})
}

func (s *Server) handleExtraNotifyTemplatesSet(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Title string `json:"title"`
		Body  string `json:"body"`
	}
	if err := readJSONLimit(w, r, &req, 16<<10); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if len(req.Title) > 160 || len(req.Body) > 4000 {
		writeErr(w, http.StatusBadRequest, "模板过长")
		return
	}
	_ = s.store.UpdateExtras(func(e *ExtrasConfig) {
		if strings.TrimSpace(req.Title) == "" {
			delete(e.NotifyTemplates, "title")
		} else {
			e.NotifyTemplates["title"] = strings.TrimSpace(req.Title)
		}
		if strings.TrimSpace(req.Body) == "" {
			delete(e.NotifyTemplates, "body")
		} else {
			e.NotifyTemplates["body"] = strings.TrimSpace(req.Body)
		}
	})
	s.store.ExtraAudit(extraSessionUser(r), extraClientIP(r), "notify_templates", "updated")
	writeJSON(w, http.StatusOK, map[string]any{"title": req.Title, "body": req.Body})
}

// ---------- 32：健康自检项开关与阈值 ----------

var extraHealthItems = []string{"acme", "certs", "sync_dirs", "remote", "storage", "expiry", "backup"}

func (s *Server) handleExtraHealthConfigGet(w http.ResponseWriter, r *http.Request) {
	e := s.store.ExtrasSnapshot()
	items := []map[string]any{}
	for _, k := range extraHealthItems {
		enabled, ok := e.HealthChecks[k]
		if !ok {
			enabled = true
		}
		items = append(items, map[string]any{"key": k, "enabled": enabled})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items": items, "thresholds": e.HealthThresholds,
	})
}

func (s *Server) handleExtraHealthConfigSet(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Checks     map[string]bool  `json:"checks"`
		Thresholds HealthThresholds `json:"thresholds"`
	}
	if err := readJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	_ = s.store.UpdateExtras(func(e *ExtrasConfig) {
		for k, v := range req.Checks {
			if containsExtra(extraHealthItems, k) {
				e.HealthChecks[k] = v
			}
		}
		if req.Thresholds.ExpiryDays > 0 {
			e.HealthThresholds = req.Thresholds
		}
	})
	s.store.ExtraAudit(extraSessionUser(r), extraClientIP(r), "health_config", "updated")
	writeJSON(w, http.StatusOK, s.handleExtraHealthConfigData())
}

func (s *Server) handleExtraHealthConfigData() map[string]any {
	e := s.store.ExtrasSnapshot()
	items := []map[string]any{}
	for _, k := range extraHealthItems {
		enabled, ok := e.HealthChecks[k]
		if !ok {
			enabled = true
		}
		items = append(items, map[string]any{"key": k, "enabled": enabled})
	}
	return map[string]any{"items": items, "thresholds": e.HealthThresholds}
}

// ---------- 33：近 14 天趋势 ----------

func (s *Server) handleExtraTrends(w http.ResponseWriter, r *http.Request) {
	type day struct {
		Date   string `json:"date"`
		Issued int    `json:"issued"`
		Failed int    `json:"failed"`
		SyncOK int    `json:"sync_ok"`
	}
	days := map[string]*day{}
	for i := 13; i >= 0; i-- {
		d := time.Now().AddDate(0, 0, -i).Format("2006-01-02")
		days[d] = &day{Date: d}
	}
	for _, j := range s.jobs.List() {
		d := j.Created.Format("2006-01-02")
		if v, ok := days[d]; ok {
			if j.Status == "success" && (j.Kind == "issue" || j.Kind == "renew") {
				v.Issued++
			} else if j.Status == "failed" {
				v.Failed++
			}
		}
	}
	for _, ev := range s.store.ListSyncEvents() {
		if len(ev.Time) < 10 {
			continue
		}
		if v, ok := days[ev.Time[:10]]; ok && ev.Result == "ok" {
			v.SyncOK++
		}
	}
	out := []day{}
	for i := 13; i >= 0; i-- {
		out = append(out, *days[time.Now().AddDate(0, 0, -i).Format("2006-01-02")])
	}
	writeJSON(w, http.StatusOK, map[string]any{"days": out})
}

// ---------- 34：存储构成 ----------

func extraDirSize(root string) int64 {
	var total int64
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		info, err := d.Info()
		if err == nil {
			total += info.Size()
		}
		return nil
	})
	return total
}

func (s *Server) handleExtraStorageBreakdown(w http.ResponseWriter, r *http.Request) {
	parts := []map[string]any{}
	for _, name := range []string{"certs", "backups", "logs", "state"} {
		parts = append(parts, map[string]any{"part": name, "bytes": extraDirSize(filepath.Join(s.cfg.DataDir, name))})
	}
	parts = append(parts, map[string]any{"part": "acme_home", "bytes": extraDirSize(s.cfg.AcmeHome)})
	total := int64(0)
	for _, p := range parts {
		total += p["bytes"].(int64)
	}
	writeJSON(w, http.StatusOK, map[string]any{"parts": parts, "total_bytes": total})
}

// ---------- 35：备份校验与演练恢复（只校验，不落生产库） ----------

func (s *Server) handleExtraBackupVerify(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID int64 `json:"id"`
	}
	if err := readJSON(w, r, &req); err != nil || req.ID <= 0 {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	var name string
	if err := s.store.DB().QueryRow(`SELECT name FROM backups WHERE id=?`, req.ID).Scan(&name); err != nil || name == "" {
		writeErr(w, http.StatusNotFound, "备份记录不存在")
		return
	}
	path, err := s.backupPath(name)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	b, err := os.ReadFile(path)
	if err != nil {
		writeErr(w, http.StatusNotFound, "备份文件不存在")
		return
	}
	var raw map[string]any
	if err := json.Unmarshal(b, &raw); err != nil {
		writeErr(w, http.StatusBadRequest, "备份 JSON 解析失败，文件可能已损坏")
		return
	}
	// 演练恢复：在临时目录写入校验副本，验证可解码且结构完整，绝不触碰生产 State。
	tmp, err := os.MkdirTemp("", "acmesh-verify-*")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "创建临时目录失败")
		return
	}
	defer os.RemoveAll(tmp)
	if err := os.WriteFile(filepath.Join(tmp, "backup.json"), b, 0o600); err != nil {
		writeErr(w, http.StatusInternalServerError, "写入校验副本失败")
		return
	}
	if _, ok := raw["state"].(map[string]any); !ok {
		writeErr(w, http.StatusBadRequest, "备份缺少 state 字段，无法用于恢复")
		return
	}
	s.store.ExtraAudit(extraSessionUser(r), extraClientIP(r), "backup_verify", name)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "name": name, "bytes": len(b),
		"format": raw["format"], "app_version": raw["appVersion"],
		"note": "已在临时目录完成解码演练；生产配置未被改动。",
	})
}

// ---------- 36：维护窗口日历视图 ----------

func (s *Server) handleExtraQuietCalendar(w http.ResponseWriter, r *http.Request) {
	q := s.store.Snapshot().QuietHours
	grid := make([][]bool, 7)
	for d := 0; d < 7; d++ {
		grid[d] = make([]bool, 24)
		for h := 0; h < 24; h++ {
			if !q.Enabled {
				continue
			}
			if len(q.Days) > 0 && !containsExtraInt(q.Days, d) {
				continue
			}
			if q.StartHour <= q.EndHour {
				grid[d][h] = h >= q.StartHour && h < q.EndHour
			} else {
				grid[d][h] = h >= q.StartHour || h < q.EndHour
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"quiet": q, "days": []string{"周日", "周一", "周二", "周三", "周四", "周五", "周六"},
		"grid": grid,
		"note": "绿色格子表示静默时段（不推送普通通知）；allow_critical 开启时安全告警仍会送达。",
	})
}

// 按事件矩阵过滤通知渠道（31/30 的运行时支持，不改变 NotifyEngine.Send 的既有签名）。
func extraAllowedNotifiers(store *Store, event string, all []NotifierView) []NotifierView {
	matrix := store.ExtrasSnapshot().EventsMatrix
	ids, ok := matrix[event]
	if !ok || len(ids) == 0 {
		return all
	}
	out := []NotifierView{}
	for _, n := range all {
		if containsExtra(ids, n.ID) {
			out = append(out, n)
		}
	}
	return out
}

// 按通知模板渲染标题与正文（31 的运行时支持）。
func extraRenderNotify(store *Store, title, message, event, domain string) (string, string) {
	tpl := store.ExtrasSnapshot().NotifyTemplates
	vars := strings.NewReplacer("{title}", title, "{message}", message, "{event}", event, "{time}", time.Now().Format("2006-01-02 15:04"), "{domain}", domain)
	if t, ok := tpl["title"]; ok && t != "" {
		title = vars.Replace(t)
	}
	if b, ok := tpl["body"]; ok && b != "" {
		message = vars.Replace(b)
	}
	return title, message
}

func containsExtraInt(list []int, v int) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}
