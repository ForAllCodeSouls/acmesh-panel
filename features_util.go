package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/csv"
	"encoding/hex"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

func sha256Bytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:16])
}

func mapStr(m map[string]any, key string) string {
	if v, ok := m[key]; ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

func writeCSV(w http.ResponseWriter, header []string, rows [][]string) {
	cw := csv.NewWriter(w)
	_ = cw.Write(header)
	for _, row := range rows {
		_ = cw.Write(row)
	}
	cw.Flush()
}

// ---------------- 失败任务自动重试调度 ----------------

type retryEntry struct {
	JobID     string    `json:"job_id"`
	Attempt   int       `json:"attempt"` // 已经重试的次数（不含首次）
	NextAt    time.Time `json:"next_at"`
	Error     string    `json:"error"`
	CreatedAt time.Time `json:"created_at"`
}

// RetryScheduler 在内存中维护待重试队列。重启后未执行的重试会丢失，
// 但历史任务仍可通过「手动重试」恢复，这是可接受的取舍（凭证不落额外副本）。
type RetryScheduler struct {
	mu      sync.Mutex
	queue   map[string]*retryEntry
	order   []string
	stop    chan struct{}
	trigger chan struct{}
	jobs    *JobManager
	store   *Store
	policy  func() RetryPolicy
}

func NewRetryScheduler(jobs *JobManager, policy func() RetryPolicy) *RetryScheduler {
	rs := &RetryScheduler{
		queue: map[string]*retryEntry{}, stop: make(chan struct{}),
		trigger: make(chan struct{}, 1), jobs: jobs, store: jobs.store, policy: policy,
	}
	rs.load()
	go rs.loop()
	// 启动后立即检查一次到期的重试项（重启期间可能已经过期）。
	select {
	case rs.trigger <- struct{}{}:
	default:
	}
	return rs
}

// ---- 重试队列持久化 ----
// 只存任务 ID / 次数 / 时间 / 错误摘要，不含凭证；凭证仍由 jobs 表的加密 EnvBlob 持有。

func (rs *RetryScheduler) db() *sql.DB {
	if rs.store == nil {
		return nil
	}
	return rs.store.DB()
}

func (rs *RetryScheduler) persistPut(e *retryEntry) {
	db := rs.db()
	if db == nil {
		return
	}
	_, _ = db.Exec(`INSERT INTO retry_queue(job_id,attempt,next_at,error,created_at) VALUES(?,?,?,?,?) `+
		`ON CONFLICT(job_id) DO UPDATE SET attempt=excluded.attempt, next_at=excluded.next_at, `+
		`error=excluded.error, created_at=excluded.created_at`,
		e.JobID, e.Attempt, e.NextAt.Format(time.RFC3339Nano), e.Error, e.CreatedAt.Format(time.RFC3339Nano))
}

func (rs *RetryScheduler) persistDelete(jobID string) {
	db := rs.db()
	if db == nil {
		return
	}
	_, _ = db.Exec(`DELETE FROM retry_queue WHERE job_id=?`, jobID)
}

// load 恢复未执行的重试项。任务已不存在、或已被认领重试的旧队列项直接丢弃，
// 避免重启后对同一失败任务重复签发。
func (rs *RetryScheduler) load() {
	db := rs.db()
	if db == nil {
		return
	}
	rows, err := db.Query(`SELECT job_id,attempt,next_at,error,created_at FROM retry_queue`)
	if err != nil {
		return
	}
	defer rows.Close()
	stale := []string{}
	for rows.Next() {
		var id, nextRaw, errMsg, createdRaw string
		var attempt int
		if rows.Scan(&id, &attempt, &nextRaw, &errMsg, &createdRaw) != nil {
			continue
		}
		next, e1 := time.Parse(time.RFC3339Nano, nextRaw)
		created, e2 := time.Parse(time.RFC3339Nano, createdRaw)
		if e1 != nil || e2 != nil {
			continue
		}
		j := rs.jobs.Get(id)
		if j == nil || j.retried {
			stale = append(stale, id)
			continue
		}
		e := &retryEntry{JobID: id, Attempt: attempt, NextAt: next, Error: errMsg, CreatedAt: created}
		rs.mu.Lock()
		rs.queue[id] = e
		rs.order = append(rs.order, id)
		rs.mu.Unlock()
	}
	// SQLite 单连接：必须等 Query 的 rows 关闭后再执行 DELETE，否则自锁。
	_ = rows.Close()
	for _, id := range stale {
		rs.persistDelete(id)
	}
}

func (rs *RetryScheduler) loop() {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-rs.stop:
			return
		case <-t.C:
			rs.drain()
		case <-rs.trigger:
			rs.drain()
		}
	}
}

func (rs *RetryScheduler) drain() {
	now := time.Now()
	rs.mu.Lock()
	due := []*retryEntry{}
	for _, id := range rs.order {
		e := rs.queue[id]
		if e != nil && !e.NextAt.After(now) {
			due = append(due, e)
		}
	}
	for _, e := range due {
		delete(rs.queue, e.JobID)
	}
	rs.order = filterOrder(rs.order, rs.queue)
	rs.mu.Unlock()
	for _, e := range due {
		// 先删除持久化项再认领：即使 Retry 因任务已被手动处理而拒绝，
		// 队列也不会在下次启动时重复尝试同一任务（避免重复签发）。
		rs.persistDelete(e.JobID)
		_, _ = rs.jobs.Retry(e.JobID)
	}
}

func filterOrder(order []string, m map[string]*retryEntry) []string {
	out := make([]string, 0, len(order))
	for _, id := range order {
		if _, ok := m[id]; ok {
			out = append(out, id)
		}
	}
	return out
}

// Schedule 在任务失败时调用。返回是否成功排入队列。
func (rs *RetryScheduler) Schedule(jobID string, attempt int, errMsg string) bool {
	p := rs.policy()
	if !p.Enabled || attempt >= p.MaxAttempts-1 {
		return false
	}
	delay := p.BaseDelay << uint(attempt) // 指数退避：base, 2x, 4x...
	if delay > p.MaxDelay {
		delay = p.MaxDelay
	}
	rs.mu.Lock()
	if _, exists := rs.queue[jobID]; exists {
		rs.mu.Unlock()
		return false
	}
	e := &retryEntry{
		JobID: jobID, Attempt: attempt + 1,
		NextAt: time.Now().Add(time.Duration(delay) * time.Second),
		Error:  errMsg, CreatedAt: time.Now(),
	}
	rs.queue[jobID] = e
	rs.order = append(rs.order, jobID)
	rs.mu.Unlock()
	rs.persistPut(e)
	select {
	case rs.trigger <- struct{}{}:
	default:
	}
	return true
}

func (rs *RetryScheduler) Cancel(jobID string) {
	rs.mu.Lock()
	delete(rs.queue, jobID)
	rs.order = filterOrder(rs.order, rs.queue)
	rs.mu.Unlock()
	rs.persistDelete(jobID)
}

func (rs *RetryScheduler) Snapshot() []retryEntry {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	out := []retryEntry{}
	for _, id := range rs.order {
		if e := rs.queue[id]; e != nil {
			out = append(out, *e)
		}
	}
	return out
}

func (rs *RetryScheduler) Close() {
	close(rs.stop)
}

// RetryQueue 供 API 展示当前等待重试的任务。
func (m *JobManager) RetryQueue() []retryEntry {
	if m.retryScheduler == nil {
		return []retryEntry{}
	}
	return m.retryScheduler.Snapshot()
}

// ---------------- 自动备份调度 ----------------

// sameISOWeek 按 ISO 周判断，避免 weekly 补跑在同一周重复执行。
func sameISOWeek(a, b time.Time) bool {
	ay, aw := a.ISOWeek()
	by, bw := b.ISOWeek()
	return ay == by && aw == bw
}

// backupLoop 每分钟检查一次是否到达配置的备份时间。
// 同一天/同一周只执行一次；重启错过整点后，当天/当周首次检查会补跑。
func (s *Server) backupLoop(ctx context.Context) {
	t := time.NewTicker(1 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			cfg := s.store.Snapshot().AutoBackup
			now := time.Now()
			if !shouldRunAutoBackup(cfg, now) {
				continue
			}
			rec, err := s.createBackup("auto", cfg.IncludeCerts)
			cfg.LastRun = now
			var failDetail string
			if err != nil {
				failDetail = err.Error()
			} else if rec.Status != "ok" {
				// 证书归档失败时 createBackup 返回 (rec, nil)，必须按失败呈现。
				failDetail = rec.Detail
			}
			if failDetail != "" {
				cfg.LastResult = "失败: " + failDetail
				cfg.FailCount++
				log.Printf("自动备份失败: %s", failDetail)
				s.store.Audit("system", "127.0.0.1", "backup_auto_fail", failDetail)
				if s.notify != nil {
					go s.notify.Send("backup_failed", "⚠️ 自动备份失败",
						"自动备份在第 "+strconv.Itoa(cfg.FailCount)+" 次尝试后失败："+failDetail)
				}
			} else {
				cfg.LastResult = "成功: " + rec.Name
				cfg.LastSuccess = now
				cfg.FailCount = 0
				s.store.Audit("system", "127.0.0.1", "backup_auto", rec.Name)
			}
			_ = s.store.SetAutoBackup(cfg)
			s.pruneBackups(cfg.Keep)
		}
	}
}

// shouldRunAutoBackup 判断当前分钟是否应触发自动备份。
// 成功按天/周去重；失败仅推进 LastRun 不推进 LastSuccess，
// 从而支持当天/当周补跑，但限制间隔与次数避免每分钟重试风暴。
func shouldRunAutoBackup(cfg AutoBackupConfig, now time.Time) bool {
	if !cfg.Enabled {
		return false
	}
	sameCycle := func(t time.Time) bool {
		if cfg.Interval == "weekly" {
			return sameISOWeek(t, now)
		}
		return t.Format("2006-01-02") == now.Format("2006-01-02")
	}
	failCount := cfg.FailCount
	if !cfg.LastRun.IsZero() && !sameCycle(cfg.LastRun) {
		failCount = 0 // 新周期重置失败计数
	}
	if failCount >= 3 {
		return false
	}
	if cfg.Interval == "weekly" {
		if now.Weekday() < time.Monday {
			return false
		}
		if !cfg.LastSuccess.IsZero() && sameISOWeek(cfg.LastSuccess, now) {
			return false
		}
	} else {
		if now.Hour() < cfg.Hour {
			return false
		}
		if !cfg.LastSuccess.IsZero() && cfg.LastSuccess.Format("2006-01-02") == now.Format("2006-01-02") {
			return false
		}
	}
	if !cfg.LastRun.IsZero() && now.Sub(cfg.LastRun) < 10*time.Minute {
		return false
	}
	return true
}

// pruneBackups 按保留份数清理最旧的备份文件与记录。
func (s *Server) pruneBackups(keep int) {
	if keep < 1 {
		keep = 7
	}
	records := s.store.ListBackups(maxBackupRecords)
	if len(records) <= keep {
		return
	}
	for _, rec := range records[keep:] {
		p, err := s.backupPath(rec.Name)
		if err == nil {
			_ = os.Remove(p)
		}
		certPath, _ := s.backupPath(strings.TrimSuffix(rec.Name, ".json") + "-certs.tar.gz")
		_ = os.Remove(certPath)
		s.store.DeleteBackupRecord(rec.ID)
	}
}
