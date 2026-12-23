package main

import (
	"fmt"
	"testing"
	"time"
)

// v0.1.84：Retry 的 attempt 必须在任务 goroutine 启动前写入，
// 否则新任务立即失败时会以旧 attempt 结束，导致退避不增长。
func TestRetryAttemptSetBeforeRun(t *testing.T) {
	st, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.db.Close()
	m := NewJobManager(&ACME{Bin: "/nonexistent"}, st, 1)

	old := &Job{
		ID: "job-retry-attempt", Kind: "issue", Title: "签发 fail.example.net",
		Domain: "fail.example.net", Status: "failed", Ended: time.Now(),
		retryEnv:  map[string]string{"DuckDNS_Token": "secret-value"},
		retryArgs: []string{"--issue", "--dns", "dns_duckdns", "-d", "fail.example.net"},
	}
	addJob(m, old)
	m.savePersisted()

	j, err := m.Retry(old.ID)
	if err != nil {
		t.Fatalf("首次重试应成功: %v", err)
	}
	if got := m.Get(j.ID).attempt; got != old.attempt+1 {
		t.Fatalf("重试任务的 attempt 未按预期递增: got=%d want=%d", got, old.attempt+1)
	}
	// 异常输入：同一失败任务被二次认领必须拒绝，防止重复签发。
	if _, err := m.Retry(old.ID); err == nil {
		t.Fatal("同一任务重复认领未被拒绝")
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cur := m.Get(j.ID); cur != nil && cur.Status == "failed" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if cur := m.Get(j.ID); cur == nil || cur.Status != "failed" {
		t.Fatalf("重试任务未收尾: %+v", cur)
	}
	drainJobs(m)
}

// v0.1.84：超过 200 条任务淘汰旧任务时，正在观看该任务的 SSE 订阅者
// 必须收到明确终态，而不是永久停在 ping 循环里。
func TestJobEvictionSignalsSubscriber(t *testing.T) {
	m := NewJobManager(&ACME{Bin: "/nonexistent"}, nil, 1)

	const capJobs = 200
	oldIDs := make([]string, 0, capJobs)
	for i := 0; i < capJobs; i++ {
		id := fmt.Sprintf("evict-%03d", i)
		oldIDs = append(oldIDs, id)
		addJob(m, &Job{ID: id, Status: "failed"})
	}
	_, ch, cancel := m.Subscribe(oldIDs[0])
	defer cancel()

	m.start("issue", "签发 new.example.net", "new.example.net", "", nil, []string{"--help"}, true)
	select {
	case line := <-ch:
		if line != "__evicted__" {
			t.Fatalf("淘汰时应收到 __evicted__，得到 %q", line)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("订阅者未收到任务淘汰通知，SSE 将永久挂起")
	}
	drainJobs(m)
}

// v0.1.84：退避队列重启恢复、孤儿清理与取消后落盘一致。
func TestRetryQueuePersistenceAndCleanup(t *testing.T) {
	dir := t.TempDir()
	st, err := NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.db.Close()
	m := NewJobManager(&ACME{Bin: "/nonexistent"}, st, 1)

	live := &Job{
		ID: "queue-live", Kind: "issue", Title: "签发 live.example.net",
		Domain: "live.example.net", Status: "failed", Ended: time.Now(),
		retryArgs: []string{"--issue", "--dns", "dns_duckdns", "-d", "live.example.net"},
	}
	addJob(m, live)
	m.savePersisted()

	now := time.Now()
	future := now.Add(30 * time.Minute).Format(time.RFC3339Nano)
	_, _ = st.DB().Exec(`INSERT INTO retry_queue(job_id,attempt,next_at,error,created_at) VALUES(?,?,?,?,?)`,
		live.ID, 1, future, "temporary error", now.Format(time.RFC3339Nano))
	_, _ = st.DB().Exec(`INSERT INTO retry_queue(job_id,attempt,next_at,error,created_at) VALUES(?,?,?,?,?)`,
		"queue-orphan", 0, future, "orphan error", now.Format(time.RFC3339Nano))

	rs := NewRetryScheduler(m, func() RetryPolicy { return RetryPolicy{Enabled: true, MaxAttempts: 4} })
	defer rs.Close()
	snap := rs.Snapshot()
	if len(snap) != 1 || snap[0].JobID != live.ID {
		t.Fatalf("重启恢复的退避队列不符: %+v", snap)
	}
	var orphans int
	_ = st.DB().QueryRow(`SELECT COUNT(*) FROM retry_queue WHERE job_id='queue-orphan'`).Scan(&orphans)
	if orphans != 0 {
		t.Fatalf("启动时未清理孤立重试项: %d", orphans)
	}
	rs.Cancel(live.ID)
	if len(rs.Snapshot()) != 0 {
		t.Fatal("取消后内存队列应为空")
	}
	_ = st.DB().QueryRow(`SELECT COUNT(*) FROM retry_queue WHERE job_id=?`, live.ID).Scan(&orphans)
	if orphans != 0 {
		t.Fatalf("取消后未删除持久化重试项: %d", orphans)
	}

	// 极端边界：jobs 裁剪后，Cleanup 应清理已失效的 retry_queue 行。
	_, _ = st.DB().Exec(`INSERT INTO jobs(id,created,data) VALUES(?,?,?)`,
		"old-job", now.AddDate(0, 0, -10).Format(time.RFC3339Nano), `{}`)
	_, _ = st.DB().Exec(`INSERT INTO retry_queue(job_id,attempt,next_at,error,created_at) VALUES(?,?,?,?,?)`,
		"old-job", 0, future, "old error", now.Format(time.RFC3339Nano))
	out, err := st.Cleanup(1)
	if err != nil {
		t.Fatal(err)
	}
	if out["retry_queue"] != 1 {
		t.Fatalf("Cleanup 应清理 1 条孤立退避项，得到 %+v", out)
	}
}
