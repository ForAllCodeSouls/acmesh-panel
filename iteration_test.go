package main

import (
	"errors"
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
	_, ch, cancel, err := m.Subscribe(oldIDs[0])
	if err != nil {
		t.Fatalf("订阅失败: %v", err)
	}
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

// v0.1.85：同一 IP 轮换用户名爆破时，按账号锁定永远不会触发；
// IP 滑窗上限必须兜底，且成功登录只重置单账号计数，不解除 IP 锁定。
func TestLoginIPSlidingWindow(t *testing.T) {
	lim := NewLimiter()
	ip := "203.0.113.77"
	for i := 0; i < ipFailureLimit-1; i++ {
		user := fmt.Sprintf("ghost_%02d", i%7)
		if d := lim.Fail(ip + "|" + user); d > 0 {
			t.Fatalf("第 %d 次失败不应触发按账号锁定", i+1)
		}
		if d := lim.failIP(ip); d > 0 {
			t.Fatalf("第 %d 次失败不应触发 IP 滑窗锁定", i+1)
		}
		if d := lim.lockedIP(ip); d > 0 {
			t.Fatalf("第 %d 次失败后 IP 不应已锁定", i+1)
		}
	}
	if d := lim.failIP(ip); d <= 0 {
		t.Fatal("达到滑窗上限应锁定来源 IP")
	}
	if d := lim.lockedIP(ip); d <= 0 {
		t.Fatal("锁定后 lockedIP 应返回剩余时长")
	}
	lim.Reset(ip + "|fresh_user") // 正常登录清账号计数，但不能解除 IP 锁定
	if d := lim.lockedIP(ip); d <= 0 {
		t.Fatal("单账号成功不应解除来源 IP 锁定")
	}
}

// v0.1.85：SSE 订阅单任务/全局上限与释放回收。
func TestSSESubscriberLimits(t *testing.T) {
	m := NewJobManager(&ACME{Bin: "/nonexistent"}, nil, 1)
	if _, _, _, err := m.Subscribe("missing-job"); !errors.Is(err, errJobNotFound) {
		t.Fatalf("不存在任务应返回 errJobNotFound，得到 %v", err)
	}
	addJob(m, &Job{ID: "sse-a", Status: "running"})
	cancels := []func(){}
	for i := 0; i < maxJobSubscribers; i++ {
		_, _, cancel, err := m.Subscribe("sse-a")
		if err != nil {
			t.Fatalf("第 %d 个订阅应成功: %v", i+1, err)
		}
		cancels = append(cancels, cancel)
	}
	if _, _, _, err := m.Subscribe("sse-a"); !errors.Is(err, errSSEOverLimit) {
		t.Fatalf("超出单任务订阅上限应返回 errSSEOverLimit，得到 %v", err)
	}
	cancels[0]()
	cancels = cancels[1:]
	_, _, cancel, err := m.Subscribe("sse-a")
	if err != nil {
		t.Fatalf("释放后应可重新订阅: %v", err)
	}
	cancels = append(cancels, cancel)

	for n := 0; len(cancels) < maxGlobalSSE; n++ {
		id := fmt.Sprintf("sse-global-%02d", n)
		addJob(m, &Job{ID: id, Status: "running"})
		for i := 0; i < maxJobSubscribers && len(cancels) < maxGlobalSSE; i++ {
			_, _, c, err := m.Subscribe(id)
			if err != nil {
				t.Fatalf("全局上限内订阅失败: %v", err)
			}
			cancels = append(cancels, c)
		}
	}
	addJob(m, &Job{ID: "sse-extra", Status: "running"})
	if _, _, _, err := m.Subscribe("sse-extra"); !errors.Is(err, errSSEOverLimit) {
		t.Fatalf("超出全局 SSE 上限应拒绝，得到 %v", err)
	}
	for _, c := range cancels {
		c()
	}
	if m.sseCount != 0 {
		t.Fatalf("取消后计数未归零: %d", m.sseCount)
	}
	drainJobs(m)
}

// v0.1.85：自动备份补跑策略（正常、失败补跑、次数耗尽、跨周期重置、周备份）。
func TestAutoBackupRetryPolicy(t *testing.T) {
	cfg := AutoBackupConfig{Enabled: true, Interval: "daily", Hour: 3}
	if shouldRunAutoBackup(cfg, time.Date(2026, 12, 24, 2, 30, 0, 0, time.UTC)) {
		t.Fatal("未到配置小时不应触发")
	}
	// 错过配置小时后首次检查应立即补跑
	if !shouldRunAutoBackup(cfg, time.Date(2026, 12, 24, 4, 30, 0, 0, time.UTC)) {
		t.Fatal("重启错过配置小时后首次检查应补跑")
	}
	atHour := time.Date(2026, 12, 24, 3, 5, 0, 0, time.UTC)
	if !shouldRunAutoBackup(cfg, atHour) {
		t.Fatal("到达配置小时后首次检查应补跑")
	}
	cfg.LastRun = atHour
	if shouldRunAutoBackup(cfg, atHour.Add(5*time.Minute)) {
		t.Fatal("失败后 10 分钟内不应重复重试")
	}
	retryAt := atHour.Add(11 * time.Minute)
	if !shouldRunAutoBackup(cfg, retryAt) {
		t.Fatal("失败超过 10 分钟应允许补跑")
	}
	cfg.LastRun = retryAt
	cfg.FailCount = 3
	if shouldRunAutoBackup(cfg, retryAt.Add(20*time.Minute)) {
		t.Fatal("连续失败 3 次后本周期应停止补跑")
	}
	// 跨日重置失败次数并补跑（昨天失败、今天首次检查）
	if !shouldRunAutoBackup(cfg, retryAt.AddDate(0, 0, 1)) {
		t.Fatal("新周期应重置失败次数并允许补跑")
	}
	cfg.LastSuccess = atHour
	cfg.FailCount = 0
	if shouldRunAutoBackup(cfg, atHour.Add(30*time.Minute)) {
		t.Fatal("当天已成功不应重复备份")
	}
	weekly := AutoBackupConfig{Enabled: true, Interval: "weekly", Hour: 3,
		LastSuccess: time.Date(2026, 12, 21, 3, 0, 0, 0, time.UTC)}
	if shouldRunAutoBackup(weekly, time.Date(2026, 12, 24, 5, 0, 0, 0, time.UTC)) {
		t.Fatal("同 ISO 周已成功不应重复周备份")
	}
	if !shouldRunAutoBackup(weekly, time.Date(2026, 12, 28, 4, 0, 0, 0, time.UTC)) {
		t.Fatal("新 ISO 周应允许周备份")
	}
}

// v0.1.85：删除令牌时同步清理 token_usage 与节流缓存。
func TestPruneTokenUsage(t *testing.T) {
	st, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.db.Close()
	tok, _ := newAPIToken("prune", nil)
	if err := st.SetAPITokens([]APIToken{tok}); err != nil {
		t.Fatal(err)
	}
	st.MarkTokenUsed(tok.ID)
	st.MarkTokenUsed(tok.ID)
	var uses int
	if err := st.DB().QueryRow(`SELECT uses FROM token_usage WHERE token_id=?`, tok.ID).Scan(&uses); err != nil || uses != 1 {
		t.Fatalf("节流后应仅写入 1 次用量: uses=%d err=%v", uses, err)
	}
	if err := st.SetAPITokens(nil); err != nil {
		t.Fatal(err)
	}
	var left int
	_ = st.DB().QueryRow(`SELECT COUNT(*) FROM token_usage`).Scan(&left)
	if left != 0 {
		t.Fatalf("删除令牌后用量行未清理: %d", left)
	}
	if len(st.TokenAuthViews()) != 0 {
		t.Fatal("令牌删除后鉴权视图应为空")
	}
}

// v0.1.85：重启后凭证密文惰性解封，未变更任务不重复加密/重写 SQLite。
func TestLazyEnvDecryptAndIncrementalPersist(t *testing.T) {
	dir := t.TempDir()
	st, err := NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.db.Close()
	env := map[string]string{"DuckDNS_Token": "lazy-secret"}
	m := NewJobManager(&ACME{Bin: "/nonexistent"}, st, 1)
	j := m.start("issue", "签发 lazy.example.net", "lazy.example.net", "", env,
		[]string{"--issue", "--dns", "dns_duckdns", "-d", "lazy.example.net"}, true)
	drainJobs(m)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cur := m.Get(j.ID); cur != nil && cur.Status == "failed" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	var before string
	if err := st.DB().QueryRow(`SELECT data FROM jobs WHERE id=?`, j.ID).Scan(&before); err != nil {
		t.Fatalf("任务未落盘: %v", err)
	}

	// 重启恢复：EnvBlob 保留密文，retryEnv 不立即解密。
	m2 := NewJobManager(&ACME{Bin: "/nonexistent"}, st, 1)
	defer func() { drainJobs(m2) }()
	restored := m2.Get(j.ID)
	if restored == nil || restored.envBlob == "" || len(restored.retryEnv) != 0 {
		t.Fatalf("重启应惰性保留密文: envBlob=%q env=%v", restored.envBlob, restored.retryEnv)
	}
	m2.savePersisted()
	var after string
	_ = st.DB().QueryRow(`SELECT data FROM jobs WHERE id=?`, j.ID).Scan(&after)
	if before != after {
		t.Fatal("未变更任务被无谓重写")
	}
	if got := m2.retryEnvOf(restored)["DuckDNS_Token"]; got != "lazy-secret" {
		t.Fatalf("惰性解封凭证不符: %q", got)
	}
	if restored.envBlob != "" {
		t.Fatal("解封后应清空待解密密文")
	}

	// 仅日志变化的任务执行增量 UPSERT，行数保持 1。
	m2.push(restored, "新增日志")
	m2.savePersisted()
	var rows int
	_ = st.DB().QueryRow(`SELECT COUNT(*) FROM jobs`).Scan(&rows)
	if rows != 1 {
		t.Fatalf("增量落盘应仅保留 1 行，得到 %d", rows)
	}
	if _, err := m2.Retry(j.ID); err != nil {
		t.Fatalf("惰性解封后重试应成功: %v", err)
	}
}
