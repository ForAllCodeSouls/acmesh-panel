package main

// extras_sync.go — C 组（19-26：同步与远程部署增强）。
// 铁律：路径拼接只在一处（pushRemoteFiles / resolveSyncLocalPath），本文件只传文件名；
// pushAllRemotesOnce（手动）与 pushAllRemotes（自动）语义不混用；明文 SSH 凭证不回显。

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"os/exec"
	"strings"
	"time"
)

// ---------- 19：规则级命中可视化 ----------

func (s *Server) handleExtraRuleHits(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var rule *SyncRule
	for _, v := range s.store.ListSyncRules() {
		if v.ID == id {
			cp := v
			rule = &cp
			break
		}
	}
	if rule == nil {
		writeErr(w, http.StatusNotFound, "同步规则不存在")
		return
	}
	items := s.sync.Preview(*rule)
	if items == nil {
		items = []SyncPreviewItem{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"rule": rule, "hits": items, "remote_hosts": rule.RemoteHosts,
		"note": "仅列出按证书 SAN/CN 内容匹配到的目标文件，不产生任何写入。",
	})
}

// ---------- 20：远程主机分组与整组推送 ----------

func (s *Server) handleExtraHostGroupsGet(w http.ResponseWriter, r *http.Request) {
	e := s.store.ExtrasSnapshot()
	groups := map[string][]string{}
	for id, g := range e.HostGroups {
		g = strings.TrimSpace(g)
		if g == "" {
			continue
		}
		groups[g] = append(groups[g], id)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"groups": groups, "host_groups": e.HostGroups,
		"hosts": s.store.ListRemoteHosts(),
	})
}

func (s *Server) handleExtraHostGroupsSet(w http.ResponseWriter, r *http.Request) {
	var req struct {
		HostID string `json:"host_id"`
		Group  string `json:"group"`
	}
	if err := readJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if _, err := s.store.GetRemoteHost(req.HostID); err != nil {
		writeErr(w, http.StatusNotFound, "远程主机不存在")
		return
	}
	group := strings.TrimSpace(req.Group)
	if len(group) > 32 {
		writeErr(w, http.StatusBadRequest, "分组名过长")
		return
	}
	_ = s.store.UpdateExtras(func(e *ExtrasConfig) {
		if group == "" {
			delete(e.HostGroups, req.HostID)
		} else {
			e.HostGroups[req.HostID] = group
		}
	})
	s.store.ExtraAudit(extraSessionUser(r), extraClientIP(r), "host_group", req.HostID+" "+group)
	writeJSON(w, http.StatusOK, map[string]any{"host_id": req.HostID, "group": group})
}

func (s *Server) handleExtraPushGroup(w http.ResponseWriter, r *http.Request) {
	if !s.checkReauth(w, r, "按分组推送") {
		return
	}
	var req struct {
		Group string `json:"group"`
		Force bool   `json:"force"`
	}
	if err := readJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	group := strings.TrimSpace(req.Group)
	if group == "" {
		writeErr(w, http.StatusBadRequest, "请指定分组")
		return
	}
	if len(s.cfg.SyncDirs) == 0 {
		writeErr(w, http.StatusBadRequest, "未配置本地同步目录")
		return
	}
	e := s.store.ExtrasSnapshot()
	ids := []string{}
	for id, g := range e.HostGroups {
		if g == group {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		writeErr(w, http.StatusBadRequest, "该分组下没有远程主机")
		return
	}
	events := []SyncEvent{}
	skipped := 0
	for _, rule := range s.store.ListSyncRules() {
		if !rule.Enabled || len(rule.RemoteHosts) == 0 {
			continue
		}
		matched := s.sync.RuleMatchedFiles(rule)
		for dir, names := range matched {
			for _, id := range ids {
				if !containsExtra(rule.RemoteHosts, id) {
					continue
				}
				evs, skip := pushAllRemotesOnce(s.store, dir, names, req.Force, id)
				events = append(events, evs...)
				skipped += skip
			}
		}
	}
	s.store.ExtraAudit(extraSessionUser(r), extraClientIP(r), "push_group",
		fmt.Sprintf("%s hosts=%d events=%d force=%t", group, len(ids), len(events), req.Force))
	hooks := s.runEnabledReloadHooks(extraSessionUser(r), extraClientIP(r), events)
	writeJSON(w, http.StatusOK, map[string]any{"group": group, "events": events, "skipped": skipped, "reload_hooks": hooks})
}

func containsExtra(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// ---------- 21：部署后 reload 白名单钩子 ----------

func (s *Server) handleExtraReloadHooksGet(w http.ResponseWriter, r *http.Request) {
	commands := make([]string, 0, len(allowedReloadCommands))
	for k := range allowedReloadCommands {
		commands = append(commands, k)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"hooks": s.store.ExtrasSnapshot().ReloadHooks, "allowed_commands": commands,
		"note": "仅可执行白名单内的字面量命令；不接受任意参数或 shell 表达式。默认无任何钩子。",
	})
}

func (s *Server) handleExtraReloadHooksSet(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Hooks []ReloadHook `json:"hooks"`
	}
	if err := readJSONLimit(w, r, &req, 64<<10); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if len(req.Hooks) > 20 {
		writeErr(w, http.StatusBadRequest, "最多配置 20 个钩子")
		return
	}
	clean := []ReloadHook{}
	seen := map[string]bool{}
	for _, h := range req.Hooks {
		if _, ok := allowedReloadCommands[h.Command]; !ok {
			writeErr(w, http.StatusBadRequest, "命令不在白名单内："+extraSafeDetail(h.Command, 60))
			return
		}
		if h.Args != "" {
			writeErr(w, http.StatusBadRequest, "白名单命令不接受额外参数")
			return
		}
		if h.ID == "" || seen[h.ID] {
			h.ID = randToken(6)
		}
		seen[h.ID] = true
		h.Name = extraSafeDetail(h.Name, 40)
		if h.Name == "" {
			h.Name = h.Command
		}
		clean = append(clean, h)
	}
	_ = s.store.UpdateExtras(func(e *ExtrasConfig) { e.ReloadHooks = clean })
	s.store.ExtraAudit(extraSessionUser(r), extraClientIP(r), "reload_hooks", fmt.Sprintf("count=%d", len(clean)))
	writeJSON(w, http.StatusOK, map[string]any{"hooks": clean})
}

func (s *Server) handleExtraReloadHookRun(w http.ResponseWriter, r *http.Request) {
	if !s.checkReauth(w, r, "执行 reload 钩子") {
		return
	}
	id := r.PathValue("id")
	var target *ReloadHook
	for _, h := range s.store.ExtrasSnapshot().ReloadHooks {
		if h.ID == id && h.Enabled {
			cp := h
			target = &cp
			break
		}
	}
	if target == nil {
		writeErr(w, http.StatusNotFound, "钩子不存在或未启用")
		return
	}
	parts := strings.Fields(target.Command)
	if len(parts) == 0 || allowedReloadCommands[target.Command] == nil {
		writeErr(w, http.StatusBadRequest, "命令不在白名单内")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, parts[0], parts[1:]...)
	out, err := c.CombinedOutput()
	if err != nil {
		s.store.ExtraAudit(extraSessionUser(r), extraClientIP(r), "reload_hook_fail", target.Name+" "+extraSafeDetail(string(out), 120))
		writeErr(w, http.StatusBadGateway, "执行失败："+extraSafeDetail(err.Error(), 120))
		return
	}
	s.store.ExtraAudit(extraSessionUser(r), extraClientIP(r), "reload_hook_ok", target.Name)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "hook": target.Name, "output": extraSafeDetail(string(out), 500)})
}

// runEnabledReloadHooks 在远程同步实际写入文件后执行启用的 reload 钩子（v0.1.89 接线）。
// 只执行白名单内的字面量命令，每条 10 秒超时；失败只记审计与返回结果，不影响同步本身。
func (s *Server) runEnabledReloadHooks(user, ip string, events []SyncEvent) []map[string]any {
	okEvents := 0
	for _, ev := range events {
		if ev.Result == "ok" {
			okEvents++
		}
	}
	out := []map[string]any{}
	if okEvents == 0 {
		return out
	}
	for _, h := range s.store.ExtrasSnapshot().ReloadHooks {
		if !h.Enabled {
			continue
		}
		parts := strings.Fields(h.Command)
		if len(parts) == 0 || allowedReloadCommands[h.Command] == nil {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		c := exec.CommandContext(ctx, parts[0], parts[1:]...)
		o, err := c.CombinedOutput()
		cancel()
		if err != nil {
			s.store.ExtraAudit(user, ip, "reload_hook_fail", h.Name+" "+extraSafeDetail(string(o)+" "+err.Error(), 120))
			out = append(out, map[string]any{"id": h.ID, "name": h.Name, "ok": false, "detail": extraSafeDetail(err.Error(), 120)})
			continue
		}
		s.store.ExtraAudit(user, ip, "reload_hook_ok", h.Name)
		out = append(out, map[string]any{"id": h.ID, "name": h.Name, "ok": true})
	}
	return out
}

// ---------- 22：同步冲突检测（只读） ----------

func (s *Server) handleExtraConflictCheck(w http.ResponseWriter, r *http.Request) {
	if len(s.cfg.SyncDirs) == 0 {
		writeErr(w, http.StatusBadRequest, "未配置本地同步目录")
		return
	}
	conflicts := []map[string]any{}
	checked := 0
	for _, view := range s.store.ListRemoteHosts() {
		if !view.Enabled {
			continue
		}
		h, err := s.store.GetRemoteHost(view.ID)
		if err != nil {
			continue
		}
		files, _, err := listRemoteFiles(s.store, h, h.RemoteDir)
		if err != nil {
			conflicts = append(conflicts, map[string]any{"host": h.Name, "file": "-", "reason": "读取远端目录失败：" + extraSafeDetail(err.Error(), 100)})
			continue
		}
		names := []string{}
		for _, f := range files {
			if !f.IsDir {
				names = append(names, f.Name)
			}
		}
		contents, err := readRemoteNamedFiles(s.store, h, names)
		if err != nil {
			continue
		}
		certs, _ := s.certs.Scan()
		for fname, data := range contents {
			checked++
			domains := parseCertDomains(data)
			if len(domains) == 0 {
				continue
			}
			remoteSum := sha256.Sum256(data)
			for _, ci := range certs {
				if !certCoversDomain(domains[0], ci) {
					continue
				}
				local, err := s.certs.ReadPEM(ci.Name, "fullchain")
				if err != nil {
					continue
				}
				localSum := sha256.Sum256([]byte(local))
				// 远端可能是 cert 而非 fullchain，需比对 ASN.1 DER 指纹；
				// 这里用首个 CERTIFICATE 块的 DER 指纹，避免链长度差异误报。
				if firstDERFingerprint(data) != firstDERFingerprint([]byte(local)) &&
					hex.EncodeToString(remoteSum[:]) != hex.EncodeToString(localSum[:]) {
					conflicts = append(conflicts, map[string]any{
						"host": h.Name, "file": fname, "domain": domains[0],
						"local_cert": ci.Name, "reason": "远端证书内容与面板证书不一致",
					})
				}
				break
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"checked": checked, "conflicts": conflicts, "guard": s.store.ExtrasSnapshot().ConflictGuard,
		"note": "只做只读比对，不覆盖任何远端文件；开启冲突保护后，发现冲突时请先人工核对。",
	})
}

func firstDERFingerprint(pemData []byte) string {
	for {
		b, rest := pem.Decode(pemData)
		if b == nil {
			return ""
		}
		if b.Type == "CERTIFICATE" {
			sum := sha256.Sum256(b.Bytes)
			return hex.EncodeToString(sum[:])
		}
		pemData = rest
	}
}

// ---------- 23：失败项单文件重试 ----------

func (s *Server) handleExtraSyncRetryFailed(w http.ResponseWriter, r *http.Request) {
	if !s.checkReauth(w, r, "重试失败同步项") {
		return
	}
	if len(s.cfg.SyncDirs) == 0 {
		writeErr(w, http.StatusBadRequest, "未配置本地同步目录")
		return
	}
	events := s.store.ListSyncEvents()
	byDir := map[string]map[string]bool{}
	byHost := map[string]map[string]bool{}
	for _, ev := range events {
		if ev.Result != "fail" {
			continue
		}
		dir := ev.Dir
		if dir == "" {
			dir = ev.Source
		}
		if !containsExtra(s.cfg.SyncDirs, dir) {
			continue
		}
		if byDir[dir] == nil {
			byDir[dir] = map[string]bool{}
		}
		for _, f := range ev.WrittenFiles {
			if f != "" {
				byDir[dir][f] = true
			}
		}
		if ev.HostID != "" {
			if byHost[ev.HostID] == nil {
				byHost[ev.HostID] = map[string]bool{}
			}
			byHost[ev.HostID][dir] = true
		}
	}
	out := []SyncEvent{}
	for dir, filesSet := range byDir {
		files := []string{}
		for f := range filesSet {
			files = append(files, f)
		}
		if len(files) == 0 {
			continue
		}
		for hostID := range byHost {
			evs, _ := pushAllRemotesOnce(s.store, dir, files, false, hostID)
			out = append(out, evs...)
		}
	}
	if len(out) == 0 {
		// 没有可定位的文件级失败项时，明确告知而不做整批覆盖。
		writeJSON(w, http.StatusOK, map[string]any{"events": []SyncEvent{}, "note": "没有可精确定位的失败文件；请在同步页使用普通/强制同步。"})
		return
	}
	s.store.ExtraAudit(extraSessionUser(r), extraClientIP(r), "sync_retry_failed", fmt.Sprintf("events=%d", len(out)))
	writeJSON(w, http.StatusOK, map[string]any{"events": out})
}

// ---------- 24：SSH 主机指纹 TOFU ----------

func (s *Server) handleExtraHostKeysGet(w http.ResponseWriter, r *http.Request) {
	trusted := s.store.ExtrasSnapshot().HostKeyTOFU
	items := []map[string]any{}
	for _, h := range s.store.ListRemoteHosts() {
		key := fmt.Sprintf("%s:%d", h.Host, h.Port)
		items = append(items, map[string]any{
			"host_id": h.ID, "name": h.Name, "endpoint": key,
			"trusted_fingerprint": trusted[key],
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"hosts": items,
		"note": "首次连接时记录 ssh-ed25519/RSA 主机公钥指纹；指纹变化会在此标出，请人工核实后再重新信任。known_hosts 仍由既有回调强制校验。"})
}

func (s *Server) handleExtraHostKeysSet(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Endpoint    string `json:"endpoint"`
		Fingerprint string `json:"fingerprint"`
	}
	if err := readJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	ep := strings.TrimSpace(req.Endpoint)
	fp := strings.TrimSpace(req.Fingerprint)
	if ep == "" || len(ep) > 160 || fp == "" || len(fp) > 200 {
		writeErr(w, http.StatusBadRequest, "主机地址或指纹格式不正确")
		return
	}
	_ = s.store.UpdateExtras(func(e *ExtrasConfig) { e.HostKeyTOFU[ep] = fp })
	s.store.ExtraAudit(extraSessionUser(r), extraClientIP(r), "host_key_trust", ep)
	writeJSON(w, http.StatusOK, map[string]any{"endpoint": ep, "fingerprint": fp})
}

// ---------- 25：同步规则导入导出 ----------

func (s *Server) handleExtraRulesExport(w http.ResponseWriter, r *http.Request) {
	payload := map[string]any{
		"kind": "acmesh-sync-rules", "version": 1, "exported_at": time.Now().Format(time.RFC3339),
		"rules": s.store.ListSyncRules(), "app_version": appVersion,
	}
	b, _ := json.MarshalIndent(payload, "", "  ")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="acmesh-sync-rules.json"`)
	_, _ = w.Write(b)
	s.store.ExtraAudit(extraSessionUser(r), extraClientIP(r), "rules_export", "")
}

func (s *Server) handleExtraRulesImport(w http.ResponseWriter, r *http.Request) {
	// 兼容导出文件完整结构（kind/version/exported_at/app_version/rules），只取 rules；
	// 这里刻意不用 DisallowUnknownFields，避免导出文件原样回传时被拒。
	var req struct {
		Rules []SyncRule `json:"rules"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512<<10))
	if err := dec.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if len(req.Rules) == 0 || len(req.Rules) > 100 {
		writeErr(w, http.StatusBadRequest, "规则数量需在 1～100 之间")
		return
	}
	existing := map[string]bool{}
	for _, r := range s.store.ListSyncRules() {
		existing[r.ID] = true
	}
	added := 0
	for _, rule := range req.Rules {
		if !syncModeCodes[rule.Mode] {
			continue
		}
		if rule.ID == "" || existing[rule.ID] {
			rule.ID = randToken(8)
		}
		rule.Name = extraSafeDetail(rule.Name, 60)
		if rule.Name == "" {
			rule.Name = "导入规则"
		}
		// 导入时默认不绑定远程主机，沿用「旧规则升级后默认不远程推送」的安全约定。
		rule.RemoteHosts = nil
		if err := s.store.PutSyncRule(rule); err != nil {
			continue
		}
		added++
	}
	s.store.ExtraAudit(extraSessionUser(r), extraClientIP(r), "rules_import", fmt.Sprintf("added=%d", added))
	writeJSON(w, http.StatusOK, map[string]any{"added": added, "note": "导入的规则默认不远程推送，请在规则中手动选择远程主机。"})
}

// ---------- 26：远端目录模板 ----------

func (s *Server) handleExtraDirTemplateGet(w http.ResponseWriter, r *http.Request) {
	tmpl := s.store.ExtrasSnapshot().SyncDirTemplate
	if tmpl == "" {
		tmpl = "{root}/{domain}"
	}
	certs, _ := s.certs.Scan()
	preview := []map[string]any{}
	for _, ci := range certs {
		preview = append(preview, map[string]any{
			"domain": ci.Domain, "path": extraRenderDirTemplate(tmpl, ci.Domain),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"template": tmpl, "preview": preview,
		"vars": []string{"{domain}", "{root}", "{year}"},
		"note": "此处只生成路径建议；实际写入目录仍由同步规则与远程主机配置决定，不会自动创建远端目录。",
	})
}

func (s *Server) handleExtraDirTemplateSet(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Template string `json:"template"`
	}
	if err := readJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	t := strings.TrimSpace(req.Template)
	if t == "" {
		t = "{root}/{domain}"
	}
	if len(t) > 160 || strings.Contains(t, "..") || strings.ContainsAny(t, "\x00\n\r") {
		writeErr(w, http.StatusBadRequest, "模板包含非法字符")
		return
	}
	_ = s.store.UpdateExtras(func(e *ExtrasConfig) { e.SyncDirTemplate = t })
	s.store.ExtraAudit(extraSessionUser(r), extraClientIP(r), "dir_template", t)
	writeJSON(w, http.StatusOK, map[string]any{"template": t})
}

func extraRenderDirTemplate(tmpl, domain string) string {
	root := "/etc/acmesh/certs"
	out := strings.NewReplacer("{domain}", domain, "{root}", root, "{year}", time.Now().Format("2006")).Replace(tmpl)
	parts := strings.Split(out, "/")
	clean := []string{}
	for _, p := range parts {
		if p == "" || p == "." || p == ".." {
			continue
		}
		clean = append(clean, p)
	}
	return "/" + strings.Join(clean, "/")
}
