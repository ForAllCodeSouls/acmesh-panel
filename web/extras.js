/* acmesh panel — 增强中心与全局效率工具（零新依赖，复用 app.js 的统一组件） */
(() => {
  'use strict';
  const UI = window.ACMESHUI;
  if (!UI) return;
  const { api, toast, confirmDialog, esc, state, switchView, fmtTime, fmtSize, copyText } = UI;
  const $ = (s, root = document) => root.querySelector(s);
  const $$ = (s, root = document) => Array.from(root.querySelectorAll(s));

  let group = 'A';
  let searchTimer = null;
  let ticket = ''; // 一次性二次验密票据，仅在确认后立即使用
  let cmdItems = [];
  let cmdIdx = 0;

  // 下拉数据由增强中心自行缓存（不复用 app.js 的 state，避免同名字段空数组被误判为已加载）。
  const picks = { rules: null, hosts: null, backups: null };
  // 从后端读回的偏好值；render() 重建 DOM 后据此回填，避免回落到静态默认值。
  const prefs = { reauth: false, loginAlert: false, tokenTTL: 0, chainPref: 'default', dnsWait: 2, dirTpl: '{root}/{domain}', expiryDays: 30, loaded: false };

  // 50 条增强项定义（与后端 /api/x/* 一一对应）。
  const ITEMS = [
    // A 组：证书与签发
    { id: 1, g: 'A', title: '单证书详情体检', desc: '查看 SAN、序列号、指纹、密钥强度、OCSP/SCT 与证书链完整性。', input: 'cert', btn: '开始体检', run: inspectCert },
    { id: 2, g: 'A', title: '逐证书密钥轮换', desc: '为单张证书切换 RSA / EC 密钥算法并强制续签，不影响其它证书。', input: 'rotate', btn: '轮换密钥', confirm: '将为所选证书发起强制续签以更换密钥，确认继续？', reauth: true, run: rotateKey },
    { id: 3, g: 'A', title: '吊销原因与 CRN 留存', desc: '吊销时记录原因与 ACME 吊销回执编号，便于后续审计追溯。', input: 'revoke', btn: '提交吊销', confirm: '吊销后证书将立即失效且不可恢复，确认继续？', reauth: true, run: revokeReason },
    { id: 4, g: 'A', title: '签发前预检', desc: '只读检查 DNS 解析、CAA 记录、443 可达性与已有证书覆盖度。', input: 'domains', btn: '开始预检', run: preflight },
    { id: 5, g: 'A', title: '通配符合并建议', desc: '按主域推导裸域 + 泛域名方案，减少需要维护的证书张数。', input: 'domains', btn: '生成建议', run: wildcardSuggest },
    { id: 6, g: 'A', title: '批量导入预检', desc: '粘贴 PEM 后先核对域名、有效期、私钥格式与现有证书冲突，不落盘。', input: 'pem', btn: '预检内容', run: importPreview },
    { id: 7, g: 'A', title: '证书业务标签', desc: '按环境或业务给证书打标签（最多 10 个），不改变 acme.sh 目录。', input: 'tags', btn: '保存标签', run: saveTags },
    { id: 8, g: 'A', title: '续期窗口建议', desc: '结合到期天数给出建议续期日与紧急程度，避免临期手忙脚乱。', input: 'none', btn: '查看建议', run: renewWindow },
    { id: 9, g: 'A', title: '证书链偏好', desc: '查看每张证书的链长度，并设置导出时的链兼容偏好。', input: 'chain', btn: '保存偏好', run: chainPref },
    { id: 10, g: 'A', title: '完整链 bundle 导出', desc: '下载证书链（可选含私钥）或获取本机生成 PFX 的 openssl 命令。', input: 'export', btn: '生成导出', reauth: true, run: certExport },

    // B 组：DNS 与 ACME 账户
    { id: 11, g: 'B', title: 'DNS 凭证连通性校验', desc: '保存前核对必填字段是否齐全，不回显任何密钥或 Token。', input: 'provider', btn: '检查凭证', run: providerTest },
    { id: 12, g: 'B', title: '按域名匹配凭证', desc: '根据域名与已保存凭证名推测候选，需人工确认后才使用。', input: 'domain', btn: '查找候选', run: dnsMatch },
    { id: 13, g: 'B', title: 'DNS 传播等待步数', desc: '配置签发时的传播等待步数（每步 30 秒，最多 8 步）。', input: 'steps', btn: '保存步数', run: dnsWait },
    { id: 14, g: 'B', title: 'CA 切换影响预检', desc: '切换默认 CA 前查看受影响证书数与 EAB 凭证依赖。', input: 'ca', btn: '查看影响', run: caImpact },
    { id: 15, g: 'B', title: 'ACME 账户邮箱批量更新', desc: '按当前 CA 更新账户联系邮箱，用于接收 CA 的重要通知。', input: 'email', btn: '更新邮箱', confirm: '将向 ACME 账户提交新的联系邮箱，确认继续？', reauth: true, run: caEmail },
    { id: 16, g: 'B', title: 'EAB 凭证轮换提醒', desc: '列出已保存 EAB 凭证及最近相关操作，提醒按期轮换。', input: 'none', btn: '查看提醒', run: eabRotation },
    { id: 17, g: 'B', title: '备用 CA 显式签发', desc: '主 CA 失败时可手动改用备用 CA 重新排队签发，不做静默重试。', input: 'fallback', btn: '用备用 CA 签发', confirm: '将按所选备用 CA 重新排队签发，确认继续？', reauth: true, run: issueFallback },
    { id: 18, g: 'B', title: '挑战方式降级提示', desc: '检查 80/443 与 DNS 条件，给出 HTTP-01 前置提示，绝不动 nginx。', input: 'domain', btn: '查看提示', run: challengeHint },

    // C 组：同步与远程部署
    { id: 19, g: 'C', title: '同步规则命中可视化', desc: '按规则列出将覆盖的目标文件清单，只预览不写入。', input: 'rule', btn: '查看命中', run: ruleHits },
    { id: 20, g: 'C', title: '远程主机分组推送', desc: '给主机打生产/测试分组标签，并可整组推送匹配证书。', input: 'group', btn: '保存 / 推送', run: hostGroup },
    { id: 21, g: 'C', title: 'reload 白名单钩子', desc: '仅允许执行预置的安全命令，不接受任意参数或 shell 表达式。', input: 'hooks', btn: '保存配置', run: reloadHooks },
    { id: 22, g: 'C', title: '同步冲突检测', desc: '只读比对远端证书指纹与面板证书，发现不一致时先提示。', input: 'none', btn: '开始检测', run: conflictCheck },
    { id: 23, g: 'C', title: '失败项单文件重试', desc: '只重推上次失败的具体文件，避免整批重复覆盖。', input: 'none', btn: '重试失败项', confirm: '将重推最近失败的具体文件，确认继续？', reauth: true, run: retryFailed },
    { id: 24, g: 'C', title: 'SSH 主机指纹信任', desc: '记录首次信任的主机指纹，变更时在列表中标出待人工核实。', input: 'hostkey', btn: '保存指纹', run: hostKeys },
    { id: 25, g: 'C', title: '同步规则导入 / 导出', desc: '导出脱敏规则 JSON；导入后默认不远程推送，需手动选主机。', input: 'ruleio', btn: '导出规则', run: rulesIO },
    { id: 26, g: 'C', title: '远端目录模板', desc: '用 {domain} / {root} / {year} 生成路径建议，不自动创建目录。', input: 'text', btn: '保存模板', run: dirTemplate },

    // D 组：运维与可观测
    { id: 27, g: 'D', title: '首页今日概览', desc: '一屏查看临期、失败任务、通知积压、配置漂移与健康分。', input: 'none', btn: '刷新概览', run: dashboard },
    { id: 28, g: 'D', title: '审计高级筛选导出', desc: '按关键词、账号、来源 IP、日期筛选并导出 CSV。', input: 'audit', btn: '查询审计', run: auditAdvanced },
    { id: 29, g: 'D', title: '任务日志下载', desc: '选择任务并下载纯文本日志，方便筛选与分享排查。', input: 'job', btn: '下载日志', run: jobLog },
    { id: 30, g: 'D', title: '事件订阅矩阵', desc: '为不同事件单独指定通知渠道；留空则沿用全部已启用渠道。', input: 'matrix', btn: '保存矩阵', run: notifyMatrix },
    { id: 31, g: 'D', title: '通知模板自定义', desc: '用 {title}/{message}/{event}/{time} 变量自定义通知文案。', input: 'notifytpl', btn: '保存模板', run: notifyTemplates },
    { id: 32, g: 'D', title: '健康自检项与阈值', desc: '逐项开关自检项，设置临期提醒天数与磁盘告警百分比。', input: 'health', btn: '保存设置', run: healthConfig },
    { id: 33, g: 'D', title: '近 14 天趋势', desc: '查看签发成功、失败任务与同步成功次数的逐日统计。', input: 'none', btn: '查看趋势', run: trends },
    { id: 34, g: 'D', title: '存储构成', desc: '查看证书、备份、日志与 acme.sh 目录各占多少空间。', input: 'none', btn: '查看占用', run: storageBreakdown },
    { id: 35, g: 'D', title: '备份校验与演练恢复', desc: '在临时目录验证备份 JSON 可解析，不改动生产配置。', input: 'backup', btn: '开始校验', run: backupVerify },
    { id: 36, g: 'D', title: '维护窗口日历视图', desc: '把星期 + 时段的静默配置画成 7×24 网格，避免跨午夜误配。', input: 'none', btn: '查看日历', run: quietCalendar },

    // E 组：安全与权限
    { id: 37, g: 'E', title: '可选 TOTP 双因素', desc: '绑定验证器 App 后登录需额外输入 6 位动态码，密钥加密保存。', input: 'totp', btn: '绑定 / 管理', reauth: false, run: totp },
    { id: 38, g: 'E', title: '异常登录告警', desc: '新 IP 成功登录时推送安全提醒，便于及时发现异常访问。', input: 'toggle', btn: '保存开关', run: loginAlert },
    { id: 39, g: 'E', title: '只读 Token 有效期', desc: '为只读令牌设置有效期并提示超过 30 天未使用的休眠令牌。', input: 'days', btn: '保存天数', run: tokenTTL },
    { id: 40, g: 'E', title: 'IP 白名单批量导入', desc: '一次粘贴多条 CIDR 导入，或测试指定 IP 是否被允许。', input: 'cidr', btn: '导入 / 测试', run: ipBulk },
    { id: 41, g: 'E', title: '高危操作二次验密', desc: '开启后吊销、导出私钥等高危操作需重新输入登录密码。', input: 'toggle', btn: '保存开关', run: reauthToggle },
    { id: 42, g: 'E', title: '会话设备识别', desc: '把 User-Agent 转为易读的浏览器与系统名称，便于辨认会话。', input: 'none', btn: '查看会话', run: sessionDevices },
    { id: 43, g: 'E', title: '安全基线自检', desc: '逐项核查密码、HTTPS、白名单、密钥权限等并给出改进建议。', input: 'none', btn: '开始自检', run: securityBaseline },
    { id: 44, g: 'E', title: '审计链式哈希', desc: '开启后为审计记录生成前序摘要，支持一键校验是否被篡改。', input: 'auditchain', btn: '执行', run: auditChain },

    // F 组：体验与工程
    { id: 45, g: 'F', title: '全局命令面板', desc: '按 Ctrl+K 快速跳转页面、搜索证书或触发刷新。', input: 'none', btn: '打开面板', run: openCommands },
    { id: 46, g: 'F', title: '表格列偏好', desc: '保存审计表的列顺序与显隐偏好；审计页工具栏「列设置」为同一偏好，两处任一修改即时互相同步。', input: 'columns', btn: '保存偏好', run: columns },
    { id: 47, g: 'F', title: '静态壳离线缓存', desc: '仅缓存页面静态文件，绝不缓存接口响应；支持一键检查状态。', input: 'none', btn: '检查状态', run: swStatus },
    { id: 48, g: 'F', title: '脱敏环境快照', desc: '查看版本与配置数量摘要，不含域名明细、私钥或凭证。', input: 'none', btn: '生成快照', run: envSnapshot },
    { id: 49, g: 'F', title: '漂移修复建议单', desc: '只读列出配置差异与手工修复建议，绝不自动改动配置。', input: 'none', btn: '查看建议', run: driftFix },
    { id: 50, g: 'F', title: '三语键覆盖守门', desc: 'CI 脚本校验中/英/日文案键一致，防止新增文案漏译。', input: 'none', btn: '运行说明', run: i18nGate },
  ];

  // ---------- 通用请求与结果展示 ----------

  async function xget(path) {
    return api('/api/x/' + path);
  }
  async function xpost(path, body, needTicket) {
    const opts = { method: 'POST', body: body || {} };
    if (needTicket) {
      if (!ticket) {
        const ok = await ensureReauth();
        if (!ok) throw new Error('已取消二次验密');
      }
      opts.headers = { 'X-Reauth-Ticket': ticket };
      ticket = ''; // 一次一票，用后即销
    }
    return api('/api/x/' + path, opts);
  }

  // 二次验密弹窗：调用 /api/x/reauth 获取一次性票据。
  async function ensureReauth() {
    const pwd = await new Promise((resolve) => {
      UI.openModal('重新验证密码', `
        <p class="tiny muted">此操作较敏感，请输入登录密码以继续（票据 5 分钟内有效，仅用一次）。</p>
        <div class="field"><label for="reauth-pwd">登录密码</label><input id="reauth-pwd" type="password" autocomplete="current-password"></div>
      `, `
        <button class="btn ghost" id="reauth-cancel" type="button">取消</button>
        <button class="btn primary" id="reauth-ok" type="button">确认密码</button>
      `);
      setTimeout(() => { const el = $('#reauth-pwd'); if (el) el.focus(); }, 30);
      const done = (v) => { UI.closeModal(); resolve(v); };
      $('#reauth-cancel').onclick = () => done('');
      $('#reauth-ok').onclick = () => done($('#reauth-pwd').value);
      $('#reauth-pwd').onkeydown = (e) => { if (e.key === 'Enter') done($('#reauth-pwd').value); };
    });
    if (!pwd) return false;
    const r = await xpost('reauth', { password: pwd });
    ticket = r.ticket;
    return true;
  }

  function showResult(obj, title) {
    const box = $('#extras-result');
    box.classList.remove('hidden');
    box.dataset.title = title || '执行结果';
    box.textContent = typeof obj === 'string' ? obj : JSON.stringify(obj, null, 2);
    box.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  }

  function certOptions() {
    return (state.certs || []).map((c) => `<option value="${esc(c.name)}">${esc(c.domain)}（${esc(c.name)}）</option>`).join('');
  }
  function providerOptions() {
    return (state.saved || []).map((p) => `<option value="${esc(p.name)}">${esc(p.name)} · ${esc(p.code)}</option>`).join('');
  }
  function caOptions() {
    return ['letsencrypt', 'zerossl', 'buypass', 'google', 'letsencrypt_test']
      .map((c) => `<option value="${c}">${c}</option>`).join('');
  }
  function jobOptions() {
    return (state.jobs || []).slice(0, 100).map((j) => `<option value="${esc(j.id)}">${esc(j.title)} · ${esc(j.id)}</option>`).join('');
  }

  // 根据条目类型生成统一表单控件（所有输入使用共享 .field / .btn 样式）。
  function renderInput(item) {
    const id = 'xi-' + item.id;
    switch (item.input) {
      case 'cert':
        return `<div class="field"><label for="${id}">选择证书</label><select id="${id}">${certOptions()}</select></div>`;
      case 'rotate':
        return `<div class="field"><label for="${id}-c">选择证书</label><select id="${id}-c">${certOptions()}</select></div>
          <div class="field"><label for="${id}-k">新密钥类型</label><select id="${id}-k">
            <option value="ec-256">EC P-256</option><option value="ec-384">EC P-384</option>
            <option value="2048">RSA 2048</option><option value="3072">RSA 3072</option><option value="4096">RSA 4096</option>
          </select></div>`;
      case 'revoke':
        return `<div class="field"><label for="${id}-c">选择证书</label><select id="${id}-c">${certOptions()}</select></div>
          <div class="field"><label for="${id}-r">吊销原因</label><select id="${id}-r">
            <option value="keyCompromise">私钥泄露</option><option value="cessationOfOperation">停止运营</option>
            <option value="superseded">已被替代</option><option value="affiliationChanged">归属变更</option>
            <option value="unspecified">未指定</option>
          </select></div>
          <div class="field"><label for="${id}-crn">吊销回执编号 CRN（可选）</label><input id="${id}-crn" placeholder="从 CA 回执复制"></div>`;
      case 'domains':
        return `<div class="field"><label for="${id}">域名列表（逗号分隔，最多 50 个）</label><input id="${id}" placeholder="example.net, *.example.net"></div>`;
      case 'domain':
        return `<div class="field"><label for="${id}">目标域名</label><input id="${id}" placeholder="example.net"></div>`;
      case 'pem':
        return `<div class="field"><label for="${id}-c">证书 PEM</label><textarea id="${id}-c" rows="3" placeholder="-----BEGIN CERTIFICATE-----"></textarea></div>
          <div class="field"><label for="${id}-k">私钥 PEM（可选，不回显）</label><textarea id="${id}-k" rows="2" placeholder="-----BEGIN PRIVATE KEY-----"></textarea></div>`;
      case 'tags':
        return `<div class="field"><label for="${id}-c">选择证书</label><select id="${id}-c">${certOptions()}</select></div>
          <div class="field"><label for="${id}-t">标签（逗号分隔，最多 10 个）</label><input id="${id}-t" placeholder="生产, 网关"></div>`;
      case 'chain':
        return `<div class="field"><label for="${id}">导出链偏好</label><select id="${id}">
          <option value="default">默认</option><option value="compatible">兼容老客户端</option>
        </select></div>`;
      case 'auditchain':
        return `<div class="field"><label for="${id}">操作</label><select id="${id}">
          <option value="view">查看最近链摘要</option><option value="enable">开启审计链</option>
          <option value="verify">校验链完整性</option>
        </select></div>`;
      case 'export':
        return `<div class="field"><label for="${id}-c">选择证书</label><select id="${id}-c">${certOptions()}</select></div>
          <div class="field"><label for="${id}-f">导出方式</label><select id="${id}-f">
            <option value="bundle">完整链 bundle（下载）</option><option value="pfx_command">PFX 本机生成命令</option>
          </select></div>
          <label class="check"><input type="checkbox" id="${id}-k"> bundle 中包含私钥（敏感）</label>`;
      case 'provider':
        return `<div class="field"><label for="${id}">选择已保存凭证</label><select id="${id}">${providerOptions()}</select></div>`;
      case 'steps':
        return `<div class="field"><label for="${id}">数值（0～8）</label><input id="${id}" type="number" min="0" max="8" value="2"></div>`;
      case 'days':
        return `<div class="field"><label for="${id}">有效天数（0 = 不过期，最多 365）</label><input id="${id}" type="number" min="0" max="365" value="0"></div>`;
      case 'ca':
        return `<div class="field"><label for="${id}">目标 CA</label><select id="${id}">${caOptions()}</select></div>`;
      case 'email':
        return `<div class="field"><label for="${id}">ACME 账户联系邮箱</label><input id="${id}" type="email" placeholder="admin@example.net"></div>`;
      case 'fallback':
        return `<div class="field"><label for="${id}-d">域名列表（逗号分隔）</label><input id="${id}-d" placeholder="example.net"></div>
          <div class="field"><label for="${id}-ca">备用 CA</label><select id="${id}-ca">${caOptions()}</select></div>
          <div class="field"><label for="${id}-p">DNS 凭证</label><select id="${id}-p">${providerOptions()}</select></div>`;
      case 'rule':
        return `<div class="field"><label for="${id}">选择同步规则</label><select id="${id}">${(picks.rules || []).map((r) => `<option value="${esc(r.id)}">${esc(r.name)}</option>`).join('')}</select></div>`;
      case 'group':
        return `<div class="field"><label for="${id}-n">分组名称</label><input id="${id}-n" placeholder="生产 / 测试"></div>
          <div class="field"><label for="${id}-h">选择远程主机</label><select id="${id}-h">${(picks.hosts || []).map((h) => `<option value="${esc(h.id)}">${esc(h.name)}</option>`).join('')}</select></div>
          <label class="check"><input type="checkbox" id="${id}-push"> 保存后同时推送该分组</label>`;
      case 'hooks':
        return `<p class="tiny muted">允许命令：nginx -s reload / systemctl reload nginx / caddy reload / true。留空表示不配置钩子。</p>
          <div class="field"><label for="${id}">钩子配置 JSON</label><textarea id="${id}" rows="3" placeholder='[{"id":"n1","name":"重载 nginx","command":"nginx -s reload","enabled":true}]'>[]</textarea></div>`;
      case 'hostkey':
        return `<div class="field"><label for="${id}-e">主机地址（host:port）</label><input id="${id}-e" placeholder="remote1.example.net:22"></div>
          <div class="field"><label for="${id}-f">指纹</label><input id="${id}-f" placeholder="SHA256:..."></div>`;
      case 'ruleio':
        return `<label class="check"><input type="checkbox" id="${id}-imp"> 勾选后改为导入规则 JSON（默认导出）</label>
          <div class="field hidden" id="${id}-wrap"><label for="${id}-j">规则 JSON</label><textarea id="${id}-j" rows="4" placeholder='{"rules":[...]}'></textarea></div>`;
      case 'text':
        return `<div class="field"><label for="${id}">模板内容</label><input id="${id}" value="{root}/{domain}"></div>`;
      case 'audit':
        return `<div class="field"><label for="${id}-q">关键词</label><input id="${id}-q" placeholder="动作或详情关键词"></div>
          <div class="field"><label for="${id}-u">账号</label><input id="${id}-u"></div>
          <div class="field"><label for="${id}-f">起始日期</label><input id="${id}-f" type="date"></div>
          <label class="check"><input type="checkbox" id="${id}-csv"> 导出 CSV</label>`;
      case 'job':
        return `<div class="field"><label for="${id}">选择任务</label><select id="${id}">${jobOptions()}</select></div>`;
      case 'matrix':
        return `<p class="tiny muted">JSON 格式：事件名 → 渠道 ID 数组；留空对象表示沿用全部渠道。</p>
          <div class="field"><label for="${id}">订阅矩阵</label><textarea id="${id}" rows="3" placeholder='{"cert_expiring":["渠道ID"]}'>{}</textarea></div>`;
      case 'notifytpl':
        return `<div class="field"><label for="${id}-t">标题模板</label><input id="${id}-t" placeholder="{title}"></div>
          <div class="field"><label for="${id}-b">正文模板</label><textarea id="${id}-b" rows="3" placeholder="{message}"></textarea></div>`;
      case 'health':
        return `<div class="field"><label for="${id}-d">临期提醒天数（10～180）</label><input id="${id}-d" type="number" value="30"></div>
          <div class="field"><label for="${id}-p">磁盘告警百分比（50～99）</label><input id="${id}-p" type="number" value="90"></div>`;
      case 'backup':
        return `<div class="field"><label for="${id}">选择备份</label><select id="${id}">${(picks.backups || []).map((b) => `<option value="${b.id}">${esc(b.name)} · ${fmtSize(b.size)}</option>`).join('')}</select></div>`;
      case 'toggle':
        return `<label class="check"><input type="checkbox" id="${id}"> 开启该功能</label>`;
      case 'totp':
        return `<p class="tiny muted">绑定后登录需额外输入 6 位动态验证码；密钥加密保存，不会再次显示。</p>`;
      case 'cidr':
        return `<div class="field"><label for="${id}">CIDR 列表（每行或逗号分隔）</label><textarea id="${id}" rows="3" placeholder="203.0.113.0/24"></textarea></div>
          <div class="field"><label for="${id}-t">仅测试单个 IP（可选）</label><input id="${id}-t" placeholder="203.0.113.10"></div>`;
      case 'columns':
        return `<div class="field"><label for="${id}-t">表格名（当前生效：audit）</label><input id="${id}-t" value="audit"></div>
          <div class="field"><label for="${id}-c">列标识（逗号分隔，至少 2 列；留空并保存＝恢复默认列）</label><input id="${id}-c" placeholder="time,user,ip,action,detail（留空＝恢复默认）"></div>
          <div class="field col-chips" role="group" aria-label="点击列名追加或移除">
            ${['time', 'user', 'ip', 'action', 'detail'].map((k) => `<button class="chip-btn" type="button" data-xcol-chip="${k}" aria-pressed="false">${k} ${(UI.auditColLabels || {})[k] || ''}</button>`).join('')}
          </div>
          <p class="tiny muted">点击列名可追加或移除。可用列：time（时间）、user（用户）、ip（来源）、action（动作）、detail（详情）。保存后审计日志按填写顺序显示并隐藏未列出的列；审计页工具栏「列设置」为同一偏好，两处任一修改即时互相同步。</p>`;
      default:
        return '';
    }
  }

  function render() {
    const q = ($('#extras-search').value || '').trim().toLowerCase();
    const list = ITEMS.filter((it) => it.g === group && (!q ||
      (it.id + '. ' + it.title + ' ' + it.desc).toLowerCase().includes(q)));
    $('#extras-count').textContent = `本组 ${list.length} 项 · 共 50 项`;
    $('#extras-body').innerHTML = list.map((it) => `
      <article class="card extra-card" data-extra-id="${it.id}">
        <div class="extra-head"><span class="chip">${it.id}</span><h3>${esc(it.title)}</h3></div>
        <p class="tiny muted">${esc(it.desc)}</p>
        ${renderInput(it)}
        <div class="extra-foot">
          <button class="btn primary small" data-extra-run="${it.id}" type="button">${esc(it.btn)}</button>
          <button class="btn ghost small" data-extra-copy="${it.id}" type="button">复制结果</button>
        </div>
      </article>`).join('');
    applyPrefs();
    // 同步规则/远程主机/备份等下拉在切到该组时按需拉取。
    if (group === 'C' && (!picks.rules || !picks.hosts)) refreshSyncSelects().then(() => { if (group === 'C') renderPreserve(); }).catch(() => {});
    if (group === 'D' && !picks.backups) refreshSyncSelects().then(() => { if (group === 'D') renderPreserve(); }).catch(() => {});
  }

  // 把后端读回的偏好写入当前 DOM（render 重建控件后同样调用，避免回落到静态默认值）。
  function applyPrefs() {
    if (!prefs.loaded) return;
    const map = [
      ['xi-41', 'checked', !!prefs.reauth], ['xi-38', 'checked', !!prefs.loginAlert],
      ['xi-39', 'value', String(prefs.tokenTTL)], ['xi-9', 'value', prefs.chainPref],
      ['xi-13', 'value', String(prefs.dnsWait)], ['xi-26', 'value', prefs.dirTpl],
    ];
    for (const [id, prop, v] of map) { const el = $('#' + id); if (el) el[prop] = v; }
  }

  async function loadPrefs() {
    const [base, alert, ttl, chain, dns, tpl, hc] = await Promise.all([
      api('/api/x/security/baseline').catch(() => null),
      api('/api/x/login-alert').catch(() => null),
      api('/api/x/token-ttl').catch(() => null),
      api('/api/x/chain-pref').catch(() => null),
      api('/api/x/dns-wait').catch(() => null),
      api('/api/x/sync/dir-template').catch(() => null),
      api('/api/x/health/config').catch(() => null),
    ]);
    if (base) { const c = (base.checks || []).find((x) => x.key === 'reauth'); if (c) prefs.reauth = !!c.ok; }
    if (alert) prefs.loginAlert = !!alert.enabled;
    if (ttl) prefs.tokenTTL = Number(ttl.ttl_days || 0);
    if (chain) prefs.chainPref = chain.preference || 'default';
    if (dns) prefs.dnsWait = Number(dns.steps == null ? 2 : dns.steps);
    if (tpl) prefs.dirTpl = tpl.template || '{root}/{domain}';
    if (hc && hc.thresholds && hc.thresholds.expiry_days) prefs.expiryDays = Number(hc.thresholds.expiry_days) || 30;
    prefs.loaded = true;
    applyPrefs();
  }

  function renderPreserve() {
    const q = $('#extras-search').value;
    render();
    $('#extras-search').value = q;
  }

  function val(id, suffix) { const el = $('#xi-' + id + (suffix ? '-' + suffix : '')); return el ? el.value.trim() : ''; }
  function checked(id, suffix) { const el = $('#xi-' + id + (suffix ? '-' + suffix : '')); return el ? el.checked : false; }
  function splitList(v) { return v.split(/[,，\n]/).map((x) => x.trim()).filter(Boolean); }
  function safeJSON(v, fallback) { try { return JSON.parse(v || ''); } catch (e) { return fallback; } }

  // ---------- 50 条执行逻辑 ----------

  async function inspectCert(id) {
    showResult(await xget('cert/' + encodeURIComponent(val(id)) + '/inspect'), '证书体检');
  }
  async function rotateKey(id) {
    const r = await xpost('cert/' + encodeURIComponent(val(id, 'c')) + '/key-rotate', { keylength: val(id, 'k') }, true);
    toast('已排队密钥轮换任务'); showResult(r, '密钥轮换');
  }
  async function revokeReason(id) {
    const r = await xpost('cert/' + encodeURIComponent(val(id, 'c')) + '/revoke-reason', {
      reason: val(id, 'r'), crn: val(id, 'crn'),
    }, true);
    toast('已排队吊销任务'); showResult(r, '吊销登记');
  }
  async function preflight(id) {
    showResult(await xget('preflight?domains=' + encodeURIComponent(val(id))), '签发前预检');
  }
  async function wildcardSuggest(id) {
    showResult(await xget('wildcard-suggest?domains=' + encodeURIComponent(val(id))), '通配符合并建议');
  }
  async function importPreview(id) {
    showResult(await xpost('import/preview', { cert_pem: val(id, 'c'), key_pem: val(id, 'k') }), '导入预检');
  }
  async function saveTags(id) {
    const r = await xpost('cert-tags', { name: val(id, 'c'), tags: splitList(val(id, 't')) });
    toast('标签已保存'); showResult(r, '业务标签');
  }
  async function renewWindow() { showResult(await xget('renew-window'), '续期窗口'); }
  async function chainPref(id) {
    const choice = val(id);
    if (choice === 'compatible') {
      const r = await xpost('chain-pref', { preference: 'compatible' });
      prefs.chainPref = 'compatible';
      toast('已设为兼容模式');
      showResult(r, '证书链偏好');
      return;
    }
    showResult(await xget('chain-pref'), '证书链偏好');
  }
  async function certExport(id) {
    const name = val(id, 'c');
    if (val(id, 'f') === 'pfx_command') {
      showResult(await xpost('cert/' + encodeURIComponent(name) + '/export', { name, format: 'pfx_command' }, true), 'PFX 命令');
      return;
    }
    const r = await fetch('/api/x/cert/' + encodeURIComponent(name) + '/export', {
      method: 'POST', credentials: 'same-origin',
      headers: Object.assign({ 'Content-Type': 'application/json', 'X-CSRF-Token': state.csrf || '', 'X-Reauth-Ticket': ticket || '' }),
      body: JSON.stringify({ name, include_key: checked(id, 'k'), format: 'bundle' }),
    });
    ticket = '';
    if (!r.ok) { toast('导出失败，请重新验证密码后再试', 'err'); return; }
    const text = await r.text();
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([text], { type: 'application/x-pem-file' }));
    a.download = name + '.bundle.pem';
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    toast('已下载完整链 bundle');
  }

  async function providerTest(id) { showResult(await xpost('provider/' + encodeURIComponent(val(id)) + '/test', {}), '凭证校验'); }
  async function dnsMatch(id) { showResult(await xget('dns-match?domain=' + encodeURIComponent(val(id))), '凭证匹配'); }
  async function dnsWait(id) {
    const n = Math.min(8, Math.max(0, parseInt(val(id), 10) || 0));
    const r = await xpost('dns-wait', { steps: n });
    prefs.dnsWait = n;
    toast('等待步数已保存'); showResult(r, 'DNS 等待');
  }
  async function caImpact(id) { showResult(await xget('ca/impact?ca=' + encodeURIComponent(val(id))), 'CA 影响'); }
  async function caEmail(id) {
    const r = await xpost('ca/email-update', { email: val(id) }, true);
    toast('已排队账户邮箱更新'); showResult(r, '账户邮箱');
  }
  async function eabRotation() { showResult(await xget('eab/rotation'), 'EAB 轮换'); }
  async function issueFallback(id) {
    const r = await xpost('issue/fallback', {
      domains: splitList(val(id, 'd')), ca: val(id, 'ca'), credential: val(id, 'p'),
    }, true);
    toast('已按备用 CA 排队签发'); showResult(r, '备用 CA 签发');
  }
  async function challengeHint(id) { showResult(await xget('challenge-hint?domain=' + encodeURIComponent(val(id))), '挑战提示'); }

  async function refreshSyncSelects(force) {
    const jobs = [];
    if (force || !picks.rules) jobs.push(api('/api/sync/rules').then((r) => { picks.rules = r.rules || []; }));
    if (force || !picks.hosts) jobs.push(api('/api/remote/hosts').then((r) => { picks.hosts = r.hosts || []; }));
    if (force || !picks.backups) jobs.push(api('/api/backups').then((r) => { picks.backups = r.records || []; }));
    await Promise.all(jobs);
  }
  async function ruleHits(id) {
    await refreshSyncSelects();
    const sel = $('#xi-' + id);
    if (sel && !sel.options.length) renderPreserve();
    showResult(await xget('sync/rules/' + encodeURIComponent(val(id)) + '/hits'), '规则命中');
  }
  async function hostGroup(id) {
    const g = val(id, 'n'), hostID = val(id, 'h');
    if (!g || !hostID) { toast('请填写分组名并选择主机', 'warn'); return; }
    const r = await xpost('host-groups', { host_id: hostID, group: g });
    if (checked(id, 'push')) {
      const ok = await confirmDialog('保存分组后立即整组推送匹配证书，确认继续？');
      if (ok) {
        const p = await xpost('remote/push-group', { group: g }, true);
        showResult({ group: r, push: p }, '分组推送');
        toast('已保存分组并推送');
        return;
      }
    }
    toast('分组已保存'); showResult(r, '主机分组');
  }
  async function reloadHooks(id) {
    const hooks = safeJSON(val(id), null);
    if (!Array.isArray(hooks)) { toast('请输入合法的 JSON 数组', 'err'); return; }
    const r = await xpost('reload-hooks', { hooks });
    toast('白名单钩子已保存'); showResult(r, 'reload 钩子');
  }
  async function conflictCheck() { showResult(await xpost('sync/conflict-check', {}), '冲突检测'); }
  async function retryFailed() {
    const r = await xpost('sync/retry-failed', {}, true);
    toast('已完成失败项重试'); showResult(r, '失败项重试');
  }
  async function hostKeys(id) {
    if (val(id, 'e') && val(id, 'f')) {
      const r = await xpost('host-keys', { endpoint: val(id, 'e'), fingerprint: val(id, 'f') });
      toast('指纹已记录'); showResult(r, '主机指纹');
    } else {
      showResult(await xget('host-keys'), '主机指纹');
    }
  }
  async function rulesIO(id) {
    if (checked(id, 'imp')) {
      const parsed = safeJSON(val(id, 'j'), null);
      if (!parsed || !Array.isArray(parsed.rules)) { toast('JSON 需包含 rules 数组', 'err'); return; }
      const r = await xpost('sync/rules/import', { rules: parsed.rules });
      picks.rules = null;
      toast('已导入规则（默认不远程推送）'); showResult(r, '规则导入');
    } else {
      const text = await api('x/sync/rules/export', { raw: true }).then((r) => r.text());
      showResult(text, '规则导出');
    }
  }
  async function dirTemplate(id) {
    const r = await xpost('sync/dir-template', { template: val(id) });
    prefs.dirTpl = val(id);
    toast('模板已保存'); showResult(r, '目录模板');
  }

  async function dashboard() { showResult(await xget('dashboard'), '今日概览'); }

  // 首页今日概览（v0.1.89）：复用 /api/x/dashboard，展示健康分与最多 3 项待办。
  // 失败时静默隐藏，不影响证书首页主流程；不写内联样式（CSP style-src 'self'）。
  let homeTimer = null;
  async function loadHomeOverview() {
    const box = $('#home-overview');
    if (!box) return;
    try {
      const r = await xget('dashboard');
      const score = Math.max(0, Math.min(100, Number(r.health_score) || 0));
      const lvl = score >= 90 ? 'ok' : score >= 70 ? 'warn' : 'bad';
      const todo = [];
      // 待办 chip 可点击跳转（v0.1.90）：按类型映射到对应视图；到期类进入运维中心「到期看板」子页。
      // 桌面触控目标 ≥24px、移动端 ≤640px 由 CSS 补到 ≥44px（.home-ov .chip-link）。
      if (r.urgent) todo.push(`<button class="chip bad chip-link" type="button" data-home-jump="ops" data-home-subtab="expiry">${r.urgent} 张 7 天内到期</button>`);
      if (r.expiring) todo.push(`<button class="chip warn chip-link" type="button" data-home-jump="ops" data-home-subtab="expiry">${r.expiring} 张 ${prefs.expiryDays || 30} 天内到期</button>`);
      if (r.jobs_failed) todo.push(`<button class="chip bad chip-link" type="button" data-home-jump="jobs">${r.jobs_failed} 个任务失败</button>`);
      if (r.drift_items) todo.push(`<button class="chip warn chip-link" type="button" data-home-jump="sync">${r.drift_items} 项配置漂移</button>`);
      if (r.notify_failures) todo.push(`<button class="chip warn chip-link" type="button" data-home-jump="notify">${r.notify_failures} 条通知待重试</button>`);
      const when = r.updated_at ? UI.timeWithRel(r.updated_at) : '';
      let expanded = false;
      // 渲染待办区（v0.1.91）：默认最多 3 项，超过时显示「+N 更多」，点击展开全部、再点收起。
      const renderTodos = () => {
        const shown = expanded ? todo : todo.slice(0, 3);
        const expandBtn = todo.length > 3
          ? `<button class="chip-btn" type="button" data-home-expand aria-expanded="${expanded}">${expanded ? '收起' : `+${todo.length - 3} 更多`}</button>`
          : '';
        const items = box.querySelector('.home-ov-items');
        if (!items) return;
        items.innerHTML = shown.length ? shown.join('') + expandBtn : '<span class="chip ok">暂无待处理项，状态良好</span>';
        items.querySelectorAll('[data-home-jump]').forEach((b) => {
          b.addEventListener('click', () => {
            const v = b.dataset.homeJump;
            if (!v) return;
            switchView(v);
            const st = b.dataset.homeSubtab;
            if (st) document.querySelector(`#${v}-tabs [data-subtab="${st}"]`)?.click();
          });
        });
        items.querySelector('[data-home-expand]')?.addEventListener('click', () => {
          expanded = !expanded;
          renderTodos();
        });
      };
      box.innerHTML = `<div class="home-ov" role="region" aria-label="今日概览">
        <div class="home-ov-score ${lvl}"><b>${score}</b><span>健康分</span></div>
        <div class="home-ov-body">
          <div class="home-ov-title">今日概览 <span class="tiny muted">${esc(when)}</span></div>
          <div class="home-ov-items"></div>
        </div>
        <button class="btn ghost small home-ov-more" type="button" data-home-more>查看详情 →</button>
      </div>`;
      const moreBtn = box.querySelector('[data-home-more]');
      if (moreBtn) moreBtn.addEventListener('click', () => switchView('extras'));
      renderTodos();
      box.classList.remove('hidden');
    } catch (e) {
      box.classList.add('hidden');
    }
  }
  function refreshHome() {
    clearTimeout(homeTimer);
    homeTimer = setTimeout(() => { loadHomeOverview(); }, 120);
  }
  async function auditAdvanced(id) {
    const p = new URLSearchParams();
    if (val(id, 'q')) p.set('q', val(id, 'q'));
    if (val(id, 'u')) p.set('user', val(id, 'u'));
    if (val(id, 'f')) p.set('from', val(id, 'f'));
    if (checked(id, 'csv')) p.set('format', 'csv');
    if (checked(id, 'csv')) {
      const r = await api('x/audit/advanced?' + p.toString(), { raw: true });
      const text = await r.text();
      showResult(text, '审计 CSV');
      toast('已生成 CSV，可点「复制结果」保存');
    } else {
      showResult(await xget('audit/advanced?' + p.toString()), '审计筛选');
    }
  }
  async function jobLog(id) {
    const jid = val(id);
    const text = await api('x/jobs/' + encodeURIComponent(jid) + '/log.txt', { raw: true }).then((r) => r.text());
    showResult(text, '任务日志');
    toast('日志已加载，可复制或下载');
  }
  async function notifyMatrix(id) {
    const m = safeJSON(val(id), {});
    if (m === null || typeof m !== 'object') { toast('请输入合法 JSON 对象', 'err'); return; }
    const r = await xpost('notify/matrix', { matrix: m });
    toast('事件矩阵已保存'); showResult(r, '事件订阅矩阵');
  }
  async function notifyTemplates(id) {
    const r = await xpost('notify/templates', { title: val(id, 't'), body: val(id, 'b') });
    toast('通知模板已保存'); showResult(r, '通知模板');
  }
  async function healthConfig(id) {
    const r = await xpost('health/config', {
      thresholds: { expiry_days: parseInt(val(id, 'd'), 10) || 30, disk_pct: parseInt(val(id, 'p'), 10) || 90 },
    });
    toast('自检阈值已保存'); showResult(r, '自检设置');
  }
  async function trends() { showResult(await xget('trends'), '近 14 天趋势'); }
  async function storageBreakdown() { showResult(await xget('storage/breakdown'), '存储构成'); }
  async function backupVerify(id) {
    let raw = val(id);
    if (!raw) {
      await refreshSyncSelects(true);
      renderPreserve();
      raw = val(id);
      if (!raw) { toast('还没有可校验的备份，请先在运维中心创建备份', 'warn'); return; }
    }
    const r = await xpost('backups/verify', { id: parseInt(raw, 10) });
    toast('备份校验通过'); showResult(r, '备份演练');
  }
  async function quietCalendar() { showResult(await xget('quiet/calendar'), '维护窗口日历'); }

  async function totp() {
    const st = await xget('totp');
    if (st.pending) {
      const code = await new Promise((resolve) => {
        UI.openModal('完成 TOTP 绑定', `<p class="tiny muted">请输入验证器 App 中的 6 位验证码以启用双因素。</p>
          <div class="field"><label for="totp-code">动态验证码</label><input id="totp-code" maxlength="6" inputmode="numeric"></div>`,
          `<button class="btn ghost" id="totp-cancel" type="button">取消</button><button class="btn primary" id="totp-ok" type="button">启用</button>`);
        const done = (v) => { UI.closeModal(); resolve(v); };
        $('#totp-cancel').onclick = () => done('');
        $('#totp-ok').onclick = () => done($('#totp-code').value.trim());
      });
      if (!code) return;
      const r = await xpost('totp/verify', { code });
      toast('双因素已启用'); showResult(r, 'TOTP');
      return;
    }
    if (st.enabled) {
      const ok = await confirmDialog('关闭双因素认证会降低登录安全性，确认继续？');
      if (!ok) return;
      const pwd = await new Promise((resolve) => {
        UI.openModal('关闭双因素认证', `<div class="field"><label for="totp-off-pwd">登录密码</label><input id="totp-off-pwd" type="password" autocomplete="current-password"></div>`,
          `<button class="btn ghost" id="totp-off-cancel" type="button">取消</button><button class="btn primary" id="totp-off-ok" type="button">确认关闭</button>`);
        const done = (v) => { UI.closeModal(); resolve(v); };
        $('#totp-off-cancel').onclick = () => done('');
        $('#totp-off-ok').onclick = () => done($('#totp-off-pwd').value);
      });
      if (!pwd) return;
      const r = await xpost('totp', { action: 'disable', password: pwd });
      toast('双因素已关闭'); showResult(r, 'TOTP');
      return;
    }
    const pwd = await new Promise((resolve) => {
      UI.openModal('绑定双因素认证', `<p class="tiny muted">请输入登录密码以生成新的 TOTP 密钥。</p>
        <div class="field"><label for="totp-pwd">登录密码</label><input id="totp-pwd" type="password" autocomplete="current-password"></div>`,
        `<button class="btn ghost" id="totp-cancel" type="button">取消</button><button class="btn primary" id="totp-ok" type="button">生成密钥</button>`);
      const done = (v) => { UI.closeModal(); resolve(v); };
      $('#totp-cancel').onclick = () => done('');
      $('#totp-ok').onclick = () => done($('#totp-pwd').value);
    });
    if (!pwd) return;
    const r = await xpost('totp', { action: 'setup', password: pwd });
    showResult(r, 'TOTP 绑定');
    toast('密钥已生成，请保存到验证器后输入验证码完成绑定');
    render();
  }
  async function loginAlert(id) {
    const r = await xpost('login-alert', { enabled: checked(id) });
    if (r && typeof r.enabled === 'boolean') prefs.loginAlert = r.enabled;
    toast('异常登录告警已更新'); showResult(r, '登录告警');
  }
  async function tokenTTL(id) {
    const days = Math.min(365, Math.max(0, parseInt(val(id), 10) || 0));
    const r = await xpost('token-ttl', { ttl_days: days });
    prefs.tokenTTL = days;
    toast('Token 有效期已更新'); showResult(r, 'Token 有效期');
  }
  async function ipBulk(id) {
    if (val(id, 't')) {
      showResult(await xpost('ip-allowlist/bulk', { test: val(id, 't') }), '白名单命中测试');
      return;
    }
    const cidrs = splitList(val(id));
    if (!cidrs.length) { toast('请填写 CIDR 列表', 'warn'); return; }
    const r = await xpost('ip-allowlist/bulk', { cidrs });
    toast('已导入白名单'); showResult(r, '批量导入');
  }
  async function reauthToggle(id) {
    const on = checked(id);
    if (on) {
      const ok = await confirmDialog('开启后，吊销证书、导出私钥等敏感操作会要求重新输入密码。确认开启？');
      if (!ok) { $('#xi-41').checked = false; return; }
    }
    const r = await xpost('reauth/settings', { enabled: on });
    prefs.reauth = on;
    toast('已更新二次验密设置'); showResult(r, '二次验密');
  }
  async function sessionDevices() { showResult(await xget('sessions/devices'), '会话设备'); }
  async function securityBaseline() { showResult(await xget('security/baseline'), '安全基线'); }
  async function auditChain(id) {
    const mode = val(id);
    if (mode === 'verify') {
      showResult(await xpost('audit/chain/verify', {}), '审计链校验');
      return;
    }
    if (mode === 'enable') {
      const ok = await confirmDialog('开启后每条新审计记录都会写入链式哈希摘要，确认开启？');
      if (!ok) return;
      const r = await xpost('audit/chain/enable', { enabled: true });
      toast('审计链式哈希已开启'); showResult(r, '审计链');
      return;
    }
    showResult(await xget('audit/chain'), '审计链');
  }

  async function openCommands() { await loadCommands(); $('#cmd-palette').classList.remove('hidden'); $('#cmd-input').value = ''; renderCommands(''); setTimeout(() => $('#cmd-input').focus(), 30); }
  async function loadCommands() { if (!cmdItems.length) { const r = await xget('commands'); cmdItems = r.items || []; } }
  function renderCommands(q) {
    q = q.trim().toLowerCase();
    const list = cmdItems.filter((it) => !q || (it.title + ' ' + it.hint + ' ' + it.kind).toLowerCase().includes(q)).slice(0, 40);
    cmdIdx = Math.min(cmdIdx, Math.max(0, list.length - 1));
    $('#cmd-list').innerHTML = list.length ? list.map((it, i) => `
      <button class="cmd-item ${i === cmdIdx ? 'active' : ''}" data-cmd="${esc(it.kind)}|${esc(it.target)}" type="button">
        <span class="chip">${esc(it.kind)}</span><span class="grow">${esc(it.title)}</span><span class="tiny muted">${esc(it.hint)}</span>
      </button>`).join('') : '<div class="empty"><p>没有匹配的命令</p></div>';
  }
  function runCommand(kind, target) {
    $('#cmd-palette').classList.add('hidden');
    if (kind === 'page') switchView(target);
    else if (kind === 'action' && target === 'refresh') $('#refresh-btn')?.click();
    else if (kind === 'action' && target === 'issue') { switchView('certs'); $('#issue-btn')?.click(); }
    else if (kind === 'cert') {
      switchView('certs');
      setTimeout(() => {
        const btn = document.querySelector(`[data-cert-detail="${CSS.escape(target)}"]`);
        if (btn) btn.click(); else toast('证书行未找到，请在证书页搜索：' + target, 'warn');
      }, 120);
    }
  }
  async function columns(id) {
    const t = val(id, 't'), cols = splitList(val(id, 'c'));
    const r = await xpost('columns', { table: t, columns: cols });
    if (t === 'audit' && UI.refreshAuditCols) UI.refreshAuditCols();
    toast(t === 'audit' ? '列偏好已保存；审计页工具栏「列设置」也可就地修改' : '列偏好已保存'); showResult(r, '表格列偏好');
  }
  async function swStatus() {
    const ok = 'serviceWorker' in navigator;
    let reg = '';
    if (ok) {
      try { const r = await navigator.serviceWorker.getRegistration(); reg = r ? r.scope : '尚未注册'; } catch (e) { reg = '查询失败'; }
    }
    showResult({ supported: ok, registration: reg, policy: '仅缓存静态壳（/、/style.css、/app.js、/extras.js、/assets/logo.png），API 永不缓存' }, '离线缓存状态');
  }
  async function envSnapshot() { showResult(await xget('env-snapshot'), '脱敏环境快照'); }
  async function driftFix() { showResult(await xget('drift/fix-suggestions'), '漂移修复建议'); }
  async function i18nGate() {
    showResult({
      script: 'scripts/i18n-check.py',
      command: 'python scripts/i18n-check.py',
      checks: ['zh/en/ja 静态键一致性', 'data-i18n 全量覆盖', '无重复键', '缺失键返回非零退出码'],
      note: '该脚本已接入 CI；新增界面文案时请同步三种语言。',
    }, '三语守门');
  }

  const RUNNERS = {
    1: inspectCert, 2: rotateKey, 3: revokeReason, 4: preflight, 5: wildcardSuggest,
    6: importPreview, 7: saveTags, 8: renewWindow, 9: chainPref, 10: certExport,
    11: providerTest, 12: dnsMatch, 13: dnsWait, 14: caImpact, 15: caEmail,
    16: eabRotation, 17: issueFallback, 18: challengeHint,
    19: ruleHits, 20: hostGroup, 21: reloadHooks, 22: conflictCheck, 23: retryFailed,
    24: hostKeys, 25: rulesIO, 26: dirTemplate,
    27: dashboard, 28: auditAdvanced, 29: jobLog, 30: notifyMatrix, 31: notifyTemplates,
    32: healthConfig, 33: trends, 34: storageBreakdown, 35: backupVerify, 36: quietCalendar,
    37: totp, 38: loginAlert, 39: tokenTTL, 40: ipBulk, 41: reauthToggle,
    42: sessionDevices, 43: securityBaseline, 44: auditChain,
    45: openCommands, 46: columns, 47: swStatus, 48: envSnapshot, 49: driftFix, 50: i18nGate,
  };

  async function execute(item, btn) {
    if (btn) { btn.disabled = true; const old = btn.textContent; btn.textContent = '处理中…'; }
    try {
      if (item.confirm && !(await confirmDialog(item.confirm))) return;
      await RUNNERS[item.id](item.id);
    } catch (e) {
      toast(e.message || '请求失败，请稍后重试', 'err');
    } finally {
      if (btn) { btn.disabled = false; btn.textContent = item.btn; }
    }
  }

  // ---------- 事件绑定 ----------
  function onView(v) {
    const activeNav = document.querySelector('.nav-item.active');
    if (activeNav && activeNav.scrollIntoView) { try { activeNav.scrollIntoView({ behavior: 'smooth', inline: 'center', block: 'nearest' }); } catch (e) { /* 忽略 */ } }
    if (v === 'certs') { loadHomeOverview(); return; }
    if (v !== 'extras') return;
    // 偏好异步读回后只补写当前 DOM，不重建节点，避免打断已输入的内容。
    if (!prefs.loaded) loadPrefs().catch(() => {});
    renderPreserve();
  }

  function init() {
    $$('#extras-tabs .subtab').forEach((b) => {
      b.addEventListener('click', () => {
        group = b.dataset.group;
        $$('#extras-tabs .subtab').forEach((x) => x.classList.toggle('active', x === b));
        renderPreserve();
      });
    });
    $('#extras-search').addEventListener('input', () => {
      clearTimeout(searchTimer);
      searchTimer = setTimeout(render, 220); // 搜索防抖（规则 23）
    });
    $('#extras-body').addEventListener('click', (e) => {
      const runBtn = e.target.closest('[data-extra-run]');
      if (runBtn) {
        const it = ITEMS.find((x) => x.id === Number(runBtn.dataset.extraRun));
        if (it) execute(it, runBtn);
        return;
      }
      const cpBtn = e.target.closest('[data-extra-copy]');
      if (cpBtn) {
        const text = $('#extras-result').textContent;
        if (!text) { toast('暂无结果可复制', 'warn'); return; }
        copyText(text, '结果已复制');
        return;
      }
      // 列名 chips（v0.1.95，item 46）：点击 toggle（已含则移除、未含则追加），与输入框双向同步（与审计弹窗一致）
      const chipBtn = e.target.closest('[data-xcol-chip]');
      if (chipBtn) {
        const item = chipBtn.closest('[data-extra-id]');
        const input = item && item.querySelector('input[id$="-c"]');
        if (!input) return;
        const k = chipBtn.dataset.xcolChip;
        const parts = [...new Set(input.value.split(/[,，、\s]+/).map((s) => s.trim()).filter(Boolean))];
        const next = parts.includes(k) ? parts.filter((c) => c !== k) : [...parts, k];
        input.value = next.join(', ');
        item.querySelectorAll('[data-xcol-chip]').forEach((b) => {
          const on = next.includes(b.dataset.xcolChip);
          b.classList.toggle('active', on);
          b.setAttribute('aria-pressed', on ? 'true' : 'false');
        });
      }
    });
    $('#extras-result').addEventListener('click', (e) => { if (e.target.tagName === 'PRE') copyText(e.target.textContent, '结果已复制'); });
    $('#xi-25-imp')?.addEventListener('change', () => {});
    // 委托监听动态生成的导入勾选框
    $('#extras-body').addEventListener('change', (e) => {
      if (e.target.id === 'xi-25-imp') $('#xi-25-wrap')?.classList.toggle('hidden', !e.target.checked);
    });

    // 移动端横向导航：点击后把当前项滚动到视野中间，避免激活页藏在屏外
    const centerNav = (btn) => { if (btn && btn.scrollIntoView) { try { btn.scrollIntoView({ behavior: 'smooth', inline: 'center', block: 'nearest' }); } catch (e) { /* 忽略 */ } } };
    $('#nav')?.addEventListener('click', (e) => { const b = e.target.closest('.nav-item'); if (b) setTimeout(() => centerNav(b), 60); });

    // 命令面板
    $('#cmd-close').onclick = () => $('#cmd-palette').classList.add('hidden');
    $('#cmd-input').addEventListener('input', () => { cmdIdx = 0; renderCommands($('#cmd-input').value); });
    $('#cmd-input').addEventListener('keydown', (e) => {
      const list = $$('#cmd-list .cmd-item');
      if (e.key === 'ArrowDown') { e.preventDefault(); cmdIdx = Math.min(cmdIdx + 1, list.length - 1); renderCommands($('#cmd-input').value); }
      else if (e.key === 'ArrowUp') { e.preventDefault(); cmdIdx = Math.max(cmdIdx - 1, 0); renderCommands($('#cmd-input').value); }
      else if (e.key === 'Enter' && list[cmdIdx]) {
        const [kind, target] = list[cmdIdx].dataset.cmd.split('|');
        runCommand(kind, target);
      }
    });
    $('#cmd-list').addEventListener('click', (e) => {
      const b = e.target.closest('.cmd-item');
      if (b) { const [kind, target] = b.dataset.cmd.split('|'); runCommand(kind, target); }
    });
    document.addEventListener('keydown', (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        if ($('#main-view').classList.contains('hidden')) return;
        e.preventDefault();
        openCommands();
      }
    });

    // 静态壳离线缓存（仅 HTTPS 或本机，避免 HTTP 公网注册失败刷错误）
    if ('serviceWorker' in navigator && (location.protocol === 'https:' || location.hostname === '127.0.0.1' || location.hostname === 'localhost')) {
      window.addEventListener('load', () => navigator.serviceWorker.register('/sw.js').catch(() => {}));
    }
    render();
  }

  window.ACMESHExtras = { onView, refreshHome, openCommands, xpost, xget };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
