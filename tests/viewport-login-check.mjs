#!/usr/bin/env node
/**
 * 登录后多视口检查（P0-001，零依赖，需 Node >= 22 的全局 WebSocket）。
 *
 * 流程：启动本机 Chrome/Edge headless（全新临时 profile）→ 真实登录
 * （填 #login-user/#login-pass 并点 #login-btn）→ 对 390/768/1280 三档视口
 * 逐档检查：横向溢出、触控目标高度（移动 44px / 桌面 24px）、明暗两主题、
 * 运行时异常（Runtime.exceptionThrown）。
 *
 * 用法：
 *   node tests/viewport-login-check.mjs http://127.0.0.1:18090 --password 'StrongPass12345Ab'
 *   ACME_PANEL_VIEWPORT_PASSWORD=... node tests/viewport-login-check.mjs [url]
 * 选项：--chrome <path> 指定浏览器；--heights 390,768,1280 自定义视口宽。
 *
 * 已知边界：headless 不等于真机（无僵尸 SW 场景）；不点击业务按钮、不填业务表单，
 * 交互流程仍需 e2e/手工覆盖。结果输出到 stdout，任何 FAIL 退出码 1。
 */
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { appendFileSync } from 'node:fs';

const args = process.argv.slice(2);
const opt = (k, d) => {
  const i = args.indexOf(k);
  return i >= 0 && args[i + 1] && !args[i + 1].startsWith('--') ? args[i + 1] : d;
};
const url = args.find((a) => /^https?:\/\//.test(a)) || 'http://127.0.0.1:18090';
const password = opt('--password', process.env.ACME_PANEL_VIEWPORT_PASSWORD || '');
const username = opt('--user', process.env.ACME_PANEL_VIEWPORT_USER || 'admin');
const widths = (opt('--heights', '390,768,1280')).split(',').map((n) => parseInt(n, 10)).filter(Boolean);
const reportPath = opt('--report', ''); // 可选：结果报告落盘（CI 归档用），纯文本无 ANSI 色。
if (!password) { console.error('VIEWPORT_LOGIN_CHECK FAIL: 未提供密码（--password 或 ACME_PANEL_VIEWPORT_PASSWORD）'); process.exit(1); }
const stripAnsi = (s) => s.replace(/\x1b\[[0-9;]*m/g, '');
const writeReport = (line) => { if (reportPath) { try { appendFileSync(reportPath, stripAnsi(line) + '\n'); } catch { /* 报告写失败不影响检查 */ } } };

// ---------- 浏览器发现 ----------
function findChrome() {
  const env = process.env.CHROME_BIN || process.env.CHROME_PATH;
  if (env && existsSync(env)) return env;
  const cands = [
    'google-chrome-stable', 'google-chrome', 'chromium-browser', 'chromium', 'msedge',
    'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
    'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
    'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe',
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
    '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge',
  ];
  for (const c of cands) {
    try { const r = spawnSync(c, ['--version'], { timeout: 8000 }); if (r.status === 0) return c; }
    catch { /* 不存在，继续找 */ }
  }
  return null;
}

// ---------- CDP 最小客户端 ----------
class CDP {
  constructor(ws) {
    this.ws = ws; this.id = 0; this.pending = new Map(); this.exceptions = [];
    ws.addEventListener('message', (ev) => {
      const m = JSON.parse(ev.data);
      if (m.id && this.pending.has(m.id)) {
        const { resolve, reject } = this.pending.get(m.id);
        this.pending.delete(m.id);
        m.error ? reject(new Error(m.error.message)) : resolve(m.result);
      } else if (m.method === 'Runtime.exceptionThrown') {
        const d = m.params.exceptionDetails;
        this.exceptions.push(d.exception?.description || d.text || 'unknown exception');
      }
    });
  }
  send(method, params = {}) {
    const id = ++this.id;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }
  async eval(expr) {
    const r = await this.send('Runtime.evaluate', { expression: expr, returnByValue: true, awaitPromise: true });
    if (r.exceptionDetails) {
      throw new Error('eval: ' + (r.exceptionDetails.exception?.description || r.exceptionDetails.text));
    }
    return r.result.value;
  }
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let passed = 0, failed = 0;
const ok = (name) => { passed++; const line = `  \x1b[32mPASS\x1b[0m ${name}`; console.log(line); writeReport(line); };
const fail = (name, extra = '') => { failed++; const line = `  \x1b[31mFAIL\x1b[0m ${name} ${extra}`; console.log(line); writeReport(line); };

async function waitUntil(fn, timeoutMs, label) {
  const deadline = Date.now() + timeoutMs;
  let last = null;
  while (Date.now() < deadline) {
    last = await fn();
    if (last) return true;
    await sleep(300);
  }
  console.log(`  [超时] ${label}（最后一次=${last}）`);
  return false;
}

(async () => {
  const chrome = opt('--chrome', null) || findChrome();
  if (!chrome) { console.error('VIEWPORT_LOGIN_CHECK FAIL: 未找到 Chrome/Edge（可用 --chrome 指定）'); process.exit(1); }
  const dir = mkdtempSync(join(tmpdir(), 'vp-login-'));
  const port = 9300 + Math.floor(Math.random() * 400);
  // 非 Windows 用独立进程组启动，退出时整组终止，避免 headless 子进程残留占用端口。
  const proc = spawn(chrome, [
    '--headless=new', `--remote-debugging-port=${port}`, `--user-data-dir=${dir}`,
    '--no-first-run', '--no-default-browser-check', '--disable-gpu', 'about:blank',
  ], { stdio: 'ignore', detached: process.platform !== 'win32' });
  const killTree = () => {
    try {
      if (process.platform === 'win32') {
        spawn('taskkill', ['/PID', String(proc.pid), '/T', '/F'], { stdio: 'ignore' });
      } else {
        try { process.kill(-proc.pid, 'SIGTERM'); } catch { proc.kill('SIGTERM'); }
      }
    } catch { /* 已退出 */ }
  };

  try {
    // 等待 DevToolsActivePort 就绪（端口=0 不行，这里用随机端口 + 轮询 /json/version）
    let version = null;
    for (let i = 0; i < 40 && !version; i++) {
      try {
        const res = await fetch(`http://127.0.0.1:${port}/json/version`);
        if (res.ok) version = await res.json();
      } catch { await sleep(250); }
    }
    if (!version) throw new Error('CDP 端口未就绪');

    // 用 browser 级 ws 建页（attach 到默认 about:blank 目标即可）
    const list = await (await fetch(`http://127.0.0.1:${port}/json`)).json();
    const page = list.find((t) => t.type === 'page') || list[0];
    const ws = new WebSocket(page.webSocketDebuggerUrl);
    await new Promise((res, rej) => { ws.addEventListener('open', res); ws.addEventListener('error', rej); });
    const cdp = new CDP(ws);
    await cdp.send('Page.enable');
    await cdp.send('Runtime.enable');

    // ---------- 登录 ----------
    await cdp.send('Page.navigate', { url });
    const loginReady = await waitUntil(async () => {
      try { return await cdp.eval(`!!document.querySelector('#login-pass')`); } catch { return false; }
    }, 15000, '登录页加载');
    if (!loginReady) throw new Error('登录页未加载（检查 URL 与服务状态）');
    await cdp.eval(`(() => {
      const u = document.querySelector('#login-user'); const p = document.querySelector('#login-pass');
      u.value = ${JSON.stringify(username)}; p.value = ${JSON.stringify(password)};
      u.dispatchEvent(new Event('input', { bubbles: true })); p.dispatchEvent(new Event('input', { bubbles: true }));
      return true; })()`);
    await cdp.eval(`document.querySelector('#login-btn').click(); true`);
    const loggedIn = await waitUntil(async () => {
      try {
        return await cdp.eval(`document.querySelector('#login-view').classList.contains('hidden') && !!document.querySelector('#home-overview')`);
      } catch { return false; }
    }, 15000, '登录成功');
    if (!loggedIn) {
      const err = await cdp.eval(`(document.querySelector('#login-error')||{}).textContent || ''`);
      fail('登录', `登录失败：${err || '页面未切换到主界面'}`);
      throw new Error('login failed');
    }
    ok(`登录 ${username}@${url}`);

    // ---------- 健康分采集（v0.1.93，进报告与 CI job summary，失败不阻塞检查） ----------
    // 全新 profile 下 SW 首次注册窗口可能吞掉首个页面 fetch，重试一次提高采集成功率。
    let dash = null;
    for (let i = 0; i < 2 && !dash; i++) {
      try { dash = await cdp.eval(`fetch('/api/x/dashboard').then(r => r.ok ? r.json() : null).catch(() => null)`); } catch { dash = null; }
      if (!dash) await sleep(400);
    }
    try {
      if (dash && dash.health_score != null) {
        const hs = `健康分 ${dash.health_score}（urgent=${dash.urgent || 0} expiring=${dash.expiring || 0} jobs_failed=${dash.jobs_failed || 0} drift=${dash.drift_items || 0} notify=${dash.notify_failures || 0}）`;
        writeReport(`  [环境] ${hs}`);
        console.log(`  [环境] ${hs}`);
      }
    } catch { /* 采集失败不影响检查 */ }

    // ---------- 多视口检查 ----------
    const checkExpr = (minH) => `(() => {
      const de = document.documentElement;
      const overflow = Math.max(0, de.scrollWidth - de.clientWidth);
      const small = [];
      const sel = 'button, a, input, select, textarea, [role="button"]';
      for (const el of document.querySelectorAll(sel)) {
        const r = el.getBoundingClientRect();
        if (r.width === 0 || r.height === 0) continue;
        const cs = getComputedStyle(el);
        if (cs.visibility === 'hidden' || cs.display === 'none' || cs.pointerEvents === 'none') continue;
        if (r.height < ${minH}) small.push({ t: el.tagName.toLowerCase(), id: el.id || '', c: String(el.classList || '').slice(0, 40), h: Math.round(r.height) });
      }
      return { overflow, small, theme: document.documentElement.dataset.theme || '' };
    })()`;

    for (const w of widths) {
      const mobile = w <= 640;
      const minH = mobile ? 44 : 24;
      for (const theme of ['dark', 'light']) {
        await cdp.send('Emulation.setDeviceMetricsOverride', { width: w, height: mobile ? 844 : 900, deviceScaleFactor: 1, mobile });
        // 显式切到目标主题：当前主题不符才点切换按钮，避免盲目 toggle 累积错位。
        await cdp.eval(`(() => {
          const cur = document.documentElement.dataset.theme || 'dark';
          if (cur !== ${JSON.stringify(theme)}) document.querySelector('#theme-toggle')?.click();
          return true; })()`);
        await sleep(250);
        const cur = await cdp.eval(`document.documentElement.dataset.theme || 'dark'`);
        const r = await cdp.eval(checkExpr(minH));
        const label = `视口 ${w}px ${theme}`;
        if (r.overflow > 2) fail(label, `横向溢出 ${r.overflow}px`);
        else ok(`${label} 无溢出`);
        if (r.small.length) fail(`${label} 触控目标`, `${r.small.length} 个 < ${minH}px：` + r.small.slice(0, 5).map((s) => `${s.t}#${s.id}.${s.c}=${s.h}px`).join(', '));
        else ok(`${label} 触控目标 ≥ ${minH}px`);
        if (cur !== theme) fail(`${label} 主题切换`, `期望 ${theme}，实际 ${cur}`);
        else ok(`${label} 主题生效`);
      }
    }

    // ---------- 运行时异常 ----------
    const realErrors = cdp.exceptions.filter((e) => !/Extension|favicon/i.test(e));
    if (realErrors.length) fail('运行时异常', realErrors.slice(0, 3).join(' | '));
    else ok('无运行时异常');

    const summary = `VIEWPORT_LOGIN_CHECK ${failed === 0 ? 'OK' : 'FAIL'} passed=${passed} failed=${failed}`;
    console.log(summary);
    writeReport(`#${'='.repeat(60)}`);
    writeReport(summary);
    ws.close();
    process.exit(failed === 0 ? 0 : 1);
  } catch (e) {
    console.error(`VIEWPORT_LOGIN_CHECK FAIL: ${e.message}`);
    writeReport(`VIEWPORT_LOGIN_CHECK FAIL: ${e.message}`);
    process.exitCode = 1;
  } finally {
    killTree();
    try { rmSync(dir, { recursive: true, force: true }); } catch { /* 临时目录可留 */ }
  }
})();
