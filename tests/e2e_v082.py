#!/usr/bin/env python3
"""v0.1.82 端到端测试：SMTP 邮件通知渠道的保存、掩码、加密与校验。"""
import http.client
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import time

BASE_HOST = "127.0.0.1"
PORT = int(os.environ.get("E2E_PORT", "18084"))
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.environ.get("E2E_BIN", "/tmp/build/acmesh-panel")
ACME_BIN = os.environ.get("E2E_ACME_BIN", os.path.join(ROOT, "tests", "fake-acme.sh"))
WORK = os.environ.get("E2E_WORK", "/tmp/e2e-v082")
ACME_HOME = WORK + "/acme"
DATA = WORK + "/data"
SYNC_DIR = WORK + "/certs"
PASSWORD = "E2eV082Pass!2026"

passed = 0
failed = []


def check(name, cond, extra=""):
    global passed
    if cond:
        passed += 1
        print(f"  \033[32mPASS\033[0m {name}")
    else:
        failed.append(name)
        print(f"  \033[31mFAIL\033[0m {name} {extra}")


class Client:
    def __init__(self):
        self.cookies = {}
        self.csrf = None

    def req(self, method, path, body=None, headers=None, csrf=True):
        h = {"Host": f"{BASE_HOST}:{PORT}", "Accept": "application/json"}
        if body is not None:
            h["Content-Type"] = "application/json"
            body = json.dumps(body).encode()
        if self.cookies:
            h["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        if csrf and self.csrf and method not in ("GET", "HEAD"):
            h["X-CSRF-Token"] = self.csrf
        if headers:
            h.update(headers)
        conn = http.client.HTTPConnection(BASE_HOST, PORT, timeout=30)
        conn.request(method, path, body=body, headers=h)
        r = conn.getresponse()
        data = r.read()
        for k, v in r.getheaders():
            if k.lower() == "set-cookie":
                first = v.split(";")[0]
                if "=" in first:
                    ck, cv = first.split("=", 1)
                    if cv == "":
                        self.cookies.pop(ck, None)
                    else:
                        self.cookies[ck] = cv
        status = r.status
        conn.close()
        return status, data

    def j(self, method, path, body=None, **kw):
        st, data = self.req(method, path, body, **kw)
        try:
            return st, json.loads(data)
        except Exception:
            return st, data


def main():
    shutil.rmtree(WORK, ignore_errors=True)
    for d in (ACME_HOME, DATA, SYNC_DIR):
        os.makedirs(d, exist_ok=True)

    env = dict(os.environ)
    env.update({
        "ACME_PANEL_LISTEN": f"{BASE_HOST}:{PORT}",
        "ACME_HOME": ACME_HOME,
        "ACME_BIN": ACME_BIN,
        "ACME_PANEL_DATA": DATA,
        "ACME_PANEL_USER": "admin",
        "ACME_PANEL_PASSWORD": PASSWORD,
        "ACME_PANEL_CRON": "0",
        "ACME_PANEL_SYNC_DIR": SYNC_DIR,
        "TZ": "Asia/Shanghai",
    })
    log = open(WORK + "/panel.log", "w+")
    proc = subprocess.Popen([BIN], env=env, stdout=log, stderr=subprocess.STDOUT)
    try:
        c = Client()
        ok = False
        for _ in range(80):
            try:
                st, _ = c.req("GET", "/api/health")
                if st == 200:
                    ok = True
                    break
            except Exception:
                pass
            time.sleep(0.15)
        check("服务启动", ok)
        if not ok:
            log.seek(0)
            print(log.read())
            return 1

        st, j = c.j("POST", "/api/login", {"username": "admin", "password": PASSWORD})
        check("登录成功", st == 200 and j.get("csrf"), (st, j))
        c.csrf = j["csrf"]

        st, j = c.j("GET", "/api/notify/catalog")
        kinds = j.get("kinds", []) if isinstance(j, dict) else []
        smtp = next((k for k in kinds if k.get("code") == "smtp"), None)
        check("目录包含 SMTP 渠道与字段定义", smtp is not None
              and smtp.get("optional_secret") is True
              and [f.get("key") for f in smtp.get("fields", [])] == ["user", "from", "to", "tls"], smtp)

        base = {
            "name": "mail-alerts", "kind": "smtp", "target": "127.0.0.1:1",
            "secret": "mail-app-password-2026",
            "fields": {"user": "alerts@example.net", "from": "alerts@example.net",
                       "to": "me@example.net,ops@example.net", "tls": "starttls"},
            "events": ["cert_expiring", "issue_failed"], "enabled": True,
        }
        st, j = c.j("POST", "/api/notify", dict(base, target="https://smtp.example.net"))
        check("SMTP 主机拒绝 http(s) 前缀", st == 400, (st, j))
        st, j = c.j("POST", "/api/notify", dict(base, fields=dict(base["fields"], user="")))
        check("填写密码时必须填用户名", st == 400, (st, j))
        st, j = c.j("POST", "/api/notify", dict(base, fields=dict(base["fields"], to="not-an-email")))
        check("非法收件邮箱被拒绝", st == 400, (st, j))

        st, j = c.j("POST", "/api/notify", base)
        check("SMTP 渠道保存成功", st == 200 and j.get("id"), (st, j))
        nid = j.get("id", "") if isinstance(j, dict) else ""

        st, j = c.j("GET", "/api/notify")
        text = json.dumps(j, ensure_ascii=False)
        item = next((n for n in j.get("notifiers", []) if n.get("id") == nid), None)
        check("SMTP 字段回显但密码只回掩码", item is not None
              and item.get("fields", {}).get("from") == "alerts@example.net"
              and "mail-app-password-2026" not in text and "••" in text, text[:400])

        con = sqlite3.connect(os.path.join(DATA, "panel.db"))
        state_raw = con.execute("SELECT value FROM state WHERE key='main'").fetchone()[0]
        con.close()
        check("SMTP 密码与收件人加密落盘", "mail-app-password-2026" not in state_raw
              and "ops@example.net" not in state_raw, state_raw[:200])

        st, j = c.j("POST", "/api/notify", {
            "id": nid, "name": "mail-alerts", "kind": "smtp",
            "events": ["cert_expiring"], "enabled": True,
            "keep_target": True, "keep_secret": True, "keep_fields": True,
        })
        check("留空编辑保留 SMTP 原有配置", st == 200, (st, j))
        st, j = c.j("GET", "/api/notify")
        item = next((n for n in j.get("notifiers", []) if n.get("id") == nid), None)
        check("保留字段仍可见", item is not None
              and item.get("fields", {}).get("to") == "me@example.net,ops@example.net", item)

        st, j = c.j("POST", "/api/notify/" + nid + "/test", {})
        check("SMTP 测试失败时返回明确错误而非崩溃", st == 502 and isinstance(j, dict), (st, j))
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            proc.kill()
        log.close()

    total = passed + len(failed)
    print(f"\n结果: {passed}/{total} 通过")
    if failed:
        print("失败项:")
        for f in failed:
            print("  -", f)
        with open(WORK + "/panel.log") as fh:
            print("\n--- 服务日志 ---\n" + fh.read()[-4000:])
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
