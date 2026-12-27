# acmesh-panel HTTP API 参考

本文描述 acmesh-panel v0.1.82 的全部 HTTP 接口。面板是单二进制服务，默认监听容器内 `0.0.0.0:8080`，通常由 nginx / Caddy 反向代理对外提供 HTTPS。所有路径均以 `/api` 开头。

> 仅限管理你拥有或已获明确授权的域名与服务器。详见 [DISCLAIMER.md](../DISCLAIMER.md)。

## 1. 认证方式

面板支持两种认证方式，**不可混用**：

| 方式 | 适用范围 | 凭据 | 状态变更 |
|---|---|---|---|
| 会话 Cookie | 前端全部接口 | 登录后下发 `HttpOnly` Cookie；写操作另需 `X-CSRF-Token` | 允许 |
| 只读 API Token | 标记的 GET 端点 | `X-API-Token: acmp_...` | **禁止** |

### 1.1 会话登录

```http
POST /api/login
Content-Type: application/json

{"username": "admin", "password": "..."}
```

响应包含 `csrf` 字段。后续所有状态变更请求（POST / DELETE）都必须在请求头携带 `X-CSRF-Token: <csrf>`。未登录访问受保护接口返回 `401`，CSRF 缺失或错误返回 `403`。登录失败按 IP + 用户名指数退避锁定。

会话存放在内存中，面板重启后失效；空闲超时与最长有效期双重限制。可在「安全中心 → 会话管理」强制下线。

### 1.2 只读 Token

在「安全中心 → 只读令牌」创建。Token 明文**仅在创建响应中显示一次**，服务端只保存 SHA-256 哈希。

```bash
curl -H "X-API-Token: acmp_xxxxxxxx" https://acme.example.com/api/certs
```

Prometheus 的 `bearer_token_file` 会发送 `Authorization: Bearer <token>`，面板同样接受该请求头（仅对 GET/HEAD 生效）。

Token 仅允许 `GET` / `HEAD`，且必须落在授权的 scope 内：

| Scope | 可访问的只读端点 |
|---|---|
| `certs` | `/api/certs`、`/api/certs/{name}` |
| `jobs` | `/api/jobs` |
| `sync` | `/api/sync/*`、`/api/remote/*`（仅 GET） |
| `audit` | `/api/audit` |
| `overview` | `/api/overview`、`/api/storage`、`/api/health/report`、`/api/expiry`、`/api/ari`、`/api/metrics` |

创建时不选 scope 表示允许全部只读端点。Token 不能访问令牌管理、改密、备份导出、私钥读取等敏感端点；即使携带会话 Cookie，只要请求头出现 `X-API-Token`，就按 Token 权限判定，避免会话掩盖越权。Token 同时受 IP 白名单与「仅允许 HTTPS」策略约束。

### 1.3 通用响应格式

成功返回 JSON；失败返回：

```json
{"error": "错误描述"}
```

常用状态码：`400` 参数错误、`401` 未认证、`403` 无权限 / CSRF 失败、`404` 资源不存在、`409` 状态冲突、`429` 请求过于频繁、`202` 任务已排队。

## 2. 总览与证书

| 方法 | 路径 | 认证 | 说明 |
|---|---|---|---|
| GET | `/api/health` | 无 | 容器健康检查；即使开启 HTTPS-only 也放行 |
| GET | `/api/overview` | 读 | 首页概览统计 |
| GET | `/api/storage` | 读 | 存储使用量 |
| GET | `/api/certs` | 读 | 证书列表 |
| POST | `/api/certs/import` | 会话 | 导入已有证书 PEM + 私钥 PEM；同名目录需 `force: true` 才覆盖 |
| GET | `/api/ari?name=...` | 读 | CA 建议续期窗口（RFC 9773），`name` 省略时查询全部 |
| GET | `/api/certs/{name}` | 会话 | 证书详情（含 SAN、签发者、有效期、文件清单） |
| GET | `/api/certs/{name}/pem/{kind}` | 会话 | 读取证书 PEM；`kind` 为 `cert` / `chain` / `fullchain` / `key` |
| POST | `/api/certs/{name}/key` | 会话 | 查看私钥，需二次确认；60 秒后前端清屏并记审计 |
| POST | `/api/certs/{name}/renew` | 会话 | 续期单张；body `{"force": false}` |
| POST | `/api/certs/{name}/revoke` | 会话 | 吊销证书 |
| POST | `/api/certs/{name}/remove` | 会话 | 移除证书；body `{"purge": false}` 可同时清理目录 |
| POST | `/api/certs/{name}/install` | 会话 | 部署证书到配置的目录 |
| POST | `/api/certs/{name}/email` | 会话 | 设置该域名专属 ACME 邮箱 |
| POST | `/api/certs/{name}/verify` | 会话 | 校验链、私钥匹配、有效期与 OCSP 状态 |
| POST | `/api/issue` | 会话 | 签发单张证书 |
| POST | `/api/issue/batch` | 会话 | 批量签发，最多 50 个域名 |
| POST | `/api/renew-all` | 会话 | 运行 `acme.sh --cron` 检查全部续期 |

### 2.1 批量签发

```http
POST /api/issue/batch
Content-Type: application/json

{
  "domains": ["example.com", "*.example.com", "www.example.com"],
  "credential": "my-dns",
  "keylength": "ec-256",
  "ca": "letsencrypt",
  "email": "admin@example.com",
  "dns_sleep": 0,
  "force": false
}
```

`credential` 为已保存的凭证名；留空时用 `code` + `env` 临时填写。`keylength` 支持 `ec-256`、`ec-384`、`2048`、`4096`。同一主域的裸域与泛域（如 `example.com` 与 `*.example.com`，去掉 `*.` 前缀后相同）会合并为一张证书、一个任务——它们共用同一条 `_acme-challenge` TXT 记录，并行签发在 DuckDNS 等服务商上会互相覆盖；其余域名各自独立排队。返回 `{"jobs": [{"id", "domain", "domains", "cert_name"}], "count": 任务数, "queued": true}`，`domains` 为该任务覆盖的完整域名列表。

**EAB（外部账户绑定）**：`POST /api/issue` 与 `/api/issue/batch` 可附 `eab_cred`（已保存的 EAB 凭证名，见第 4 节），或临时填 `eab_kid` + `eab_hmac_key`（必须成对）。Google Trust Services 注册新账户必填，ZeroSSL 可选；HMAC 若为标准 base64（含 `+` `/` `=`），会自动转换为 acme.sh 需要的无 padding base64url。已保存凭证的 CA 必须与本次签发一致，否则返回 `400`。凭据经加密后随任务存储，仅在调用 acme.sh 前转为命令行参数，不出现在任务预览、日志或重选接口中。DuckDNS 每个域名只有一条共享 TXT，不能同时为同一域名签多个条目，请在签发前确认。

**DNS 委托（CNAME alias）**：单签发与批量均可附 `challenge_alias`（如 `alias.example.net`，也可填 `_acme-challenge.alias.example.net.`）。需先把 `_acme-challenge.主域` CNAME 指向别名域；参数以 acme.sh 的 `--challenge-alias` 紧跟首个 `-d` 传入，并写入证书配置供续期复用，重选快照会保留该值。多个域名共用同一别名 TXT 槽位时仍需避免并行签发互踩。

`GET /api/catalog` 的 `cas` 项带 `requires_eab`、`supports_eab`、`hint` 字段，前端据此显示 EAB 输入框和 CA 提示。

### 2.2 批量续期

```http
POST /api/expiry/renew
Content-Type: application/json

{"names": ["example.com", "example.com_ecc"], "force": false}
```

`names` 为到期看板返回的证书 `name` 字段；自动去重、最多 50 个、非法证书名直接拒绝。不存在的证书会被跳过并在 `skipped` 中列出。返回 `202` 与 `{"jobs": [{"id": "...", "domain": "...", "name": "..."}], "queued": 2, "skipped": []}`。

### 2.3 证书导入与 ARI

导入请求体：

```json
{
  "cert_pem": "-----BEGIN CERTIFICATE-----\n...",
  "key_pem": "-----BEGIN PRIVATE KEY-----\n...",
  "chain_pem": "",
  "name": "example.com",
  "ca": "letsencrypt",
  "force": false
}
```

服务端用 `tls.X509KeyPair` 校验私钥与证书匹配，按 CN/SAN 推导目录名（可用 `name` 覆盖），私钥以 `0600` 写入 acme.sh 目录。响应 `{"ok": true, "name": "...", "domain": "...", "expires": "...", "note": "..."}`。导入证书不会被 acme.sh 自动续期。

`GET /api/ari` 逐张证书向 CA 目录的 `renewalInfo` 发未认证 GET：路径为 `<base>/<base64url(AKI keyIdentifier)>.<base64url(serial DER)>`。响应项含 `supported`、`phase`（`early` / `window` / `late`）、`start`、`end` 与可选 `explanation_url`；不支持或查询失败时返回 `supported: false` 与 `error`，不影响其它接口。该接口只提供建议，不改变续期调度，结果按 `Retry-After` 缓存 1 分钟～24 小时。

## 3. 任务

| 方法 | 路径 | 认证 | 说明 |
|---|---|---|---|
| GET | `/api/jobs` | 读 | 任务列表 |
| GET | `/api/jobs/{id}` | 会话 | 任务详情 |
| GET | `/api/jobs/{id}/events` | 会话 | 实时日志（SSE） |
| GET | `/api/jobs/{id}/reissue` | 会话 | 重选参数：`kind/domains/credential/code/keylength/ca/email/dns_sleep/force/temp_env`；凭证明文不回显 |
| POST | `/api/jobs/{id}/cancel` | 会话 | 取消任务 |
| POST | `/api/jobs/{id}/retry` | 会话 | 手动重试（按原参数原样执行，不改参数请用重选） |
| GET | `/api/retry/policy` | 会话 | 查询指数退避策略 |
| POST | `/api/retry/policy` | 会话 | 修改退避策略；body 含 `enabled`、`max_attempts`、`base_delay`、`max_delay` |
| GET | `/api/retry/queue` | 会话 | 当前等待自动重试的任务 |

## 4. 凭证与 CA

| 方法 | 路径 | 认证 | 说明 |
|---|---|---|---|
| GET | `/api/providers` | 会话 | DNS provider 目录与已保存凭证（仅掩码） |
| POST | `/api/providers` | 会话 | 保存凭证 |
| DELETE | `/api/providers/{name}` | 会话 | 删除凭证 |
| GET | `/api/eab-creds` | 读 | 已保存的 EAB 凭证列表（仅掩码） |
| POST | `/api/eab-creds` | 会话 | 保存 EAB 凭证；body `{"name", "ca": "google"|"zerossl", "kid", "hmac"}` |
| DELETE | `/api/eab-creds/{name}` | 会话 | 删除 EAB 凭证 |

EAB 凭证同样以 AES-256-GCM 加密落盘，明文不出现在接口响应中；`ca` 仅支持 `google` 与 `zerossl`，kid/hmac 必须成对且长度 8～256 字符。获取方式：

- **Google Trust Services**：在 Google Cloud 控制台[启用 Public CA API](https://console.cloud.google.com/apis/library/publicca.googleapis.com)，再用[Cloud Shell](https://console.cloud.google.com/?cloudshell=true) 执行 `gcloud publicca external-account-keys create`，将返回的 `keyId` 填 KID、`b64MacKey` 填 HMAC（7 天内有效，标准 base64 会自动转 base64url）。详见[官方文档](https://cloud.google.com/certificate-manager/docs/public-ca-tutorial?hl=zh-cn)。
- **ZeroSSL**：EAB 可留空——留空时 acme.sh 会用请求里的 ACME 邮箱自动向 ZeroSSL 获取 EAB 并注册账户，与旧版行为一致。如果要让证书归到自己的 ZeroSSL 账户下管理，再到[开发者页面](https://app.zerossl.com/developer)点击 Generate EAB Credentials，复制 EAB KID 与 EAB HMAC Key。

面板签发弹窗与凭证页均内置这些直达链接。
| GET | `/api/catalog` | 会话 | CA、密钥类型、DNS provider 目录；含 `default_ca`、`ca_locked`、`ca_options` |
| GET | `/api/acme/accounts` | 会话 | acme.sh 账户摘要，不回显账户私钥 |
| POST | `/api/acme/accounts/default` | 会话 | 切换面板默认 CA；body `{"ca": "zerossl"}`。环境变量 `ACME_PANEL_CA` 锁定时返回 `409` |
| POST | `/api/acme/accounts/key` | 会话 | 导出账户私钥；body `{"id": "...", "password": "当前登录密码"}`。返回 PEM 附件，写入审计 |

## 5. 通知

| 方法 | 路径 | 认证 | 说明 |
|---|---|---|---|
| GET | `/api/notify/catalog` | 会话 | 可订阅事件、渠道类型、静默窗口配置 |
| GET | `/api/notify` | 会话 | 通知渠道列表（凭证掩码）与默认邮箱 |
| POST | `/api/notify` | 会话 | 新增 / 修改渠道 |
| DELETE | `/api/notify/{id}` | 会话 | 删除渠道 |
| POST | `/api/notify/{id}/test` | 会话 | 发送测试消息；**不受静默窗口影响** |
| POST | `/api/notify/default-email` | 会话 | 设置全局默认 ACME 账户邮箱（仅作为 `--accountemail`，不会产生面板通知；Let's Encrypt 已停止到期邮件） |
| GET | `/api/notify/quiet` | 会话 | 静默窗口配置与 `active` 状态 |
| POST | `/api/notify/quiet` | 会话 | 保存静默窗口 |
| GET | `/api/notify/failures` | 会话 | 发送失败队列（`{"failures": [...], "pending": n}`） |
| POST | `/api/notify/failures/{id}/resend` | 会话 | 立即重发；成功即清除记录 |
| DELETE | `/api/notify/failures/{id}` | 会话 | 忽略该失败记录 |

静默窗口 body：

```json
{
  "enabled": true,
  "start_hour": 22,
  "end_hour": 7,
  "days": [1, 2, 3, 4, 5],
  "allow_critical": true
}
```

`days` 为 `0`（周日）至 `6`（周六），空数组表示每天。`start_hour > end_hour` 表示跨午夜窗口。`allow_critical` 为 `true` 时，安全告警与签发 / 续期失败仍会推送。

自动通知失败进入独立表，按 1 / 2 / 4 / 8 分钟退避，最多 5 次；同一「渠道 + 事件 + 标题」只保留一条。`send test` 不进入队列。

`kind: "generic_hmac"` 使用 `secret` 作为 HMAC 密钥，对**原始 JSON body** 计算 `HMAC-SHA256(timestamp + "." + body)`，并发送：

```http
X-ACMESH-Panel-Timestamp: 1700000000
X-ACMESH-Panel-Signature: sha256=<hex>
```

接收方按同一公式复算并做定时常量比较；时间戳可用于限制重放窗口。原有 `generic` 的 Bearer Token 行为保持不变。

### SMTP 邮件渠道

`kind: "smtp"` 由面板直接发信，不依赖 CA 的邮件服务。`target` 为 `host:port`（端口可省略；`starttls` 默认 587、`tls` 默认 465），`secret` 为 SMTP 密码 / 应用专用密码（无认证中继可留空），额外字段放在 `fields`：

| 字段 | 说明 |
|---|---|
| `user` | SMTP 用户名；填写密码时必填 |
| `from` | 发件邮箱 |
| `to` | 收件邮箱，多个用逗号分隔 |
| `tls` | `starttls`（默认）/ `tls` / `none`，`none` 仅建议用于本机中继 |

```json
{
  "name": "mail-alerts", "kind": "smtp", "target": "smtp.example.net:587",
  "secret": "app-password",
  "fields": {
    "user": "alerts@example.net", "from": "alerts@example.net",
    "to": "me@example.net,ops@example.net", "tls": "starttls"
  },
  "events": ["cert_expiring", "issue_failed"], "enabled": true
}
```

整条渠道记录（含密码）加密落盘；列表接口只回显 `fields` 与掩码，密码永不回显。邮件主题按 UTF-8 base64 编码，正文按 base64 传输，避免中文乱码与头部注入。发送失败同样进入通知失败队列，可在通知页重发。修改时未填写的字段可用 `keep_target` / `keep_secret` / `keep_fields` 保留原值。

## 6. 运维中心

| 方法 | 路径 | 认证 | 说明 |
|---|---|---|---|
| POST | `/api/health/check` | 会话 | 立即执行健康自检并保存快照 |
| GET | `/api/health/report` | 读 | 最近 20 次自检结果 |
| GET | `/api/expiry` | 读 | 到期看板四档分组与计数 |
| GET | `/api/metrics` | 读 | Prometheus 文本指标（0.0.4），仅聚合数据 |
| GET | `/api/backups/config` | 会话 | 自动备份策略 |
| POST | `/api/backups/config` | 会话 | 保存备份策略 |
| GET | `/api/backups` | 会话 | 备份记录列表 |
| POST | `/api/backups/run` | 会话 | 立即备份 |
| GET | `/api/backups/{id}/content` | 会话 | 读取备份内容摘要（不下载文件） |
| DELETE | `/api/backups/{id}` | 会话 | 删除备份 |
| GET | `/api/schedules` | 会话 | 统一计划任务与下次执行时间 |
| GET | `/api/export.csv?kind=audit\|jobs\|sync\|diff` | 会话 | CSV 导出，带 UTF-8 BOM；`kind=audit` 另接受 `q` / `action` / `user` / `ip` / `from` / `to` 筛选，上限 5000 条 |

`GET /api/metrics` 输出 `acmesh_panel_up`、`acmesh_panel_build_info`、`acmesh_panel_certificates{status=...}`、`acmesh_panel_cert_min_days_left`、`acmesh_panel_jobs{status=...}`、`acmesh_panel_recent_sync_failures`（近期窗口内的失败数，gauge，可随记录裁剪下降）、`acmesh_panel_notify_failures_total`。不含域名、IP、私钥与任务标题。

## 7. 安全中心

| 方法 | 路径 | 认证 | 说明 |
|---|---|---|---|
| GET | `/api/sessions` | 会话 | 活跃会话列表 |
| DELETE | `/api/sessions/{id}` | 会话 | 强制下线指定会话 |
| POST | `/api/sessions/revoke-others` | 会话 | 下线其它全部会话 |
| GET | `/api/ip-allowlist` | 会话 | 查询 IP/CIDR 白名单 |
| POST | `/api/ip-allowlist` | 会话 | 保存白名单；非法配置保守拒绝非回环来源 |
| POST | `/api/ip-allowlist/test` | 会话 | 测试来源 IP 是否允许 |
| GET | `/api/tokens` | 会话 | 只读令牌列表（仅前缀与哈希） |
| POST | `/api/tokens` | 会话 | 创建令牌；body `{"name": "监控", "scopes": ["certs"]}` |
| DELETE | `/api/tokens/{id}` | 会话 | 吊销令牌，立即生效 |
| GET | `/api/tokens/usage` | 会话 | 令牌最近使用时间 |
| GET | `/api/config-diffs` | 读 | 配置变更 Diff，敏感字段已打码 |

## 8. 证书同步

| 方法 | 路径 | 认证 | 说明 |
|---|---|---|---|
| GET | `/api/sync/catalog` | 会话 | 同步目录与事件目录 |
| GET | `/api/sync/rules` | 会话 | 同步规则列表 |
| POST | `/api/sync/rules` | 会话 | 保存规则 |
| DELETE | `/api/sync/rules/{id}` | 会话 | 删除规则 |
| GET | `/api/sync/events` | 会话 | 同步记录（已合并为批次） |
| DELETE | `/api/sync/events` | 会话 | 清空同步记录 |
| POST | `/api/sync/run` | 会话 | 执行本地同步 |
| POST | `/api/sync/preview` | 会话 | 预览匹配结果，不写文件 |
| GET | `/api/remote/hosts` | 会话 | 远程主机列表 |
| POST | `/api/remote/hosts` | 会话 | 保存远程主机 |
| DELETE | `/api/remote/hosts/{id}` | 会话 | 删除远程主机 |
| POST | `/api/remote/test` | 会话 | 测试 SSH 连接 |
| POST | `/api/remote/files` | 会话 | 列出远程目录 |
| POST | `/api/remote/push` | 会话 | 手动推送到远程主机；有成功写入时自动执行启用的 reload 白名单钩子，响应含 `reload_hooks` |

## 9. 账号与系统

| 方法 | 路径 | 认证 | 说明 |
|---|---|---|---|
| GET | `/api/session` | 会话 | 当前会话信息（用户名、CSRF、凭据来源等） |
| POST | `/api/logout` | 会话 | 登出 |
| POST | `/api/password` | 会话 | 修改密码（12 位以上，含大小写与数字），会下线其它会话 |
| POST | `/api/username` | 会话 | 修改用户名 |
| POST | `/api/cron/schedule` | 会话 | 设置每日检测时间 |
| POST | `/api/retention` | 会话 | 设置记录保留天数 |
| POST | `/api/https/settings` | 会话 | 切换「仅允许 HTTPS」 |
| POST | `/api/cleanup` | 会话 | 按保留天数立即清理 |
| GET | `/api/update/check` | 会话 | 检查新版本；`?force=1` 忽略缓存 |
| POST | `/api/update/settings` | 会话 | 自动检测设置 |
| GET | `/api/backup` | 会话 | 导出完整配置备份（含凭证密文） |
| POST | `/api/backup` | 会话 | 导入配置备份；逐项校验 DNS / 通知 / 远程主机 / EAB 凭证密文能否被当前 `secret.key` 解开，任一不匹配即整份拒绝 |
| POST | `/api/locale` | 会话 | 切换界面语言 `zh` / `en` / `ja` |
| GET | `/api/audit` | 读 | 审计日志 |

## 9.1 v0.1.85 新增端点

| 方法 | 路径 | 认证 | 说明 |
|---|---|---|---|
| GET | `/api/export/calendar.ics` | 读（`overview` scope） | 输出 RFC 5545 日历订阅：每张证书一个到期全天事件，含提前 30 天与 7 天提醒 |
| GET | `/api/drift` | 读（`overview` 或 `sync` scope） | 只读配置漂移检测：同步目标文件 SHA-256、面板默认邮箱与 acme.sh `account.conf`、EAB 凭证所属 CA；不解密、不回显凭证 |
| GET | `/api/tls/probe/settings` | 读（`overview` scope） | 读取 TLS 探针配置（`enabled` 默认 `false`、`timeout` 1–10 秒、`allow_private` 默认 `false`、`after_sync` 默认 `false`、`targets` 最多 20 个 `host:port`） |
| POST | `/api/tls/probe/settings` | 会话 | 保存 TLS 探针配置；保存时校验并丢弃非法 `targets`，开启需管理员二次确认，记录配置 Diff |
| POST | `/api/tls/probe` | 会话 | 执行单次握手探测：`{"name":"证书目录名","target":"host:port","sni":"域名"}`。`target`/`sni` 可空（默认证书主域 + `:443`）。返回本地与线上 SHA-256、是否一致及诊断提示；仅 TLS 握手，不发送 HTTP 请求，连接 pin 已校验 IP；私网目标需 `allow_private=true`（回环始终允许） |
| GET | `/api/drift/settings` | 读（`overview` 或 `sync` scope） | 读取配置漂移定时巡检配置（`enabled` 默认 `false`、`interval_min` 10–1440 默认 60、`notify` 默认 `false`） |
| POST | `/api/drift/settings` | 会话 | 保存漂移巡检配置，记录配置 Diff；仅在漂移集合变化时写 `drift_detected` / `drift_resolved` 审计，可选 `drift_detected` 通知 |

同步后自动核验：开启 `enabled` 且 `after_sync=true` 时，本地同步实际写入证书后按证书主域 `:443` 核验线上指纹；单次最多 5 张、单握手超时 ≤3 秒、总预算 12 秒。不一致写 `tls_probe_mismatch` 审计并发送同名通知，握手失败写 `tls_probe_failed` 审计。

登录限流：除原按 `IP|账号` 的指数退避外，新增按来源 IP 的 15 分钟 20 次失败滑窗上限（触发后锁定 15 分钟），超限返回 429 与 `Retry-After`。单任务 SSE 最多 8 个订阅、全局最多 64 个，超限时返回 429。自动备份失败新增 `backup_failed` 通知事件，分离 `last_success` 与 `last_run`，单周期最多补跑 3 次、间隔至少 10 分钟。

## 9.2 v0.1.87 新增端点（增强中心 `/api/x/*`）

认证列：**读** = 会话 Cookie 或只读 Token 均可（`requireRead`）；**会话** = 仅登录会话 + CSRF；**会话+验密** = 还需请求头 `X-Reauth-Ticket`（先调用 `POST /api/x/reauth` 获取一次性票据，5 分钟内有效、绑定账号与 IP、用后即销）。

### 9.2.1 A 组：证书与签发

| 方法 | 路径 | 认证 | 说明 |
|---|---|---|---|
| GET | `/api/x/cert/{name}/inspect` | 读 | 单证书体检：SAN、序列号、SHA-256 指纹、密钥算法与强度、KeyUsage/EKU、OCSP 与 SCT 是否存在、证书链完整性 |
| POST | `/api/x/cert/{name}/key-rotate` | 会话 | 为单张证书切换密钥算法并强制续签：`{"keylength":"ec-256\|ec-384\|2048\|3072\|4096"}` |
| POST | `/api/x/cert/{name}/revoke-reason` | 会话+验密 | 吊销并登记原因与 CRN：`{"reason":"keyCompromise\|…","crn":"可选"}`；写入 `crn_records` 供审计 |
| GET | `/api/x/preflight?domains=a,b` | 读 | 签发前预检：DNS 解析、CAA 近似匹配、443 探测（仅公网 IP）、已有证书覆盖度；多个域名用逗号分隔 |
| GET | `/api/x/wildcard-suggest?domains=…` | 读 | 按主域推导裸域 + 泛域名合并建议 |
| POST | `/api/x/import/preview` | 会话 | 批量导入预检：`{"cert_pem":"…","key_pem":"可选"}`；只解析不落盘，`key_echoed` 恒为 `false` |
| GET / POST | `/api/x/cert-tags` | 读 / 会话 | 读取 / 保存证书业务标签（每张最多 10 个） |
| GET | `/api/x/renew-window` | 读 | 按到期天数（健康自检阈值）给出建议续期日与紧急程度 |
| GET / POST | `/api/x/chain-pref` | 读 / 会话 | 读取链信息与导出偏好 / 设置 `preference`（`default` 或 `compatible`） |
| POST | `/api/x/cert/{name}/export` | 会话+验密 | `{"format":"bundle"}` 返回完整链 PEM（`include_key=true` 时附私钥，响应头标记不回显）；`{"format":"pfx_command"}` 仅返回本机生成 PFX 的 openssl 命令文本 |

### 9.2.2 B 组：DNS 与 ACME 账户

| 方法 | 路径 | 认证 | 说明 |
|---|---|---|---|
| POST | `/api/x/provider/{name}/test` | 会话 | 校验已保存 DNS 凭证的必填字段是否齐全，不回显任何密钥或 Token |
| GET | `/api/x/dns-match?domain=…` | 读 | 按域名与已保存凭证名推测候选，仅建议需人工确认 |
| GET / POST | `/api/x/dns-wait` | 读 / 会话 | 读取 / 设置 DNS 传播等待步数（0–8，每步 30 秒；0 表示沿用 acme.sh 默认轮询） |
| GET | `/api/x/ca/impact?ca=…` | 读 | 切换默认 CA 前查看受影响证书数与 EAB 凭证依赖 |
| POST | `/api/x/ca/email-update` | 会话+验密 | 按当前 CA 执行 `--register-account --accountemail` 更新账户邮箱 |
| GET | `/api/x/eab/rotation` | 读 | 列出已保存 EAB 凭证及最近相关操作，提示按期轮换 |
| POST | `/api/x/issue/fallback` | 会话+验密 | 显式使用备用 CA 重新排队签发：`{"domains":[…],"ca":"…","credential":"…"}`，不做静默重试 |
| GET | `/api/x/challenge-hint?domain=…` | 读 | 检查 80/443 与 DNS 条件，给出 HTTP-01 前置提示（只读建议，不动 nginx） |

### 9.2.3 C 组：同步与远程部署

| 方法 | 路径 | 认证 | 说明 |
|---|---|---|---|
| GET | `/api/x/sync/rules/{id}/hits` | 读 | 按规则列出将覆盖的目标文件清单，只预览不写入 |
| GET / POST | `/api/x/host-groups` | 读 / 会话 | 读取 / 保存远程主机分组（`{"host_id":"…","group":"…"}`，主机不存在返回 404） |
| POST | `/api/x/remote/push-group` | 会话+验密 | 整组推送该分组主机所匹配的证书：`{"group":"…"}` |
| GET / POST | `/api/x/reload-hooks` | 读 / 会话 | 读取 / 保存 reload 白名单钩子；仅接受 `nginx -s reload`、`systemctl reload nginx`、`caddy reload`、`true`，带参数或其它命令返回 400 |
| POST | `/api/x/reload-hooks/{id}/run` | 会话+验密 | 执行单个已启用钩子（无 shell，10 秒超时） |
| POST | `/api/x/sync/conflict-check` | 会话 | 只读比对远端证书指纹与本地证书，返回不一致项 |
| POST | `/api/x/sync/retry-failed` | 会话+验密 | 仅重推上次失败的具体文件（按记录中的 `WrittenFiles` 定位，不回退整批） |
| GET / POST | `/api/x/host-keys` | 读 / 会话 | 列出已信任 SSH 主机指纹 / 记录首次信任指纹（变更时标出待核实） |
| GET | `/api/x/sync/rules/export` | 会话 | 导出脱敏同步规则 JSON（含 `kind`/`version` 外壳，可直接用于导入） |
| POST | `/api/x/sync/rules/import` | 会话 | 导入同步规则（接受导出文件整包或 `{"rules":[…]}`）；导入后 `remote_hosts` 清空，默认不远程推送 |
| GET / POST | `/api/x/sync/dir-template` | 读 / 会话 | 读取 / 保存远端目录模板（`{domain}`/`{root}`/`{year}`，自动去除 `..`） |

### 9.2.4 D 组：运维与可观测

| 方法 | 路径 | 认证 | 说明 |
|---|---|---|---|
| GET | `/api/x/dashboard` | 读 | 今日概览：证书总数、临期数、漂移项数、健康分（加权估算） |
| GET | `/api/x/audit/advanced?q=&action=&user=&ip=&from=&to=&limit=&offset=&format=csv` | 读 | 审计筛选查询（`limit` 1–500）；`format=csv` 导出 CSV |
| GET | `/api/x/jobs/{id}/log.txt` | 读 | 纯文本任务日志 |
| GET / POST | `/api/x/notify/matrix` | 读 / 会话 | 读取 / 保存事件 → 渠道 ID 数组的订阅矩阵（空对象表示沿用全部渠道） |
| GET / POST | `/api/x/notify/templates` | 读 / 会话 | 读取 / 保存通知模板（支持 `{title}`/`{message}`/`{event}`/`{time}`） |
| GET / POST | `/api/x/health/config` | 读 / 会话 | 读取 / 保存健康自检项开关与阈值（临期 10–180 天、磁盘 50–99%） |
| GET | `/api/x/trends` | 读 | 近 14 天签发成功、失败任务与同步成功次数 |
| GET | `/api/x/storage/breakdown` | 读 | 证书、备份、日志与 acme.sh 目录占用 |
| POST | `/api/x/backups/verify` | 会话 | 在临时目录解析备份 JSON 做演练校验（`{"id":N}`），不改动生产数据 |
| GET | `/api/x/quiet/calendar` | 读 | 把静默窗口渲染为 7×24 网格 |

### 9.2.5 E 组：安全与权限

| 方法 | 路径 | 认证 | 说明 |
|---|---|---|---|
| GET | `/api/x/totp` | 会话 | 查看 TOTP 状态（不返回密钥） |
| POST | `/api/x/totp` | 会话 | `{"action":"setup","password":"…"}` 校验登录密码后生成新密钥（加密保存，不回显）；`{"action":"disable","password":"…","code":"123456"}` 校验密码与动态码后关闭 |
| POST | `/api/x/totp/verify` | 会话 | 提交 6 位动态码完成绑定：`{"code":"123456"}` |
| GET / POST | `/api/x/login-alert` | 读 / 会话 | 读取 / 设置新 IP 登录告警开关（登录接口在需要时返回 `totp_required`） |
| GET / POST | `/api/x/token-ttl` | 读 / 会话 | 读取 / 设置只读 Token 有效期（0–365 天，0=不过期）并列出超过 30 天未使用的休眠令牌 |
| POST | `/api/x/ip-allowlist/bulk` | 会话 | 批量导入 CIDR（`{"cidrs":[…]}），或仅测试单个 IP（`{"test":"203.0.113.10"}`） |
| POST | `/api/x/reauth` | 会话 | 校验登录密码并签发一次性票据：`{"password":"…"}` → `{"ticket":"…","expires_in":300}` |
| POST | `/api/x/reauth/settings` | 会话 | 开启 / 关闭高危操作二次验密：`{"enabled":true}` |
| POST | `/api/x/audit/chain/enable` | 会话 | 开启审计链式哈希：`{"enabled":true}`（仅追加，不重写历史记录） |
| GET | `/api/x/sessions/devices` | 会话 | 当前会话的设备识别（User-Agent 归一化为浏览器 / 系统名称） |
| GET | `/api/x/security/baseline` | 读 | 安全基线自检（密码强度、HTTPS、白名单、密钥权限、二次验密、Token、审计链等 8 项） |
| GET / POST | `/api/x/audit/chain` | 读 / 会话 | 查看最近链摘要 / 校验链完整性：`POST {}` 返回完整或不一致时的 `broken_at` 序号 |

### 9.2.6 F 组：体验与工程

| 方法 | 路径 | 认证 | 说明 |
|---|---|---|---|
| GET | `/api/x/commands` | 读 | 命令面板（Ctrl+K）条目：页面、动作与证书 |
| GET / POST | `/api/x/columns` | 读 / 会话 | 读取 / 保存表格列偏好（`{"table":"certs","columns":[…]}） |
| GET | `/api/x/env-snapshot` | 会话 | 脱敏环境快照：版本与配置数量摘要，不含域名明细、私钥或凭证 |
| GET | `/api/x/drift/fix-suggestions` | 读 | 只读列出配置差异与手工修复建议，绝不自动改动配置 |

### 9.2.7 前端配套

- 静态壳离线缓存：`GET /sw.js`，仅缓存 `/`、`/style.css`、`/app.js`、`/extras.js`、`/assets/logo.png`；`/api/*` 请求不经过缓存。
- 登录接口新增可选字段 `totp`：开启 TOTP 后需同时提交 6 位动态验证码，缺失或错误返回 401「动态验证码不正确」并记录 `totp_failed` 审计（同一来源失败过多返回 429）。

## 10. 示例：使用只读 Token 做监控

```bash
# 1. 创建只读令牌（在页面操作，明文只显示一次）
# 2. 查询证书列表
curl -sS -H "X-API-Token: acmp_xxxx" \
  https://acme.example.com/api/certs | jq '.certs[] | {domain, days_left}'

# 3. 查询到期看板
curl -sS -H "X-API-Token: acmp_xxxx" \
  https://acme.example.com/api/expiry | jq '.counts'

# 4. 验证令牌越权被拒（应返回 401）
curl -sS -i -H "X-API-Token: acmp_xxxx" \
  https://acme.example.com/api/tokens
```

## 11. 注意事项

- 所有写操作都需要 CSRF Token；只读 Token 无法绕过。
- HTTP 直连在开启「仅允许 HTTPS」时会被静默断连，等同空端口；`/api/health` 例外。
- 反向代理之后使用 IP 白名单，需设置 `ACME_PANEL_TRUST_PROXY=1`，否则看到的是代理 IP。
- 修改环境变量后必须 `docker compose up -d`；`restart` 不会刷新容器环境。
- 接口路径与参数随版本演进，升级前请阅读 [CHANGELOG.md](../CHANGELOG.md)。
