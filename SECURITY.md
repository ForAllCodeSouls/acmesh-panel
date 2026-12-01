# 安全政策

## 支持版本

只有最新的 `0.1.x` 版本会收到安全修复。建议始终使用最新的 Release 或镜像标签。

## 报告漏洞

**请不要公开提交 Issue 披露漏洞。**

私有报告入口：<https://github.com/ForAllCodeSouls/acmesh-panel/security/advisories/new>

使用 GitHub 仓库页面的 `Security → Report a vulnerability` 提交私有报告，包含：

- 受影响版本 / 提交
- 复现步骤或 PoC
- 影响范围（是否能绕过登录、读取私钥、执行任意命令等）
- 建议的修复方式（可选）

维护者会在 72 小时内确认，并在修复发布后与你协调公开时间。

## 本项目的安全边界（已知且刻意保留）

| 项 | 说明 |
|---|---|
| 单账号模型 | 不提供 RBAC / 多租户。拿到账号即拥有全部证书管理权限，包括查看私钥 |
| 私钥可见 | 按设计允许明文查看/复制/下载，但有二次确认、审计与 60 秒自动清除。若不需要，可删除 `handleCertKey` 的响应逻辑 |
| acme.sh 账户文件 | acme.sh 会把 DNS API 凭证写入 `/acme.sh/account.conf`（明文，续期需要），请像保护私钥一样保护该卷 |
| 合规使用 | 面板仅限管理自己拥有或已获明确授权的域名与服务器，禁止用于未经授权访问、证书劫持、钓鱼、欺诈或任何违法活动；完整条款见 [DISCLAIMER.md](DISCLAIMER.md)，面板登录页与「设置 → 免责声明」也可见 |
| HTTPS / HSTS | 面板只提供 HTTP，HTTPS 由 Caddy/Nginx 终结。Cookie 智能加固：HTTP 下为普通 `HttpOnly` Cookie；反代透传 `X-Forwarded-Proto: https` 或直连 TLS 时自动带 `Secure` + `SameSite=Lax`。HSTS 仅在确认 HTTPS 时下发，纯 HTTP 不下发，Cookie/HSTS 无开关 |
| 仅允许 HTTPS（可选） | 设置页可开启后对所有 HTTP 直连（页面与 API）静默断连、不返回任何响应，等同访问空端口（`/api/health` 例外）；反代必须传递 `X-Forwarded-Proto: https`，且请求须来自可信代理（回环默认可信；跨机反代配 `ACME_PANEL_TRUST_PROXY_IPS`），外部伪造该头不能绕过断连。这是显式策略开关，与上面的智能识别互不依赖。`ACME_PANEL_FORCE_HTTPS=0` + `docker compose up -d` 是反代误配时的应急恢复入口（`restart` 不会刷新容器 env），启动日志会打印当前状态 |
| 反代可信度 | `ACME_PANEL_TRUST_PROXY` 影响登录限流与 IP 白名单按哪个 IP 判定。仅在反代可控时开启，否则攻击者可伪造 `X-Forwarded-For` 绕过登录限流或白名单。`X-Forwarded-Proto` 即使被客户端伪造，也只会让自己拿不到 Cookie，不会越权 |
| IP 白名单 | 空白名单=不限制；本地回环默认豁免以防误锁，可在页面关闭。配置非法时保守拒绝所有非回环来源。对登录页、静态资源和 API 同时生效，`/api/health` 始终放行给容器健康检查 |
| 会话管理 | 会话存内存、重启即失效；支持强制下线指定或全部其它会话，闲置与最长寿命自动过期。改密会注销其它所有会话。无持久化「记住我」令牌 |
| 只读 API Token | 仅允许 GET/HEAD，可限定路径范围；服务端只存 SHA-256 哈希，明文创建时显示一次。不可访问令牌管理、改密、备份导出等敏感端点，且受 IP 白名单与 HTTPS-only 策略约束 |
| 配置变更 Diff | 记录敏感操作前后值，密码/密钥/Token 等字段自动打码后落库，供审计追溯；不保存明文凭证 |
| 自动备份 | 备份文件含配置与凭证密文，不含登录凭据与 `secret.key`；跨机恢复需同时迁移主密钥。备份目录权限 0700，文件权限 0600。备份只覆盖配置 State：恢复不会覆盖或清理审计、同步记录、配置 Diff、健康快照与备份记录的历史表，这些历史按各自的保留策略独立管理 |
| 证书链校验 | OCSP 查询会向证书中声明的第三方地址发出请求；查询失败只标警告，不影响面板其它功能。如不希望产生外网请求，请不要使用该校验项 |
| Origin / Host | 智能同源校验：按主机名比较 Origin/Referer，忽略端口与协议，兼容 `X-Forwarded-Host`；公网主机名明确时拒绝跨站，反代隐去公网名时不误拦登录。状态变更接口始终由 CSRF Token 保护 |
| Webhook 通知 | 渠道 URL 与 Token 整体加密落盘、接口只回掩码；只接受 http(s) 协议。内网 Gotify 常用明文 http，请自行确保网络可信。通知正文不含私钥、证书与 DNS 凭证 |
| 端口映射 | 容器监听 `0.0.0.0:8080`，compose 映射为宿主 `0.0.0.0:8800`，外网可访问 |
| 只读 Token | 支持 5 种 scope（`certs`/`jobs`/`sync`/`audit`/`overview`），按路径前缀校验；请求头带 `X-API-Token` 时即使同时带会话 Cookie 也按 Token 权限判定，避免会话掩盖越权。仅 GET/HEAD，只存 SHA-256，明文只显示一次 |
| 通知静默窗口 | 只影响自动通知；手动「发送测试」始终可达。默认放行安全告警、签发失败与续期失败，避免静默期漏掉关键信号。窗口配置变更写入审计与 Diff |
| 默认 CA 切换 | 仅在没有设置 `ACME_PANEL_CA` 时允许从界面切换，环境变量锁定时接口返回 409；切换只作用于新签发证书，不影响历史证书 |
| 账户私钥导出 | 必须再次输入当前登录密码；路径由账户 ID 推导并做 `filepath.EvalSymlinks` + 相对路径越界校验，符号链接指向 `ACME_HOME` 外一律拒绝；导出单独记审计，接口不缓存内容 |

## 禁止提交的内容

真实私钥、证书、DNS API Token、ACME 账户密钥、密码、`.env`、`*.key`、`*.pem`、
`state.json`、`secret.key`、`audit.log`。测试代码里的密码必须是明显的一次性测试值。
