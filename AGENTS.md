# AGENTS.md — acmesh-panel 项目规则

> 只记录本项目经代码与运行确认的事实；未确认内容标「待确认」。

## 项目概况

- 项目用途：acme.sh 证书管理面板（签发/续期/导入、同步部署、到期与健康巡检、备份、审计、安全中心、增强中心）。
- 技术栈：Go 1.26（纯 Go，无 CGO）+ `go:embed web/*` 单二进制；前端原生 HTML/CSS/JS，无构建工具、无新前端依赖；SQLite（`modernc.org/sqlite`）；`golang.org/x/crypto`、`github.com/pkg/sftp`。
- 当前版本：`version.go` 中的 `appVersion`（当前 `0.1.90`）。
- 主要入口：`main.go`（路由、中间件、启动）；`web/index.html` + `web/app.js` + `web/extras.js` + `web/style.css` + `web/sw.js`。
- 数据存储：`ACME_PANEL_DATA` 目录下的 `panel.db`（State 主 JSON + 独立记录表）与 `secret.key`。
- 外部依赖：acme.sh（`ACME_HOME` / `ACME_BIN`）、通知渠道、SSH/SFTP 远程主机、可选 DNS 凭证。
- 支持端：网页（桌面 + 移动自适应，深色优先 + 浅色切换）。

## 启动与验证

- 语法/静态检查：`gofmt -l .`（应无输出）、`go vet ./...`、`node --check web/app.js`、`node --check web/extras.js`。
- 单元测试：`go test -count=1 ./...`（CI 另跑 `go test -race ./...` 与 `govulncheck@v1.1.4`）。
- 前端守门：`node tests/ui-check.js`、`node tests/web_ui_check.js`、`python3 scripts/i18n-check.py`。
- 路径检查：`python3 tests/sync_path_check.py`。
- 端到端（真实进程 + 假 acme.sh，CI 与本地通用）：
  - `E2E_BIN=<二进制> E2E_WORK=<工作目录> E2E_PORT=<端口> python3 tests/e2e.py`（另含 `e2e_features.py`、`e2e_v078.py`、`e2e_v082.py`、`setup-check.py`）。
  - 本地测试远程同步/通知时另设 `ACME_PANEL_ALLOW_LOCAL_WEBHOOK=1`、`E2E_ACME_BIN=<fake-acme>`。
- 本地开发启动：`make run`（用 `tests/fake-acme.sh`，数据落 `.dev/`，监听 `0.0.0.0:8800`）。
- 构建：`make build`（`bin/acmesh-panel`，`-trimpath -ldflags "-s -w -X main.appVersion=<VERSION>"`）；Linux 交叉编译 `GOOS=linux GOARCH=amd64 go build -o <临时路径> .`。
- 健康检查：`GET /api/health`（返回 `status` / `acme_ok` / `uptime`；仅该接口在「仅允许 HTTPS」时仍放行）。
- 手工/浏览器验收：`viewport-check.mjs`（多视口 + 深色/浅色）；登录后页面用 `tests/viewport-login-check.mjs`（真实登录 + 390/768/1280 × 明暗 + 溢出/触控/异常门禁，零依赖，Node ≥ 22，CI 每次推送自动执行）。
- 运行期环境变量：`ACME_PANEL_LISTEN`、`ACME_PANEL_DATA`、`ACME_PANEL_USER`、`ACME_PANEL_PASSWORD`、`ACME_PANEL_CRON`、`ACME_HOME`、`ACME_BIN`、`ACME_PANEL_CA`、`ACME_PANEL_EMAIL`、`ACME_PANEL_TRUST_PROXY*`、`ACME_PANEL_FORCE_HTTPS`、`ACME_PANEL_ALLOW_LOCAL_WEBHOOK` 等（`docker-compose.yml` environment 段为总表，新增变量须同步）。

## 文档位置

- README：`README.md`（完整）、`README.en.md`、`README.ja.md`。
- 接口说明：`docs/API.md`（含 9.2 `/api/x/*` 全量表）。
- 变更记录：`CHANGELOG.md`（Keep a Changelog）。
- 免责声明：`DISCLAIMER.md`（中/英/日）+ 面板内「设置 → 免责声明」。
- 功能建议池：`docs/feature-backlog.md`。
- 开发与测试命令：`Makefile`、`.github/workflows/ci.yml`。

## 版本与交付

- 当前版本来源：`version.go`；同步位置 `install.sh` 默认 `VERSION`、`.github/ISSUE_TEMPLATE/bug_report.yml` 占位符、`CHANGELOG.md`；`tests/web_ui_check.js` 断言三者一致。
- 提交作者匿名：`git -c user.name=acmesh-panel -c user.email=dev@example.com commit ...`。
- 交付约定：不生成 bundle/zip、不通过文件卡片交付；回归全绿后直接 `git push origin main`，由用户从 GitHub 取。
- 部署方式：Docker Compose（`docker compose up -d`；改 env 必须重建容器）或二进制 + systemd。
- 回滚方式：`git revert <commit>` 后重新构建/推送镜像；HTTPS 自锁应急用 `ACME_PANEL_FORCE_HTTPS=0` 并 `docker compose up -d` 重建容器。
- 兼容矩阵：单二进制内嵌前端（版本随二进制）；State JSON 向后兼容新增字段；SQLite 新增表用 `CREATE TABLE IF NOT EXISTS`；旧规则升级后 `remote_hosts` 为空表示不远程推送。

## 安全与不可变约束

- 不改动 nginx 配置；证书/私钥按 CN/SAN 内容匹配；不改动 RGB/颜色等无关模块（不适用本仓库）。
- 明文凭证、EAB 密钥、私钥、TOTP 密钥绝不回显、不进命令 args 与任务预览、不进日志；错误只回归类人话。
- 默认 CA 的所有读取点必须走 `effectiveCA()`，不可直接读 `cfg.DefaultCA`。
- 只读 Token 只可访问挂了 `requireRead` 的 GET 路由；写操作必须 `requireAuth`（会话 + CSRF），高危操作追加 `X-Reauth-Ticket` 一次性票据。
- 仅允许 HTTPS 时非 HTTPS 请求静默断连（`dropConnection`），不要恢复 403 说明页；`/api/health` 例外。
- 入口最外层保留 `rejectSensitivePaths`，对 `.git`/`.svn`/`.hg`/`.env` 等静默断连。
- 前端：不引入新依赖/框架/CDN；仅缓存静态壳，`/api/*` 永不缓存；不写内联脚本与内联 style（CSP 限制）。
- 不提交任何 `.exe`、构建产物、密钥、真实域名/IP、数据库与日志；测试夹具只用 RFC 占位（`example.net` / `203.0.113.x`）。

## 禁止事项

- 未经用户确认不得执行强推、改写历史、删除远端分支、生产变更、数据删除。
- 不得跳过失败测试、删断言、改断言造假通过；不得把推断写成已验证事实。
- 不得擅自升级核心依赖或替换数据库/鉴权架构。

## 每轮交付格式

1. 修改文件
2. 修复/优化内容
3. 执行的检查与真实命令结果
4. 新增或更新的文档、测试
5. 未验证项和风险、回滚方式
6. 下一轮候选（P0/P1/P2）

## 外部技能（product-iteration-loop）约定

- 调用前先跑技能自检脚本；交付注明「按 vX 执行」；远端有新版只提示不擅自升级。
- 网页批次上线前跑 `security-check.mjs` 与 `viewport-check.mjs`；FAIL 全修，WARN 逐条判「修」或「接受并写原因」。
- 无人提问时按技能章程每次 3 条做巡检轮，指针存技能 `_state/charter-cursor.json`。

<!-- product-iteration-loop:begin (managed, do not edit by hand) -->
## 本项目已绑定 product-iteration-loop

- 绑定时间：2027-01-01T04:49:02.158Z　技能版本：v1.31.1
- **每轮开始先自检**：`bash scripts/audit-skill.sh --quick`（Windows 用 `scripts/audit-skill.ps1 -Quick`），再跑 `node scripts/check-update.mjs`（GitHub 不可达就跳过，不阻塞）。
- **改动一律按闭环推进**：改代码 → 真实验证 → 交付 → 沉淀；交付必须带修改清单、风险、验证证据和回滚方式。
- **不许跳步**：不能只凭判断宣称修好；UI 改动要有真机/多视口截图；接口与上线批次要先过安全体检。
- 门禁细节见技能目录的 `SKILL.md` 与 `references/`；绑定信息见本目录 `.pil-state.json`。
<!-- product-iteration-loop:end -->
