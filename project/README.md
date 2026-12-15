# A.Manage 正式工程｜第一阶段首批实现

> v0.1.0｜Node.js 22+｜浏览器 Web UI + 本机 HTTP API + 原生进程执行器｜无第三方运行依赖

## 已提交的实际功能
- Web 可视化项目/服务卡片，访问口令登录，实时 SSE 事件。
- 注册多个已存在的项目目录；保存服务可执行文件、参数、工作目录与可选端口。
- 启动、停止、重启**本次 A.Manage 进程中启动**的服务；输出/错误日志保留最近 500 行。
- 进程与端口检查；只读静态扫描 package.json、Compose、Cargo、Python、Go 等清单。
- 版本化 API、动作确认标头、幂等键、默认回环监听和基础日志脱敏。
- 正式工程测试文件 `tests/core.test.js`；尚未在用户目标环境执行。

## 架构决定
第一阶段先以 **Node.js 22+ 标准库**实现 Web 控制端与本机执行器的同进程部署形态（逻辑模块分离），降低 Windows 上首次运行和依赖安装成本。Web UI 为原生 HTML/CSS/JS；配置存储 JSON 文件（原子重命名），不引入 SQLite/Tauri/Rust 的首期安装前置条件。此为可升级的正式工程，不是演示替代版。后续可将 `core.js` 执行器迁至独立 Rust/Windows 服务，API 契约和 Web UI 保持稳定。

## 本轮进程与一致性增强
- Windows 停止服务采用针对**当前实例持有的子进程 PID** 的 `taskkill.exe /PID ... /T /F`，以覆盖常见 Node/npm 子进程树；这是强制终止，可能丢失进程未保存数据。需在真实 Windows 环境验收，不适用于要求优雅关闭的服务。
- 停止/重启增加操作冲突保护；相同幂等键的并发请求复用同一操作，避免重复执行。
- 新增项目/服务时如果配置持久化失败，会回滚内存变更，避免界面显示未保存数据。
- 登录接口加入 Origin 校验；目前仍仅限本机单用户，不代表完成商用安全审核。

## 克制开发与 I/O 策略
- 项目配置启动时读盘一次；新增项目或服务时才写盘。普通项目列表、状态、日志不访问配置文件。
- 项目快照只在配置或服务状态变化后重建；固定静态 Web 资源在控制服务启动时加载一次。
- 扫描、端口检查、日志详情仅在用户请求时运行；不设数据库轮询或自动全盘扫描。
- 运行器对异步启动预检增加并发保护，避免重复启动；真实 Windows 进程树安全仍待核验。

## 打开速度与界面体验
- 采用无外部 CDN/字体/前端框架的轻量深色开发控制台；首屏不扫描项目。
- 项目搜索本地即时过滤；日志 SSE 事件不触发全量列表刷新；状态变更 250ms 合并刷新。
- 首屏 1 秒内可见、交互 2 秒内就绪为目标，**不是已验证成绩**；待在用户 Windows 浏览器中测量。

## 当前限制（必须知悉）
- **仅限本机单用户使用**，默认监听 `127.0.0.1:4178`；未做公网暴露、多用户 RBAC、远程执行、完整 SAST、容器编排或安全审计。
- 进程仅在当前 A.Manage 实例内持有句柄；应用重启后不接管旧进程。Windows 上 `SIGTERM`/子进程树行为仍须真实环境验证，当前不得声称已保证停止整个进程树。
- 当前启动参数 UI 以空格拆分，含空格参数需后续增强为结构化编辑；API 已支持 JSON 字符串数组。
- 口令可通过环境变量 `A_MANAGE_TOKEN` 设置，未设置时每次启动生成临时口令并打印到本机控制台。Cookie 为 HttpOnly/SameSite=Strict；仅回环 HTTP 模式，不适用于公网。
- JSON 文件配置不是最终商用持久化方案；后续需数据库迁移、权限隔离、审计持久化、服务代理与打包签名。
- 封装目前具备版本化工程和 Node 启动入口，**尚未交付独立 EXE/安装包**；此项仍是第一阶段待完成任务。

## 运行与验证（由用户在已核验环境执行）
按中央本地运行环境规范先核验本项目实际本地目录、Node 版本及资产登记。不得自行安装软件或改动同步脚本。下列命令以用户核验后的实际项目路径为前置条件：

```powershell
Set-Location '【用户核验的 A.Manage 正式仓库路径】\project'
node --version
node --check .\src\server.js
node --check .\src\core.js
node --check .\web\app.js
node --test .\tests\core.test.js
node .\src\server.js
Write-Output '执行报告：请记录 Node 版本、命令退出码、Web 地址、测试结果和错误。'
```

浏览器打开 `http://127.0.0.1:4178`，使用控制台口令进入；先添加真实项目目录，再添加可执行文件及参数。**启动操作会执行用户配置的真实命令**，请仅登记可信项目及确认过的命令。

## 规划接口
`GET /healthz`、`POST /api/v1/session`、`GET/POST /api/v1/projects`、`POST /api/v1/projects/:id/services`、`POST /api/v1/projects/:id/scan`、`GET /api/v1/services/:id/check`、`GET /api/v1/services/:id/logs`、`POST /api/v1/services/:id/operations`、`GET /api/v1/events`。所有非登录 API 要求已授权；变更操作必须提供 `x-am-action: confirmed`，操作 API 另需 `Idempotency-Key`。

后续实施与风险见 [项目完整方案](../方案/项目完整方案.md)。
