# A.Manage｜本地项目运行管理器

> 独立正式项目｜project_id：`A.Manage`｜仓库：`Aerastart/A.Manage`｜主分支：`main`｜状态：正式工程持续整改中，当前方案 V0.24，本地核心管理器实际运行已通过

Web 优先、可封装的多项目运行管理平台。第一阶段包括可视化、Web、封装、多项目启停重启及日志、接口、检查和代码扫描；未来扩展部署、安全、项目创建、终端与 AI/MCP/A.Link 自动化。当前不承担其他项目的同步引擎、密钥库或服务器运维权威职责。与 A.sync 为**并列独立项目**。

## 唯一权威入口
- AI 协作与恢复：[AI-START-HERE.md](./AI-START-HERE.md)
- 产品定义、总体方案、阶段路线与验收：[方案/项目完整方案.md](./方案/项目完整方案.md)
- 当前阶段与待决策：[进度/当前推进.md](./进度/当前推进.md)
- 最新有效交接：[记录/交接包/README.md](./记录/交接包/README.md)
- 实际本地资产登记：[asset-manifest.yaml](./asset-manifest.yaml)

## 六大职责目录
| 目录 | 用途 | 入口 |
|---|---|---|
| 方案/ | 唯一完整方案、有效决策、项目专属约束 | [项目完整方案](./方案/项目完整方案.md) |
| project/ | 正式产品源码、测试代码、配置模板、构建定义 | [工程入口](./project/README.md) |
| 资料/ | 研究、证据、可入 Git 的整理资料 | [资料入口](./资料/README.md) |
| 进度/ | 唯一当前推进 | [当前推进](./进度/当前推进.md) |
| 记录/ | 历史与交接 | [记录入口](./记录/README.md) |
| 审查/ | 独立审查、整改、验收与回滚依据 | [审查入口](./审查/README.md) |

## 协作与边界
- 中央规范：[A.central AI 协作总索引](https://github.com/Aerastart/A.central/blob/main/个人档案与协作规范/AI协作档案总索引.md)；[项目结构规范](https://github.com/Aerastart/A.central/blob/main/结构/AI仓库与话题知识结构.md)。
- 战略协调：[A.Planning 整体商业主体总方案框架](https://github.com/Aerastart/A.Planning/blob/main/方案/整体商业主体总方案框架.md)。
- 默认身份：`A.Manage-Development`；其他身份 `A.Manage-Audit`、`A.Manage-Collection`、`A.Manage-Operations` 按用户指派启用，身份不授予额外权限。
- 开发及版本化文档只写本仓库；本地测试由用户在已核验环境执行；不创建独立测试工程、不自动安装或修改本机。
- A.sync、A.Vault、A.Link/MCP、A.Ailink 为可选接口协作，不构成归属关系。
- 现行唯一 Windows 启动器为仓库根 [A.Manage-启动.cmd](./A.Manage-启动.cmd)，正式管理器4178实例已实际运行；根入口支持 --check 只读诊断及 --no-browser 无浏览器启动/复用，检查发现当前加载版本不同于已更新的本地源码时保留运行实例，等待受控维护。完整功能与生产生命周期按当前推进继续验收。
