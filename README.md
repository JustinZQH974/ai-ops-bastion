# AI Ops Bastion — AI 时代的运维堡垒机

[![Version](https://img.shields.io/badge/version-v2.0.1-blue.svg)](./README.md)
[![MLPS 2.0](https://img.shields.io/badge/Compliance-等保2.0三级哈希链审计-ef4444.svg)](./README.md)
[![MCP](https://img.shields.io/badge/MCP-Streamable%20HTTP%20%26%20SSE-10b981.svg)](./README.md)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](./README.md)

**AI Ops Bastion** 是一套面向企业 IT 基础架构运维设计的 **集中式 MCP（Model Context Protocol）与运维 Skill 安全管控平台**。

在传统多智能体运维模式中，每个智能体直接持有服务器 SSH 私钥、Windows 管理员凭据或云/安全设备高权限 API Token，一旦智能体产生幻觉失控或遭受提示词注入攻击（Prompt Injection），极易引发严重生产事故。**AI Ops Bastion** 将安全边界从“概率性的大模型”拉回到“确定性的代码网关”，作为基础设施与 AI 智能体之间的唯一安全通道。

---

## 核心特性

### 1. 多协议基础设施统一对接
- **Linux 服务器 (`ssh`)**：基于 Paramiko 支持密码与私钥认证，内置阻塞命令超时与无限制 `ping` 自动收敛保护。
- **网络与安全设备 CLI (`ssh` 交互式 Shell / `telnet`)**：支持华为 VRP、H3C Comware、Cisco IOS、FortiGate 等交换机/路由器/防火墙的交互式终端与自动去分页（如 `screen-length 0 temporary`、`terminal length 0`），原生实现 RFC 854 Socket Telnet 状态机，兼容 Python 3.12+。
- **Windows Server (`winrm`)**：基于 WinRM 支持 PowerShell / CMD 远程诊断，支持 NTLM / Basic 认证及 HTTP(5985) / HTTPS(5986)。
- **企业关系型数据库 (`sql`)**：免装重量级客户端直连 **MySQL / MariaDB** (`3306`)、**PostgreSQL** (`5432`)、**SQL Server** (`1433`) 与 **Oracle Database** (`1521` Thin 模式，支持 Service Name 与 SID)。内置会话级只读事务锁、查询行数硬上限、敏感列名（如 `password`/`token`/`id_card`）自动掩码及防无条件删改/防堆叠注入护栏。
- **云平台、虚拟化与安全系统 (`api`)**：支持对接 vCenter、OpenStack、Proxmox VE、公有云网关及防火墙/WAF/态势感知 REST API，网关层自动注入 Bearer Token、自定义 Header API-Key 或 Basic 认证凭据，支持内网自签名证书环境。

### 2. 智能体“零凭据化”与细粒度 MCP 授权
- 所有底层设备账密与 API 密钥均通过 **Fernet (AES-128-CBC + HMAC-SHA256)** 加密落盘，API 与前端永不明文回显。
- 对外智能体视为不可信客户端，仅需针对平台签发的独立 `mcp_bst_...` Token 授权**安全域（Zone）**、**最高风险等级（L1/L2/L3）**与**每分钟滑动窗口速率上限**，支持一键轮换或吊销。

### 3. L1 / L2 / L3 三级动作护栏与带外人工审批（Out-of-Band HITL）
- **红线硬拦截 (`BLOCKED`)**：内置跨系统毁灭性指令拦截规则（如 `rm -rf /`、`mkfs`、`dd`、Fork 炸弹、`Format-Volume`、`write erase`、`reset saved-configuration`、子 Shell 命令替换与管道解释器绕过等）。
- **L1 只读观测**：匹配系统/网络只读白名单命令或 `GET` API 时自动放行，并对输出执行**敏感信息正则脱敏**（自动掩码密码、Token、私钥块、设备 Cipher 密文）后再返回给大模型。
- **L2 探测与预检**：连通性测试（`ping` / `traceroute` / `Test-NetConnection`）与配置语法检查（`nginx -t` / `--dry-run`）。
- **L3 生产变更挂起审批**：配置修改、服务控制与写操作 API（`POST`/`PUT`/`DELETE`）默认挂起生成人工审批工单；运维工程师在 Web 控制台核验无误后点击“批准并执行”，由堡垒机直接下发执行，彻底阻断大模型二次篡改。

### 4. 集中式运维 Skill（SOP 规范库）同步分发
- 内置 Linux、Windows、企业数据库、网络交换路由、安全防火墙封禁红线、云与虚拟化巡检 6 套标准化运维 SOP。
- 同时通过 **MCP Tools** (`bastion_list_skills` / `bastion_get_skill`) 与原生 **MCP Prompts / Resources** 暴露给外部智能体，实现 **“Skill 管怎么做，MCP 管能不能做”**。

### 5. 智能体对接 MCP 全链路审计与交互式过程回放 (`v0.3.0+`)
- **全生命周期会话录制**：自动捕获智能体接入鉴权（含非法/吊销 Token 探测告警）、`initialize` 协议握手、工具发现、每次 `JSON-RPC` 双向报文、安全护栏风险裁决、底层设备/数据库执行耗时以及管理员带外人工审批事件。
- **交互式过程回放播放器**：Web 管控台内置可视化时序回放器（支持 `1x` / `2x` / `4x` 倍速自动回放、单步调试、时间轴拖拽、双向报文检视与单会话 JSON 取证录像归档导出），并提供全链路审计日志 CSV 合规报表导出。

### 6. 平台自建账号管控与 AD / 飞书「人员—资产—MCP」授权匹配 (`v0.8.0` 架构升级)
- **严格的职责边界分离**：
  - **Web 管控台登录 (`users` 表)**：**仅允许平台自建本地管理账号 (`local`)** 登录，采用 `PBKDF2-HMAC-SHA256`（200,000 次迭代加盐）强哈希存储，内置 `admin` / `operator` / `auditor` 三级控制台 RBAC 与防锁定保护。
  - **AD 与飞书企业人员目录 (`directory_users` 表)**：对接 **Active Directory (LDAP)** 与 **飞书通讯录 (`contact/v3/users`)** 同步真实企业员工，**不用于登录平台，专用于人员与资产/MCP 授权匹配**。
- **按人精细化授权（零信任默认）**：新同步员工默认零资产权限，管理员可在「人员与资产授权匹配」矩阵中按员工勾选允许调用的 **MCP 工具子集**、允许操作的 **具体设备/数据库 ID 或安全域**、员工最高风险等级（`L1`/`L2`/`L3`）以及运行时核验方式（免密透传信任 / 实时核验员工 AD 域口令 / 飞书机器人动态码二次确认）。
- **多种人员身份绑定通道**：支持签发**一人一专属绑定 Token (`bound_user_id`)**，或开启共享智能体的 **强制按人员匹配 (`require_user_match`)**（支持请求头 `X-Bastion-User` / `X-Feishu-Open-Id`、SSE URL 参数 `?user=`、工具参数 `operator_user` 或调用 `bastion_authenticate_user` 动态核验）。

### 7. 智能体调用 MCP 飞书机器人动态验证码 MFA 二次认证 (`v0.5.0+`)
- **默认关闭、管理员随时可开关**：管理员可在管控台「用户与认证中心」一键开启或关闭 MCP 动态 MFA 二次认证，也支持对单个智能体设置 `跟随全局 / 强制开启 / 豁免关闭`。
- **交互式动态 OTP 授权闭环**：开启后，当用户让智能体调用 MCP 时，堡垒机自动拦截并生成 6 位高熵动态验证码（HMAC-SHA256 哈希落盘、最多 5 次防暴力枚举保护），通过 **飞书群自定义机器人 Webhook（支持签名校验）** 或 **飞书企业应用机器人私聊** 实时推送给用户；用户在对话中输入验证码后，智能体调用 `bastion_verify_mfa` 解锁授权窗口。

### 8. 可配置高危操作自动拦截中心 (`v0.6.0+`)
- **全局拦截开关与重保封网模式**：管理员可在「高危操作自动拦截」专区随时开关自动拦截引擎，并支持一键开启 **「封网模式（自动阻断全部 L3 写/变更操作）」** 与 **「飞书红色拦截告警推送」**。
- **预置 + 自定义多协议规则库**：内置覆盖 Linux、Windows、网络交换路由、安全防火墙、四大 SQL 数据库与云 API 的 14 条核心防毁灭规则，支持单规则启停、命中次数统计，以及按正则表达式或关键字动态新增企业专属高危拦截规则（即时热生效）。

### 9. 全景运营监控 Dashboard 与 4 套可切换 UI 界面系统 (`v0.7.0+`)
- **4 套专业级可实时切换 UI 主题**（基于 UI/UX Pro Max 设计系统打造，支持登录前与主界面一键无缝切换并自动记忆）：
  1. **深空指挥 (`tactical-dark`)**：企业安全运营中心（SOC）深海军蓝黑风格；
  2. **极简亮白 (`enterprise-light`)**：符合 WCAG 高对比度标准的云原生清爽浅色办公大屏风格；
  3. **极光玻璃 (`aurora-glass`)**：多光源渐变氛围 + 半透明磨砂玻璃拟态（Glassmorphism）风格；
  4. **矩阵终端 (`cyber-matrix`)**：硬核工业切角 HUD 与荧光绿矩阵网格风格。
- **全景安全运营监控 Dashboard**：内置近 12 小时 MCP 授权放行与异常阻断双序列矢量趋势图、多协议资产占比环形图、四重纵深安全防线状态矩阵、风险等级分布条与活跃智能体排行，支持 15 秒实时遥测自动刷新与暂停控制。

### 10. 等保 2.0 不可篡改哈希链审计、文件传输留痕、自定义 RBAC、TOTP 双因子与四眼复核 (`v0.9.0+`)
- **密码学哈希链 + 数据库 WORM 防篡改存储**：每条审计日志均计算 `PrevHash -> EntryHash (SHA-256)` 链式摘要及基于主密钥的 `HMAC-SHA256` 签名，同时挂载 SQLite `BEFORE UPDATE` / `BEFORE DELETE` WORM 触发器，杜绝任何事后删改或重算伪造，内置一键在线完整性核验器（满足 **GB/T 22239-2019 等保 2.0** 安全审计要求）。
- **全要素全程留痕 + 同对话全上下文聚合**：完整覆盖 **命令与 SQL 操作 (`command`)**、**SFTP/WinRM 受控文件上传下载及 SHA-256 校验 (`file_transfer`)**、**登录/登出/双因子验证事件 (`login`)**、**四眼审批轨迹 (`approval`)**、**权限变更 (`iam_rbac`)** 与 **智能体同一对话上下文 (`context` / `X-Conversation-Id`)**。
- **自定义 RBAC 角色与双层多因素认证（MFA）**：内置三权分立角色（`admin` / `operator` / `reviewer` / `auditor`）并支持按 18 项细粒度权限点自由创建企业自定义角色；同时支持控制台账号 **RFC 6238 TOTP 动态口令双因子登录** 与智能体调用层 **飞书机器人动态码 + LDAP/AD 口令核验**。
- **高危操作「四眼复核审批」（双人异岗职责分离）**：L3 级生产变更命令、SQL 写操作与文件上传默认启用双人四眼复核，强制执行「一审初核 → 异岗二审终核放行」，严禁同一账号兼任初审与终审。

### 11. AI 原生纵深防御、透明全上下文代理与 JIT 动态授权套件 (`v1.0.0` 正式里程碑)
面向 AI 智能体运维独有的新型安全风险（提示词越狱、日志投毒间接注入、黑盒上下文丢失、智能体失控循环与常驻特权过大），`v1.0.0` 补齐五大 AI 原生治理能力：
- **双向提示词注入与越狱防火墙（Bidirectional Prompt Injection Firewall）**：
  - **正向越狱阻断**：在 `/mcp` 工具调用与 `/llm/v1` 代理层实时检测中英文指令覆盖、DAN/System Override 越狱、敏感凭据外带（Exfiltration）与伪造标签载荷；
  - **反向/间接提示词注入清洗（Indirect Prompt Sanitization）**：自动扫描远程服务器日志（如 `/var/log/auth.log`）、数据库文本列与 HTTP 响应体中潜伏的恶意劫持语句并剥离替换为安全标记，防止攻击者通过“投毒日志”反向控制运维智能体。
- **OpenAI 兼容透明全上下文审计代理网关（`/llm/v1/chat/completions`）**：智能体无需主动上报即可 100% 无损捕获完整 `messages[]` 对话历史、`reasoning_content` 推理链与 `tool_calls`，自动与同一 `X-Conversation-Id` 的 MCP 执行会话拼装成端到端因果回放链。
- **全局一键紧急熔断开关（Kill-Switch）与失控连续违规自动熔断（Auto-Breaker）**：管控台顶部栏常驻一键紧急熔断按钮，1 秒暂停所有外部智能体通道；同时当某智能体在时间窗内连续高危阻断达阈值时自动冻结其 Token。
- **高交互蜜罐诱捕资产（Canary Honeypot `is_honeypot`）**：支持将诱饵主机/数据库标记为蜜罐资产；一旦被劫持或越权探测的智能体触碰蜜罐，立即阻断并自动永久冻结其 MCP Token。
- **JIT 限时动态提权（`jit_grants`）+ 生产变更时间窗 + 配置文件变更前后 Unified Diff 快照（`config_snapshots`）+ Syslog/CEF 异地 SIEM 实时外发**。

### 12. 科学分组布局、统一系统配置中心、AD/飞书多级组织架构树同步与资产全字段编辑 (`v1.1.0+`)
- **四域分组式粘性侧边栏导航**：按「监控与资产 / 组织与授权 / 安全与审计 / 平台管理」重构信息架构，新增独立 **「系统配置中心」** 菜单，统一收拢系统安全合规基线、AI 原生防御与网关参数、AD/飞书身份源与飞书 MFA 机器人对接、4 套可视化主题外观卡片及关于与版本演进说明。
- **AD 与飞书多级组织架构树一致性同步（支持万级人员分页同步与逐层折叠展开 `v1.3.1`）**：基于 RFC 2696 LDAP Simple Paged Results 游标分页与单事务批量落库，突破 AD 域控默认 `MaxPageSize=1000` 截断限制，支持 6000+ 乃至数万名域员工及多级 `OU` 秒级全量同步；「组织架构与人员授权」提供可逐层折叠/展开（▾/▸）、部门关键字搜索、隐藏空节点的多级部门树与服务端高速分页表格。
- **多协议资产全字段编辑**：纳管资产列表支持点击「编辑」随时修改连接地址、端口、协议扩展参数、安全域、启停状态及局部更新或保留加密凭据。

### 13. 智能体跳板机横向移动识别与阻断引擎 (`v1.2.0+`，可随时开启/关闭)
- **资产拓扑与权限感知拦截**：自动比对堡垒机全量资产清单与当前智能体/员工授权范围；当智能体试图以已授权主机为跳板机，通过 `curl`、`wget`、`psql`、`mysql`、`redis-cli`、`ping` 等客户端工具越权访问未授权主机 IP/域名时，精准识别目标并硬阻断（同时智能豁免 `127.0.0.1`/`localhost` 与本机自身服务巡检）。
- **全维度跳板手法封堵**：覆盖二次 `ssh`/`scp`/`sftp`/`WinRM`/`PsExec` 与 `-L/-R/-D/-J` 代理隧道、`nmap`/`nc`/`socat` 与 `/dev/tcp` 原始套接字嗅探、数据库 `dblink`/`OPENROWSET`/`DBLINK` 跨库穿透以及 `bastion_upload_file` 上传脚本横向载荷检测，支持管理员一键开关与在线演练。

### 14. 双角色登录页与普通用户个人自助工作台 (`v1.3.0+`)
- **双角色隔离登录入口（员工密码由 AD 域控实时校验 `v1.3.2`）**：登录页支持切换 **「普通用户登录（个人工作台）」** 与 **「管理员登录（平台管控台）」**。普通员工通过 **企业 AD 域账号与域密码实时校验** 或 **飞书机器人推送 6 位动态验证码** 登录专属自助工作台（平台不维护或修改独立的员工门户密码）；普通用户 JWT 会话携带 `portal_session` 作用域隔离标识，严禁访问任何平台管理 API。
- **个人授权全景查询**：员工登录后可一目了然查阅本人获批的 **服务器/网络/数据库资产（含部门继承与 JIT 临时提权，自动脱敏隐藏蜜罐与底层密码）**、**允许调用的内置与自定义 MCP 工具**、**运维 Skill (SOP 全文阅读)** 以及个人调用审计流水。
- **零越权自助签发个人对接 Token**：员工可自行签发、轮换密钥、启停或吊销个人专属 MCP Token（自动强绑定 `bound_user_id`），后端强制校验 Token 风险上限与资产子集绝不超过员工本人及所属部门获批的权限边界。

### 15. 自定义 MCP 导入托管仓库、子工具入参级白名单与部门批量继承授权 (`v1.4.0+`)
- **多模式自定义 MCP 导入与托管**：支持一键粘贴标准 **`mcp.json`（兼容 Claude / Cursor 格式）批量导入**、接入**远程 Streamable HTTP / SSE MCP 服务**（Fernet 加密托管上游鉴权 Header），以及**本地托管 Python / Node Stdio MCP 脚本**（加密注入底层服务账密环境变量，并自动透传经核验的真实员工身份 `X-Bastion-Verified-User` / `BASTION_OPERATOR_USER`）。无需开放整机 WinRM / SSH 即可将“仅限查询/新建域用户的最小权限 AD MCP”安全纳入平台。
- **子工具级（Tool-Level）独立定级与双人四眼复核**：自动调用上游 `tools/list` 发现全部子工具与 JSON Schema，支持对单个子工具独立启停、配置 `L1 / L2 / L3 / BLOCKED` 风险定级及绑定双人四眼复核（二审通过后由堡垒机自动回调上游自定义 MCP 执行）。
- **工具入参级（Parameter-Level ABAC）边界约束**：支持对任意子工具参数配置正则白名单（`regex_allow`）、枚举值白名单（`enum_allow`）、高危禁用正则（`regex_deny`）与必填检查（如限制新建 AD 用户的 `ou_path` 仅允许匹配指定部门 OU）。
- **组织架构「部门级批量继承授权」**：支持在 AD / 飞书多级部门树节点上直接分配可用 MCP 工具、设备资产与部门风险等级，旗下所有子孙部门与员工自动递归继承并在个人自助工作台实时生效。

### 16. 飞书企业应用机器人按姓名一对一动态令牌 MFA 全场景升级 (`v1.5.0+`)
- **彻底移除群 Webhook 广播模式，统一一对一私聊送达**：动态令牌仅通过飞书企业自建应用机器人（`App ID` + `App Secret`，`receive_id_type=open_id`）向目标本人私聊推送，杜绝群聊泄漏风险。
- **独立飞书姓名映射索引库与智能多维查人（零污染现有 AD 组织树）**：支持一键同步与缓存未命中自动刷新，按 **「姓名/英文名精确匹配 → 智能清洗括号与工号数字后缀 → 企业邮箱/账号前缀兜底与飞书 `batch_get_id` 实时反查」** 定位用户，首次唯一命中自动回写绑定 `feishu_open_id`。
- **重名安全消歧与三大认证场景全覆盖**：同名员工自动结合企业邮箱、账号前缀与所属部门二次消歧，无法唯一区分时严格阻断绝不盲推；全面覆盖 **智能体 MCP 动态 MFA**（公共 Token 未传入人员时自动引导智能体先询问对话人姓名）、**员工个人自助门户飞书登录** 与 **后台管控台管理员登录二次认证**。

### 17. 四大类统一资产中心、资产本位授权与个人门户业务系统/自助令牌架构 (`v2.0.0` 大版本重构)
- **统一资产管理中心（四大资产支柱）**：将 **接入的设备（SSH/WinRM/Telnet）**、**接入的数据库（PG/MySQL/MSSQL/Oracle）**、**接入的业务系统（支持纯 Web 门户入口直达 + 后端 REST API 托管双模）** 与 **接入的 MCP 服务（Streamable HTTP / SSE / Stdio）** 统一纳入「资产管理中心」分类纳管。
- **资产本位（Asset-Centric）人员与部门授权**：管理员在「组织架构与人员授权」中直接按四大类资产勾选分配访问权限与操作风险上限（`L1/L2/L3`），网关自动推导对应协议能力（MCP 资产支持整包或展开子工具授权），并自动合并同一自然人在已启用 AD 与飞书身份源下的有效权限。
- **管理员不直接创建令牌（前后端双重安全收敛）**：管理后台移除创建与轮换令牌能力，改造为 **「用户令牌监管与吊销」** 只读风控台账（仅可审计、限流冻结与强制吊销），确保明文 MCP 令牌仅由员工本人在个人门户唯一生成并持有。
- **个人门户「我的业务系统」卡片墙与子集/限时令牌**：员工登录个人门户后默认展示 **「我的业务系统」应用卡片墙（支持一键跳转访问）** 及获批的 MCP/数据库/设备资产，并可按资产子集、风险上限与有效期（`7天 / 30天 / 90天 / 长期有效`）自助创建个人 MCP 接入令牌。

---

## 快速部署（Docker Compose）

```bash
# 1. 准备环境变量配置
cp .env.example .env
# 编辑 .env 修改 BASTION_ADMIN_PASSWORD 与 BASTION_MASTER_KEY

# 2. 构建并启动容器
docker compose up -d --build

# 3. 验证健康状态
curl http://YOUR_SERVER_IP:8688/api/health
```

启动后访问 `http://YOUR_SERVER_IP:8688` 登录可视化管控台。

---

## 智能体 MCP 接入配置示例

管理员在 **「组织架构与人员授权」** 中为员工分配资产访问权限后，员工登录 **「个人门户工作台」** 自助创建专属 MCP 接入令牌，支持两种标准 MCP 协议传输模式：

### 方式一：MCP Streamable HTTP（推荐，兼容 Claude / Cursor / Antigravity / Dify 等）
```json
{
  "mcpServers": {
    "ai-ops-bastion-personal": {
      "url": "http://YOUR_SERVER_IP:8688/mcp",
      "headers": {
        "Authorization": "Bearer mcp_bst_your_personal_mcp_token"
      }
    }
  }
}
```

### 方式二：MCP HTTP + SSE（兼容 FastGPT 等单 URL 接入客户端）
```text
http://YOUR_SERVER_IP:8688/mcp/sse?token=mcp_bst_your_generated_agent_token&user=optional_ad_username_or_feishu_open_id
```

---

## 暴露的 MCP 工具清单

| 工具名称 | 风险级别 | 功能说明 |
| :--- | :--- | :--- |
| `bastion_list_assets` | L1 | 查询当前智能体与匹配员工被授权访问的服务器、网络、数据库、安全与云资产列表 |
| `bastion_list_skills` | L1 | 查询平台集中管理的运维排障与变更规范 SOP 目录 |
| `bastion_get_skill` | L1 | 按 `slug` 读取指定运维 Skill 的完整 Markdown 规范正文 |
| `bastion_exec_command` | L1~L3 动态判定 | 在授权 SSH / WinRM / Telnet 资产上执行受控命令（自动分级、脱敏或转审批） |
| `bastion_exec_sql` | L1~L3 动态判定 | 在授权 MySQL / PostgreSQL / SQL Server / Oracle 数据库上执行受控 SQL |
| `bastion_call_api` | L1~L3 动态判定 | 调用已授权的云平台、虚拟化或安全设备 REST API（网关代填认证凭据） |
| `bastion_download_file` | L2 | 从授权 SSH(SFTP)/WinRM 设备受控下载文件，拦截敏感系统路径并记录文件 SHA-256 |
| `bastion_upload_file` | L3 (四眼复核) | 向授权 SSH(SFTP)/WinRM 设备上传文件，触发双人四眼复核并记录 SHA-256 |
| `bastion_report_context` | L1 (上下文留痕) | 上报智能体同一对话（Conversation）的用户原始提问、推理链与结论上下文 |
| `bastion_get_approval` | L1 | 查询已挂起的四眼复核审批工单进度（一审/二审签名）与执行回显 |
| `bastion_authenticate_user` | L1 (人员绑定) | 绑定并核验当前操作员工的 AD 域或飞书身份，按员工授权解锁对应的 MCP 与设备 |
| `bastion_verify_mfa` | L1 (认证解锁) | 提交用户飞书机器人收到的 6 位动态验证码，解锁当前智能体 MCP 授权访问窗口 |

---

## 版本号规范

本项目严格遵循三位语义化版本号规范 `vX.Y.Z`：
- **首位 (`X`)**：大版本（Major），架构里程碑升级或不兼容变更；
- **中间位 (`Y`)**：功能版本（Minor），新增协议连接器、安全管控特性或模块扩展；
- **末位 (`Z`)**：修复版本（Patch），Bug 修复、性能优化与安全补丁。
