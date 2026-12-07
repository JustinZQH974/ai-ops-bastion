"""Application configuration and metadata for AI Ops Bastion."""

import hashlib
import base64
import os

APP_NAME = "AI Ops Bastion"
APP_VERSION = "2.3.1"
APP_TAG = f"v{APP_VERSION}"
APP_DESCRIPTION = "AI 时代的运维堡垒机 — 统一纳管设备、数据库、业务系统与 MCP 四大类资产，管理员按 AD 域组织与人员配置资产访问权限（不直接创建令牌），员工登录个人门户工作台自助创建与动态调整 MCP 接入令牌，支持飞书应用机器人一对一动态 MFA"

RELEASE_NOTES = [
    {
        "version": "v2.3.1",
        "date": "2026-12-07",
        "title": "统一资产管理中心支持按子类别、协议、安全域、状态与关键字多维筛选",
        "highlights": [
            "在统一资产管理中心 4 大类 Tab 下方新增动态子类别胶囊（linux/windows/network/security/cloud 等含数量徽章）、协议下拉、安全域下拉、状态筛选、关键字搜索与一键重置",
            "切换至「接入的 MCP 服务」Tab 时自动切换为传输类型胶囊（stdio / streamable_http / sse），筛选条件变化时自动回第 1 页并实时显示命中总数",
        ],
    },
    {
        "version": "v2.3.0",
        "date": "2026-12-07",
        "title": "全站 18 张表格统一升级：每页 10/20/50/100 完整分页 + 列宽与高度自由拖拽",
        "highlights": [
            "全站管理员控制台（15 张表）与个人门户（3 张表）全面支持表头列宽拖拽与底部表格视口高度拖拽，表头吸顶固定且列宽超出自动横向滚动",
            "全站表格统一提供完整专业分页条（默认每页 20 条，支持 10/20/50/100 条切换、首页/上一页/数字页码/下一页/末页、输入框回车跳转及「重置列宽/高度」按钮）",
            "按每张表格 ID 自动将用户调整后的列宽、表格高度与每页条数持久化至 localStorage，刷新页面不丢失",
            "放宽审计日志（/api/audit-logs）、个人调用审计（/api/portal/my-logs）与会话回放（/api/sessions）默认查询上限至 500 条",
        ],
    },
    {
        "version": "v2.2.4",
        "date": "2026-12-07",
        "title": "批量导入资产自动兼容 https/http 与 rdp 协议映射",
        "highlights": [
            "批量导入资产自动将 https/http 协议映射为 api（自动补全 scheme、默认端口 443/80、base_url 与 portal_url），直接兼容 BMC/iDRAC/iBMC、vCenter、深信服、360 防火墙/WAF 等 Web/API 管理口批量纳管",
            "批量导入资产自动将 rdp 协议映射为 winrm（默认端口 3389 自动切换为 WinRM 5985），便于 Windows 服务器一键导入并在开启 WinRM 后无缝接入 AI 运维",
        ],
    },
    {
        "version": "v2.2.3",
        "date": "2026-12-07",
        "title": "修复编辑 AD 员工授权时重复生成同名 ad:path 部门节点的缺陷",
        "highlights": [
            "修复管理员在弹窗中编辑 AD 同步员工授权保存时误触发 ensure_manual_department_hierarchy 生成 ad:path 同名重复部门并覆盖 ad:root 名称的缺陷",
            "前端编辑 AD 员工弹窗将身份来源与所属部门锁定为只读，后端强制保留真实 ad:ou 部门绑定",
        ],
    },
    {
        "version": "v2.2.2",
        "date": "2026-12-07",
        "title": "AD 组织架构严格按真实 OU 层级展示，不再将员工 department 属性拆分为子部门",
        "highlights": [
            "移除 AD 同步逻辑中将员工 department 属性拼接为 ad:ou 子节点的操作，确保组织架构树严格忠实于 Active Directory 真实的 OU（组织单位）层级",
        ],
    },
    {
        "version": "v2.2.1",
        "date": "2026-12-07",
        "title": "彻底清理组织架构与系统配置中的飞书身份源残留文案与提示",
        "highlights": [
            "清理「组织架构与人员授权」空树提示、人员弹窗账号标识与邮箱说明中的飞书身份源字样",
            "清理「系统配置中心」飞书 MFA 卡片中不再适用的「自动复用上方飞书应用」提示",
        ],
    },
    {
        "version": "v2.2.0",
        "date": "2026-12-07",
        "title": "架构精简：移除飞书身份源/组织架构对接，专注 AD 域目录同步并独立保留飞书 MFA 引擎",
        "highlights": [
            "全面移除飞书企业通讯录身份源（provider='feishu'）、飞书组织架构树同步（POST /api/directory/sync/feishu）及相关前后端配置界面与历史残留数据自动清理逻辑",
            "独立保留飞书自建应用机器人一对一 MFA 引擎（app/mfa.py）：将飞书通讯录查找索引爬虫（feishu_bot_contacts）迁入 MFA 模块内部，不再依赖或回退飞书身份源配置",
            "身份源架构更加清晰：企业人员组织架构统一由 Active Directory (LDAP) 同步与自建目录管理，飞书仅专注担任动态 MFA 二次认证、个人门户验证码登录及安全告警通道",
        ],
    },
    {
        "version": "v2.1.1",
        "date": "2026-12-07",
        "title": "安全边界加固：JIT 防绕过令牌工具集、内置工具按绑定资产协议收敛与管理端状态对齐",
        "highlights": [
            "修复 tools/list 与 tools/call 中用户级 JIT 临时提权可能绕过个人令牌 allowed_mcp_tools 范围的边界问题，确保用户级 JIT 不突破令牌自身的工具子集限制",
            "内置协议工具（bastion_exec_command / bastion_exec_sql / bastion_call_api / 文件传输）在 tools/list 与个人门户「能力与接入」预览中按令牌实际绑定资产的协议自动收敛，做到所见即所能调",
            "管理员控制台「用户令牌监管与吊销」表格同步展示主体类型（智能体/人员）、绑定模式（1:1/1:N/全量/未绑定）并区分「员工已暂停」与「管理员冻结」",
            "完善零绑定边缘态的 binding_mode 识别（无绑定资产/MCP 时返回 none）",
        ],
    },
    {
        "version": "v2.1.0",
        "date": "2026-12-04",
        "title": "个人门户工作台全面重构：1:1/1:N 绑定、面向智能体/人员标识与全维度在线授权编辑",
        "highlights": [
            "个人门户工作台升级为「我的授权资产」「我的 MCP 令牌」「个人调用审计」三大清晰工作区，支持按业务系统/MCP/数据库/设备分类筛选与搜索，每个授权资产自带「⚡ 签发 1:1 专属令牌」快捷入口并直观展示已绑定令牌",
            "新增令牌使用主体属性（principal_type：面向智能体 / 面向人员使用），支持自定义命名且两者遵循同等权限与安全策略，支持按主体与绑定模式（1:1 专属 / 1:N 组合 / 全量继承）筛选与审计追溯",
            "支持创建后随时在线「编辑授权」以增加或收敛授权范围：可在 1:1、1:N 与全量继承之间自由切换、增删四大类资产、升降风险等级（不超本人上限）、手动收敛运维 SOP（Skills）类别以及自助暂停/启用",
            "新增 GET /api/portal/tokens/{id}/preview 令牌能力与接入配置实时预览，点击「能力与接入」即可查看该令牌实际生效的绑定资产、MCP 工具、运维 SOP 原文及 mcp.json 模板",
        ],
    },
    {
        "version": "v2.0.2",
        "date": "2026-12-04",
        "title": "个人门户 MCP 令牌按资产与运维 SOP 严格隔离及在线编辑授权",
        "highlights": [
            "修复个人 MCP 令牌子集化授权在智能体调用时未按绑定资产类型过滤运维 SOP（Skills）的漏洞：当令牌或用户存在资产白名单限制时，bastion_list_skills / bastion_get_skill / prompts/list 与 resources/list 自动收敛至对应资产类别的 SOP（如仅授权 Windows 资产则仅可见 Windows 运维 SOP）",
            "修复用户级 JIT 临时授权可能绕过个人 MCP 令牌显式 allowed_asset_ids 资产子集的问题，确保令牌本身仍是严格的权限边界",
            "优化个人门户签发 MCP 令牌弹窗：默认选中「按资产/MCP 服务子集授权」并默认展开复选框清单，避免误签发全量 [*] 权限",
            "新增个人 MCP 令牌「编辑授权」功能：支持在个人门户在线修改已签发令牌的名称、有效期、可访问设备/数据库/业务系统及可调用 MCP 服务，并记录审计日志",
        ],
    },
    {
        "version": "v2.0.1",
        "date": "2026-12-03",
        "type": "Bugfix",
        "title": "修复浏览器刷新页面时总是回退到 Dashboard 首页的 Bug",
        "highlights": [
            "持久化记录管理控制台当前一级菜单（`bastion_console_tab`）、资产中心四大分类页签（`bastion_asset_group`）、系统配置子页签（`bastion_settings_subtab`）及个人门户页签（`bastion_portal_tab`）。",
            "页面刷新或重新进入时自动校验权限与 DOM 节点有效性并无缝恢复到刷新前所在的页面与子页签，不再强制回退至 Dashboard。",
        ],
    },
    {
        "version": "v2.0.0",
        "date": "2026-12-03",
        "type": "Major Architecture Refactor",
        "title": "架构重塑：四大类统一资产中心、资产本位人员授权、移除管理员建码与个人门户业务系统/自助令牌工作台",
        "highlights": [
            "统一资产管理中心：将「接入的设备、接入的数据库、接入的业务系统（支持 Web 门户入口跳转 + 可选 REST API 凭据托管双模）、接入的 MCP 服务」四大类受控资源合并至统一的资产管理中心分类纳管。",
            "资产本位（Asset-Centric）人员与部门授权：管理员在组织架构与人员授权中心直接按四大类资产勾选分配权限（自动映射底层协议能力，MCP 资产支持整包或展开子工具授权），并自动合并同一员工在已启用 AD 与飞书身份源下的有效权限。",
            "前后端双重安全收敛（管理员不直接创建令牌）：管理后台升级为「用户令牌监管与吊销」只读风控台账，前后端同步禁止管理员新建或轮换获取明文令牌，确保 MCP 明文密钥仅由员工本人在个人门户唯一生成与持有。",
            "员工个人自助门户重塑：登录后首屏置顶展示「我的业务系统」应用卡片墙（支持一键跳转进入业务系统），集中呈现获批的 MCP 服务、数据库与设备资产，并支持员工按授权资产子集、风险上限与有效期（7天/30天/90天/长期）自助创建 MCP 接入令牌。",
        ],
    },
    {
        "version": "v1.6.2",
        "date": "2026-12-03",
        "type": "Bugfix",
        "title": "修复个人门户按姓名登录时因 AD 与飞书双源并存或残留导致误报「存在 2 名同名员工」的 Bug",
        "highlights": [
            "人员身份解析 `resolve_directory_user_with_reason` 仅检索当前已启用身份源中的员工，彻底屏蔽已停用身份源的残留干扰，并在应用启动时自动清理已停用身份源的历史同步数据。",
            "支持跨 AD 与飞书同一员工自动去重合并（相同账号 `username`、企业邮箱或 `open_id` 判定为同一人并优先选用 AD 档案），仅当确实存在两名不同账号的同名员工时才触发重名安全阻断。",
        ],
    },
    {
        "version": "v1.6.1",
        "date": "2026-12-03",
        "type": "Bugfix",
        "title": "修复取消对接 AD/飞书身份源后组织架构树与人员列表仍显示历史数据的 Bug",
        "highlights": [
            "组织架构树与人员目录查询严格按当前已启用的身份源过滤，未对接/已停用的身份源不再在组织树和人员列表中展示。",
            "当管理员取消勾选并保存停用 AD 或飞书身份源时，自动同步清理该身份源下遗留的部门树节点与人员记录并写入审计日志。",
        ],
    },
    {
        "version": "v1.6.0",
        "date": "2026-12-03",
        "type": "Asset Management Upgrade",
        "title": "新增多协议基础设施资产批量导入功能（支持 CSV 模板下载、Excel GBK/UTF-8 文件上传、JSON 导入与 Dry-Run 校验预览）",
        "highlights": [
            "新增标准 CSV 导入模板下载（`GET /api/assets/import/template`），覆盖 SSH、WinRM、SQL（MySQL/PG/MSSQL/Oracle）、REST API 与 Telnet 五大协议示例。",
            "支持在线粘贴 CSV/JSON 或直接上传本地 `.csv` / `.json` 文件（自动兼容 Windows Excel 的 GBK/GB18030 与 UTF-8 BOM 编码），单次最多批量纳管 1,000 台资产。",
            "支持「校验预览 (Dry-Run)」、同名冲突策略（跳过 / 覆盖更新 / 报错）以及按协议自动补全默认端口，所有批量导入的凭据均经 Fernet 加密落盘并写入等保 2.0 哈希链审计日志。",
        ],
    },
    {
        "version": "v1.5.4",
        "date": "2026-12-03",
        "type": "Bugfix",
        "title": "优化飞书组织架构树：以可读取的最高部门（或指定根部门）作为顶级节点，不再虚构全公司根节点",
        "highlights": [
            "当管理员配置了指定最高部门 ID（`od-xxx` 或 `department_id`）时，自动读取该部门真实中文名称作为飞书组织树顶级根节点，不再硬编码显示「飞书企业组织」。",
            "当使用默认 `0` 但应用仅获授权读取部分部门（`/contact/v3/scopes`）且无全局根部门权限时，自动移除空的虚拟 `飞书企业组织 (fs:0)` 节点，直接将可读取的最高层级部门提升为顶级组织架构。",
        ],
    },
    {
        "version": "v1.5.3",
        "date": "2026-12-03",
        "type": "Bugfix",
        "title": "修复飞书 open_department_id (od-xxx) 识别错误导致授权部门下成员未拉全的 Bug",
        "highlights": [
            "修复 `_feishu_dept_id_type` 仅识别 `od_` 下划线而未识别飞书真实 `od-` 连字符前缀的问题，确保授权部门下的全部成员均可正常通过 `open_department_id` 拉取。",
        ],
    },
    {
        "version": "v1.5.2",
        "date": "2026-12-03",
        "type": "Bugfix",
        "title": "修复飞书身份源及姓名索引同步报错 no dept authority error（支持按 /contact/v3/scopes 自动降级同步授权部门与成员）",
        "highlights": [
            "修复当飞书自建应用「通讯录权限范围」未设为「全部员工」（仅授权了部分部门或指定成员）时，直接查询根部门 0 报错 `no dept authority error` 导致对接失败的 Bug。",
            "新增统一 `fetch_feishu_org_and_users` 引擎（身份源同步与 MFA 姓名索引共用）：显式自动匹配 `open_department_id` / `department_id` 参数类型；根部门无权访问时自动降级调用 `/open-apis/contact/v3/scopes` 获取应用已获批的全部部门及成员，并给出清晰的可操作中文权限排查提示。",
        ],
    },
    {
        "version": "v1.5.1",
        "date": "2026-12-03",
        "type": "Bugfix",
        "title": "修复修改 AD BaseDN 后同步仍残留范围外非授权组织架构与人员信息的 Bug",
        "highlights": [
            "同步引擎修复：Active Directory 与飞书通讯录同步时，除清理过期部门节点外，自动精准清理已不在当前 BaseDN / 根部门范围及过滤条件内的历史残留人员，确保人员目录与组织树严格收敛于管理员设定的授权范围。",
            "AD 组织树父级修剪：自动裁剪严格位于 BaseDN 之上的祖先 OU 节点，使组织架构树直接从目标 BaseDN 起点清晰展开。",
            "控制台防呆优化：在系统配置中心点击「同步 AD 组织架构与人员」或「同步飞书组织架构与人员」时，自动先保存当前表单中修改过的 BaseDN / 部门范围配置再立即触发同步。",
        ],
    },
    {
        "version": "v1.5.0",
        "date": "2026-12-03",
        "type": "Feishu App Bot Smart Name-Based MFA",
        "title": "全面升级飞书企业应用机器人一对一私聊动态令牌 MFA：支持按姓名智能查找飞书用户、重名安全消歧与三大认证场景统一覆盖",
        "highlights": [
            "彻底移除群 Webhook 模式，MFA 全面升级为「飞书企业自建应用机器人（App ID + App Secret）」一对一私聊推送动态令牌，杜绝群聊广播泄露验证码。",
            "新增独立「飞书机器人通讯录姓名映射索引库」（零污染现有 AD 组织架构树）：支持一键同步与缓存未命中自动刷新，实现「姓名/英文名精确匹配 → 智能清洗括号与工号数字后缀 → 企业邮箱/账号前缀兜底与飞书 batch_get_id 实时反查」。",
            "6000+ 人规模重名消歧与零盲推保护：同名员工自动结合企业邮箱、账号前缀与所属部门二次消歧；无法唯一区分时严格阻断盲推，唯一匹配成功后自动回写绑定员工飞书 OpenID。",
            "全场景统一覆盖：智能体 MCP 动态 MFA（支持按个人 Token 或会话操作人姓名推送，公共 Token 未声明人员时自动引导智能体先询问姓名）、普通员工自助门户飞书动态码登录、后台管理控制台管理员登录二次认证全面接入。",
        ],
    },
    {
        "version": "v1.4.0",
        "date": "2026-12-03",
        "type": "Enterprise MCP Hub & Fine-Grained ABAC",
        "title": "支持自定义 MCP 导入与托管、子工具级独立授权审批、工具入参白名单约束及组织部门级批量继承授权",
        "highlights": [
            "新增「自定义 MCP 导入与编排中心」：支持一键粘贴标准 mcp.json（Claude/Cursor 格式）批量导入、接入远程 Streamable HTTP / SSE MCP 服务（加密托管请求头），以及托管本地 Python/Node Stdio MCP 脚本（加密注入环境变量）。",
            "子工具级（Tool-Level）精细化管控：自动探测外部 MCP 的全部子工具与 Schema，支持逐个子工具独立启停、配置 L1/L2/L3/BLOCKED 风险定级及绑定双人四眼复核审批（二审通过后由堡垒机自动代调用上游 MCP）。",
            "工具入参级（Parameter-Level ABAC）边界约束：支持对任意子工具的指定参数设置正则白名单、枚举白名单与高危禁用正则（如限制 AD 新建用户的目标 OU 范围）。",
            "组织架构「部门级批量授权」继承机制：支持在 AD / 飞书多级部门树节点上直接配置可用 MCP 工具、设备资产与部门风险等级，旗下所有子部门与员工自动递归继承并在个人自助工作台中实时可见。",
        ],
    },
    {
        "version": "v1.3.2",
        "date": "2026-12-03",
        "type": "Security & Auth Alignment",
        "title": "移除本地个人门户密码修改功能，员工自助工作台密码统一由企业 AD 域实时校验",
        "highlights": [
            "彻底移除员工个人自助门户的本地密码设置与修改接口及按钮，杜绝员工密码双轨维护。",
            "员工登录个人自助工作台时，账号口令统一实时对接企业 Active Directory 域控（支持域账号、UPN 与企业邮箱）进行核验，并保留飞书机器人 6 位动态验证码登录方式。",
        ],
    },
    {
        "version": "v1.3.1",
        "date": "2026-12-03",
        "type": "Bugfix & UX Polish",
        "title": "突破 AD 域 1000 人分页限制（支持万级人员全量同步）与可逐层折叠组织架构树重构",
        "highlights": [
            "实现 RFC 2696 LDAP Simple Paged Results 分页游标同步与单事务批量写入，彻底解除 AD 域控默认 MaxPageSize=1000 截断限制，支持 6000+ 乃至数万名域用户与多级 OU 秒级全量同步。",
            "全新重构「组织架构与人员授权」左侧多级组织树：每一层节点均支持独立展开/折叠（▾/▸），默认智能展开顶层架构，并提供部门关键字实时搜索、一键展开/收起、隐藏空节点开关。",
            "优化右侧人员授权表格信息密度与服务端高速分页（支持 20/50/100 条/页、仅看已分配资产人员筛选及千级子部门无上限查询），彻底解决大规模人员列表卡顿与排版拥挤问题。",
        ],
    },
    {
        "version": "v1.3.0",
        "date": "2026-12-03",
        "type": "Employee Self-Service Portal",
        "title": "新增普通用户登录门户、个人授权资产/MCP/Skill 透明查阅与自助签发个人对接 Token",
        "highlights": [
            "登录页升级「普通用户自助门户 / 平台管理员管控台」双模式入口，支持 AD 域账号密码、飞书机器人 6 位动态验证码及员工门户密码三种员工登录方式。",
            "严格的 JWT 会话域隔离（portal_session 与 console_session 完全隔离），普通用户仅能访问自身授权范围内的只读视图与个人凭证接口。",
            "普通用户登录后可一站式查看本人获批的设备与数据库资产（含生效中的 JIT 临时提权）、可用 MCP 工具清单及运维 Skill 规范全文。",
            "支持用户自助签发、轮换、启停与吊销个人专属 MCP 对接 Token（权限强制收敛于员工本人风险等级与资产范围内），并自动生成 Cursor / Claude / SSE / LLM 代理一键接入配置。",
        ],
    },
    {
        "version": "v1.2.0",
        "date": "2026-12-03",
        "type": "AI Security Feature",
        "title": "智能体跳板机横向移动识别与阻断引擎（支持管理员一键开关与子策略配置）",
        "highlights": [
            "新增拓扑感知型横向移动检测引擎（app/lateral_guard.py），自动比对堡垒机资产清单与当前智能体/员工授权范围，精准识别借道已授权跳板机访问未授权资产的行为。",
            "四层横向渗透立体拦截：SSH/SCP/WinRM/PsExec 及端口转发隧道（-L/-R/-D/-J）、nmap/nc/socat 与 /dev/tcp 原始套接字嗅探、数据库 dblink/OPENROWSET 跨库穿透、受控上传脚本横向载荷扫描。",
            "内置本地回环（127.0.0.1/localhost）与当前主机自身地址智能白名单豁免，杜绝本机服务巡检误报。",
            "支持管理员随时一键开启/关闭横向移动拦截及 6 项子检测开关，并在管控台提供在线跳板横向移动演练沙箱。",
        ],
    },
    {
        "version": "v1.1.0",
        "date": "2026-12-03",
        "type": "Feature / UX Upgrade",
        "title": "全局布局重构、系统配置中心、AD/飞书组织架构树同步与资产全字段编辑",
        "highlights": [
            "全新分组式粘性侧边栏导航与顶部栏精简重构，按「监控与资产 / 授权与组织 / 安全与审计 / 平台管理」四大信息域科学排布。",
            "新增独立「系统配置中心」菜单，统一收拢系统安全策略、AI原生防御/代理网关/Syslog外发、外部身份源（AD/飞书/MFA机器人）对接、4套UI主题外观切换，以及关于与版本演进说明。",
            "升级 AD（LDAP OU 与部门层级）与飞书通讯录（Contact v3 部门树）组织架构全量同步引擎，在「组织架构与人员授权」提供左侧多级部门树联动筛选。",
            "多协议设备与数据库资产纳管列表新增「编辑」能力，支持修改连接地址、端口、协议参数、安全域、启停状态与免重输密钥局部更新。",
        ],
    },
    {
        "version": "v1.0.0",
        "date": "2026-12-03",
        "type": "Major Milestone",
        "title": "AI 原生纵深防御、透明全上下文代理与 JIT 动态授权正式里程碑",
        "highlights": [
            "双向提示词注入与越狱防火墙：拦截正向越狱指令并自动剥离远程服务器日志/数据库回显中的间接提示词注入载荷。",
            "OpenAI 兼容 /llm/v1/chat/completions 透明全上下文审计代理网关，无损录制完整 messages[] 与推理链并与 MCP 会话串联。",
            "全局一键紧急熔断开关（Kill-Switch）、失控智能体连续违规自动熔断冻结，以及高交互蜜罐诱捕资产（Canary Honeypot）。",
            "JIT 限时动态提权工单、生产变更维护时间窗、受控文件变更前后 Unified Diff 快照对比及 Syslog/CEF 异地 SIEM 实时外发。",
        ],
    },
    {
        "version": "v0.9.0",
        "date": "2026-12-02",
        "type": "Compliance & Security",
        "title": "等保 2.0 密码学哈希链防篡改审计、文件传输留痕、自定义 RBAC 与双人四眼复核",
        "highlights": [
            "SHA-256 链式摘要 + HMAC 签名 + SQLite WORM 防删改触发器存储，支持在线一键完整性校验。",
            "SFTP / WinRM 受控文件上传下载与 SHA-256 台账、18 项权限自定义 RBAC 角色、RFC 6238 TOTP 双因子认证及高危操作双人异岗四眼复核。",
        ],
    },
    {
        "version": "v0.8.0",
        "date": "2026-12-02",
        "type": "Architecture",
        "title": "管控台本地鉴权与 AD/飞书「人员—资产—MCP」授权匹配解耦",
        "highlights": [
            "平台管控台严格采用本地自建账号登录；AD 域与飞书企业身份专用于人员目录同步及按人精细化匹配可用 MCP 工具与设备资产。",
        ],
    },
    {
        "version": "v0.7.0",
        "date": "2026-12-01",
        "type": "UI / Dashboard",
        "title": "全景安全运营监控 Dashboard 与 4 套可实时切换 UI 主题",
        "highlights": [
            "内置深空指挥、极简亮白、极光玻璃、矩阵终端 4 套设计系统主题与 12 小时趋势/协议占比可视化大屏。",
        ],
    },
    {
        "version": "v0.1.0 ~ v0.6.0",
        "date": "2026-11",
        "type": "Foundation",
        "title": "多协议网关底座、四大 SQL 对接、MCP 过程录像回放、飞书动态 MFA 与高危自动拦截",
        "highlights": [
            "SSH / WinRM / Telnet / REST API / 四大关系型数据库（MySQL、PG、SQL Server、Oracle）统一无凭据代填接入与 MCP 帧级回放。",
        ],
    },
]

DATA_DIR = os.getenv("BASTION_DATA_DIR", os.path.join(os.getcwd(), "data"))
DB_PATH = os.getenv("BASTION_DB_PATH", os.path.join(DATA_DIR, "bastion.db"))

ADMIN_USERNAME = os.getenv("BASTION_ADMIN_USER", "admin")
ADMIN_PASSWORD = os.getenv("BASTION_ADMIN_PASSWORD", "ChangeMe_Bastion2026!")

RAW_MASTER_KEY = os.getenv(
    "BASTION_MASTER_KEY",
    "bastion-default-dev-key-please-override-in-production",
)

JWT_EXPIRE_HOURS = int(os.getenv("BASTION_JWT_EXPIRE_HOURS", "24"))
HOST = os.getenv("BASTION_HOST", "0.0.0.0")
PORT = int(os.getenv("BASTION_PORT", "8688"))


def get_fernet_key() -> bytes:
    """Derive a valid 32-byte url-safe base64 Fernet key from RAW_MASTER_KEY."""
    digest = hashlib.sha256(RAW_MASTER_KEY.encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest)


def get_jwt_secret() -> str:
    """Derive JWT signing secret separated from credential encryption key."""
    return hashlib.sha256((RAW_MASTER_KEY + ":jwt-signing").encode("utf-8")).hexdigest()


def get_audit_hmac_key() -> bytes:
    """Derive dedicated HMAC-SHA256 signing key for MLPS 2.0 tamper-evident audit hash chain."""
    return hashlib.sha256((RAW_MASTER_KEY + ":mlps20-audit-chain").encode("utf-8")).digest()
