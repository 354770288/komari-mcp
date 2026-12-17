# Komari MCP 4.0（服务端授权插件）

面向 **Komari Server 1.6.2+** 的原生 **Streamable HTTP MCP** 服务端授权插件（零外部依赖，已实测兼容 Cloudflare 反向代理与私有站点模式）。

在 Komari 管理后台统一签发和管控每个 AI 客户端（Codex / Claude / Cursor 等）的专用令牌、节点范围、操作权限与审计日志，无需向客户端下发全局管理员 API Key。

## 核心特性

- **零管理员密钥下发客户端**：所有 MCP 客户端仅持有独立专用令牌 `kmcp_<prefix>_<secret>`；Komari 后台按需随时查看/复制 Key（AES-256-GCM 加密保存）、编辑、暂停、轮换或删除（即时作废并中断进行中的传输）。
- **原生 Komari 2FA 安全保护**：插件直接复用 Komari 账号原生 2FA 校验（完全不接触用户 TOTP 原始密钥）。已开启 Komari 2FA 时，令牌界面的全部操作（新建、显示/复制 Key、编辑、暂停/恢复、轮换、删除）均需通过 2FA 验证，验证一次解锁 5 分钟并支持顶部「立即锁定」；未开启 2FA 时遵循 Komari 原生规则提示并放行，开启后自动生效。
- **原生 Streamable HTTP MCP (`POST /mcp`)**：直接接入支持 HTTP MCP 的客户端；同时提供可选的本地 `stdio` 桥接与大文件传输助手（`client/`）。
- **直白的两段式权限模型**：
  1. **① 看监控权限（只读，不影响命令与文件）**——三选一：
     - `查看全部公开节点`（默认）：即使下方只勾选 1 台或 0 台操作节点，AI 也能先拉取全站公开节点状态，并在每台节点上明确标注 `can_operate: true / false`；当被要求操作未授权节点时，能直接告知用户缺少哪台节点或哪项权限及后台开启路径。
     - `仅查看下方勾选的可操作节点`：强隔离模式，隐藏其余节点。
     - `关闭监控查询`：禁用所有监控类只读工具。
  2. **② 动手操作权限（仅对已选「可操作节点」生效）**——3 个清晰开关：
     - `远程命令与服务运维`（`server_exec`）：单机/批量自定义 Shell、预设诊断、Systemd 服务管理、任务结果分页读取（严格按令牌隔离任务归属）。
     - `文件读取与下载`（`file_read`）：列目录/属性、文件与内容搜索、分段读取文本、签发流式下载链接（支持 `Range` 断点续传）。
     - `文件写入与管理`（`file_write`）：文本写入（支持乐观锁 `if_match_sha256` 与自动备份）、建目录/重命名/复制/改权限属主/删除，以及 **0 B – 8 GiB 大文件上传**（分片 HTTP + 二进制 WebSocket，全链路 SHA-256 校验）。
- **细粒度安全边界**：
  - 支持允许/禁止路径前缀（`allowed_paths` / `denied_paths`）、Systemd 服务白名单（`allowed_services`）及单节点权限覆盖。
  - 管理控制面（`/api/admin/mcp/*`）仅允许人类管理员会话访问，拒绝 Komari API Key 与 MCP 令牌越权调用，并校验 CSRF 头与同源 `Origin`。
  - 批量操作 fail-closed：批量目标中只要有任意一台无权，整批直接拒绝、零节点执行。
  - 节点列表自动剥离 Agent `token`，隐藏节点默认隔离。

## 快速安装

### 方式一：直接下载 Release 插件包（推荐）

1. 前往本仓库 [Releases](https://github.com/354770288/komari-mcp/releases) 下载最新的 `komari-mcp-4.0.4.zip`。
2. 登录 Komari 管理后台 → **插件管理** → 上传 `komari-mcp-4.0.4.zip` 并启用插件。
3. 批准 3 项最小插件权限：`node`、`allowRoutes`、`allowSystemRPC`（不申请 `allowExec`、`allowListen`、`allowAllFileAccess`、`allowHooks`、`allowHTMLInject`）。
4. 打开左侧 **MCP 授权** 页面（包含 **令牌与权限 / 审计日志 / 系统设置** 三个标签页），创建专用令牌并勾选允许操作的节点与能力。

### 方式二：本地构建插件包

需要 Node.js >= 20（零外部 npm 依赖）：

```bash
npm run check
npm test
npm run build   # 校验清单并生成 dist/komari-mcp-4.0.4.zip 及 .sha256
```

## 客户端接入示例

### 1. 原生 Streamable HTTP（推荐，Codex / 支持远程 HTTP MCP 的客户端）

以 Codex (`~/.codex/config.toml`) 为例：

```toml
[mcp_servers.komari]
url = "https://komari.example.com/mcp"
bearer_token_env_var = "KOMARI_MCP_TOKEN"
```

在环境变量中设置你在 Komari 后台生成的令牌：

```bash
export KOMARI_MCP_TOKEN="kmcp_your_prefix_your_secret"
```

### 2. 可选本地 Stdio 桥接与本地大文件传输工具

如果客户端仅支持 `stdio` MCP，或希望直接让 AI 调用本机路径做大文件上传/下载，可使用内置零依赖脚本：

```bash
KOMARI_MCP_URL="https://komari.example.com/mcp" \
KOMARI_MCP_TOKEN="kmcp_your_prefix_your_secret" \
node client/komari-mcp-stdio.mjs --enable-local-transfer
```

也支持直接通过命令行配合票据 URL 执行断点续传/分片传输：

```bash
# 上传本地大文件到签发的上传票据
node client/komari-mcp-transfer.mjs upload "<upload_ticket_url>" ./release.tar.gz

# 从下载票据流式下载到本地
node client/komari-mcp-transfer.mjs download "<download_ticket_url>" ./release.tar.gz
```

> **提示（Cloudflare / 反向代理 + WebSocket 上传）**：Komari 1.6.2 的 `UpgradeSafeConn` 会校验同源 `Origin` 请求头。若通过 `wss://` 直传二进制分片，请在客户端握手时携带与面板同源的 `Origin: https://komari.example.com`（`komari_upload_url` 返回的 `ws_origin` 字段已自动给出）。

## 工具清单

| 类别 | 工具名 | 所需权限 |
| --- | --- | --- |
| 身份自检 | `komari_whoami` | 任意有效令牌 |
| 监控只读 | `komari_status`, `komari_get`, `komari_history`, `komari_ping`, `komari_triage` | 监控查看权限（非关闭） |
| 远程运维 | `komari_diagnose`, `komari_service`, `komari_exec`, `komari_tasks`, `komari_task_result` | `server_exec` + 可操作节点 |
| 文件读取 | `komari_file_list`, `komari_file_search`, `komari_file_read`, `komari_download_url` | `file_read` + 可操作节点 |
| 文件管理 | `komari_file_write`, `komari_file_ops`, `komari_file_delete`, `komari_upload_url` | `file_write` + 可操作节点 |

## 目录结构

```text
.
├── plugin/                  # Komari 插件源码（打包进 zip）
│   ├── komari-plugin.json   # 插件清单与最小权限声明
│   ├── script.js            # 插件生命周期入口
│   ├── lib/                 # 策略引擎、MCP 协议、监控、运维、文件、传输、管理 API
│   ├── pages/admin.html     # 后台管理单页（令牌与权限 / 审计日志 / 系统设置）
│   └── assets/icon.svg      # 插件图标
├── client/                  # 可选本地工具（零依赖 Node >= 20）
│   ├── komari-mcp-stdio.mjs
│   └── komari-mcp-transfer.mjs
├── scripts/
│   └── build-zip.mjs        # 清单校验 + 语法检查 + ZIP 打包与 SHA-256 生成
└── test/                    # 拟真 Komari 1.6.2 运行时测试套件
```

## License

[MIT](./LICENSE)
