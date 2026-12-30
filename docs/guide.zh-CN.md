# CTI Expert 完整指南

[English](guide.md) | [Tiếng Việt](guide.vi.md) | **中文**

完整参考：各平台安装方法、全部命令、技术、报告格式，以及插件运行、发送和获取的内容。初次使用请先阅读 [README](../README.zh-CN.md)。

## 目录

- [什么是 CTI Expert？](#什么是-cti-expert)
- [安装](#安装)
- [快速入门](#快速入门)
- [最佳实践](#最佳实践)
- [功能特性](#功能特性)
- [AEAD 案件生命周期](#aead-案件生命周期)
- [命令参考](#命令参考)
- [技能层级](#技能层级)
- [技术目录](#技术目录)
- [报告格式](#报告格式)
- [架构](#架构)
- [专业工作流](#专业工作流)
- [插件披露：运行、发送与获取的内容](#插件披露运行发送与获取的内容)
- [道德与负责任使用](#道德与负责任使用)
- [参与贡献](#参与贡献)

## 什么是 CTI Expert？

一个 **Claude Code 技能**，把 Claude 变成一名训练有素的网络威胁情报与开源情报分析师。它以 **120+ 条命令**、**60 种技术**执行结构化情报收集 —— 核心功能无需任何 API 密钥。若想充分发挥能力，把你自己的**免费*或*付费** API 密钥写入技能的 `.env` —— 每个密钥都会被**自动检测**并解锁更高层级的访问（例如 Wigle、VirusTotal、URLScan.io、Shodan、Censys、SecurityTrails、WhoisXML）。

> [!TIP]
> **默认无密钥，有你的密钥则更强。** 每一项核心技术都能零密钥运行。把任意免费或付费密钥放入 `.env`（或运行 `/apikeys set <service> <KEY>`），技能会自动检测并解锁更高层级的枢轴：反向 favicon→主机、被动 DNS、证书检索、兄弟域名发现。缺失或失效的密钥绝不会中断运行 —— 它只会降级为一条提示。配置指南：[handbook/api-keys.md](../handbook/api-keys.md)。

> [!TIP]
> **一个技能，两个层次。** cti-expert 是*广度采集器* —— 撒下大网（`/sweep`、`/webpivot`、`/subdomain`、`/username`、`/email-deep`…）。仓库内还内置了一条*深度流水线*（`intel_engine/`），把原始采集变成一个真正的案件：持久化知识库、带版本的案件、跨案件关联，以及经过校准的研判。整个流程读起来像一句话 —— **广泛采集 → "这个运营者以前见过吗？" → 聚类 → 过滤误报 → 研判。** 无需任何外部配置：后端解析为 `SELF`，**自 v2.9 起，内置安装器（`scripts/install.{sh,ps1}`）会自动配置深度层**（手动兜底：`uv venv && uv pip install -r requirements.txt`）。架构说明：[connectors/intel-backend.md](../connectors/intel-backend.md)。

<table>
<tr>
<td width="50%">

**核心能力**

对任意目标类型 —— 个人、域名、组织、用户名、邮箱、IP、WiFi —— 进行多向量侦察，配合自动化发现验证、暴露面评分与结构化情报交付。

</td>
<td width="50%">

**AEAD 工作流**

**A**cquire 采集原始数据 &rarr; **E**nrich 通过枢轴扩展富化 &rarr; **A**ssess 研判发现 &rarr; **D**eliver 交付结构化报告 —— 基础包（Markdown + JSON + CSV + IOC 包）始终保存，然后由你选择一份展示用报告：PDF、DOCX、HTML 或全部。

</td>
</tr>
</table>

## 安装

### 一条命令安装（推荐）

macOS、Linux 和 WSL：

```bash
curl -fsSL https://raw.githubusercontent.com/7onez/cti-expert/main/get.sh | bash
```

Windows PowerShell：

```powershell
irm https://raw.githubusercontent.com/7onez/cti-expert/main/get.ps1 | iex
```

安装程序按以下顺序执行：

1. 检查可用磁盘空间；在安装 Claude Code 或 Homebrew（Mac）之前先询问你。如果缺少 Git，会自动安装。
2. 把 CTI Expert 下载到 `~/.claude/skills/cti-expert`（Windows 上为 `%USERPROFILE%\.claude\skills\cti-expert`）。
3. 用 `scripts/install.sh` 或 `scripts\install.ps1` 安装工具和 Python 包。在 macOS 和 Linux 上，系统可能会要求输入一次密码。
4. 运行 `scripts/register.sh`，把 `/cti` 命令添加到 Claude Code 以及检测到的其他所有编码代理。

重启编码代理，然后输入 `/cti example.com`。

- **更新：** CTI Expert 每天在后台自动更新一次。想立即更新，再次运行同一条命令即可。你的案件、笔记和 API 密钥保持不变。如果更新会改动你自己编辑过的文件，则保留现有版本。
- **安装可选工具**（见[安装选项](#安装选项)）：

  ```bash
  curl -fsSL https://raw.githubusercontent.com/7onez/cti-expert/main/get.sh | bash -s -- --all
  ```

  ```powershell
  & ([scriptblock]::Create((irm https://raw.githubusercontent.com/7onez/cti-expert/main/get.ps1))) -All
  ```
- **装有 WSL 的 Windows：** 在 WSL 中运行第一条命令，只对运行在 WSL 内的编码代理有效。直接在 Windows 上使用 Claude Code 时，请用 PowerShell。
- **运行前可以先阅读：** [`get.sh`](../get.sh) 和 [`get.ps1`](../get.ps1)。

本章其余部分介绍插件、手动安装、安装选项以及其他编码代理。

### 方案 A &mdash; 作为 Claude Code 插件安装

仓库本身就是它的插件市场（`.claude-plugin/marketplace.json`）：

```bash
claude plugin marketplace add 7onez/cti-expert
claude plugin install cti-expert@7onez
# 会话内：/plugin marketplace add 7onez/cti-expert，然后 /plugin install cti-expert@7onez
```

这会把技能、九条 `/cti*` 命令、安全钩子和 `intel` MCP 服务器作为一个整体安装。开启后，Claude Code 会自动更新插件：输入 `/plugin`，打开 **Marketplaces**，选择 `7onez` 并开启自动更新。想立即更新，运行 `claude plugin update cti-expert@7onez`。引擎的 Python 依赖不属于插件，所以请从克隆中运行一次 `bash scripts/install.sh`（见下方方案 B）。它会构建插件 MCP 服务器使用的 `~/.claude/skills/.venv`；此后由自动更新负责其余部分。插件运行和联系的一切见[插件披露](#插件披露运行发送与获取的内容)。

**你的数据在插件更新后依然保留。** Claude Code 会把每个插件版本安装到 `~/.claude/plugins/cache/` 下各自的目录，并在更新后清理旧目录。因此 CTI Expert 把状态保存在独立的数据根目录 `~/.config/cti-expert/`，并在插件目录内的常用路径留下链接：
- 案件：`intel_engine/cases/`
- 知识库：`intel_engine/knowledge/`
- 记忆与用量账本：`intel_engine/MEMORY/`
- 响应缓存：`intel_engine/cache/`
- `osint-reports/`
- API 密钥：`.env`，包括 `/apikeys set` 写入的密钥
- 代理池：`scripts/proxy/proxies.json`

会话启动钩子、MCP 服务器和 CLI 调度器在首次使用时完成这些设置。它们还会迁入旧插件版本留在自己目录里的任何状态：
- 不会覆盖任何内容。如果数据根目录中已有同一路径，迁入的副本保存在 `~/.config/cti-expert/_migration-conflicts/<version>/`。
- 要把数据根目录放到别处，在启动 `claude` 之前 export `CTI_DATA_HOME=/path`。`.env` 中的值不会被读取，因为 `.env` 本身就在数据根目录里。
- `python3 intel_engine/tools/data_home.py` 显示正在使用的数据根目录。
- `claude plugin uninstall` 会保留数据根目录。

克隆（由上面的命令创建，或按方案 B 手动创建）永远不会被重新链接：它的数据留在检出目录中，`git pull` 不会动它们。

### 方案 B &mdash; 手动分步安装

### 为什么推荐 Claude Code CLI？

整个 CTI Expert 工作流都是围绕 Claude Code CLI 优化的。CLI 为你提供：
- **持久会话** —— 调查通过 `/workspace save` 跨终端重启保留
- **完整工具访问** —— 文件写入、Python 脚本、DOCX 生成，全部原生运行
- **技能调用** —— 在终端直接输入 `/cti-expert`，无需浏览器
- **后台代理** —— AgentFlow 的并行富化在 CLI 下效果最佳

#### 🖥️ 在哪里运行 —— 本技能最适合 CLI

> [!IMPORTANT]
> CTI Expert 是**执行密集型**的：它运行 `uv`/Python、安装 OSINT 工具、写出 `.md`/`.json`/`.csv`/`.html`/`.docx`/`.pdf` 报告与 IOC 包、访问大量外部站点，并保存案件工作区。关键在于**真实的本地 shell + 持久化文件 + 开放网络** —— **CLI 或本地桌面代理**能给你这些，而临时的**云端沙箱不能**。这一点对 **Claude** 与 **Codex** 同样适用。

| 环境 | 运行案件 | 原因 |
|---|---|---|
| **Claude Code CLI** · **Codex CLI** | ✅ **最佳** | 真实 shell、持久化、后台任务、开放网络 —— 正是本技能的设计前提 |
| **Claude Code 桌面版** · **Codex IDE 扩展** | ✅ 很好 | 同样的本地执行能力；**阅读**渲染后的报告、图表与示意图最为舒适 |
| **claude.ai/code（网页）** · **Codex 云端 / ChatGPT 网页** | ⚠️ 受限 | 推理与查询生成可用，但文件不会持久化到你的磁盘，出网也常受限制 |

> [!TIP]
> **在 CLI 中运行调查**（Claude Code 或 Codex）；若你更愿意在桌面／IDE 窗口里阅读，可在那里打开生成的 `.docx`／报告。网页／云端环境只用于分析推理，不要用于执行密集的侦察。

### 第一步 &mdash; 安装 Claude Code CLI

```bash
curl -fsSL https://claude.ai/install.sh | bash    # macOS, Linux, WSL
```

```powershell
irm https://claude.ai/install.ps1 | iex           # Windows PowerShell
```

> 完整文档：[code.claude.com/docs/en/setup](https://code.claude.com/docs/en/setup)

### 第二步 &mdash; 克隆 + 一键安装脚本

安装脚本会处理一切：Python 依赖、系统工具（`whois`、`dig`、`asn`、`jq`、`exiftool`）、OSINT 工具（`maigret`、`sherlock`、`holehe`、`h8mail` 等）、Camofox 浏览器引擎，以及可选的 Go 工具。它由 **[uv](https://docs.astral.sh/uv/)**（Astral 出品的超快 Rust 包管理器）驱动 —— 脚本先引导安装 uv，然后用 `uv venv` / `uv pip` / `uv tool` 完成所有 Python 安装，仅在 uv 无法安装时才回退到 `pip`/`pipx`/`venv`。Windows（PowerShell）用 `install.ps1`，macOS/Linux/Git Bash/WSL 用 `install.sh`。

<table>
<tr>
<th>平台</th>
<th>命令</th>
</tr>
<tr>
<td><b>Linux / macOS</b></td>
<td>

```bash
git clone https://github.com/7onez/cti-expert.git ~/.claude/skills/cti-expert
bash ~/.claude/skills/cti-expert/scripts/install.sh
```

</td>
</tr>
<tr>
<td><b>Windows（Git Bash 或 WSL）</b></td>
<td>

```bash
git clone https://github.com/7onez/cti-expert.git ~/.claude/skills/cti-expert
bash ~/.claude/skills/cti-expert/scripts/install.sh
```

</td>
</tr>
<tr>
<td><b>Windows（PowerShell —— 原生）</b></td>
<td>

```powershell
git clone https://github.com/7onez/cti-expert.git "$env:USERPROFILE\.claude\skills\cti-expert"
powershell -ExecutionPolicy Bypass -File "$env:USERPROFILE\.claude\skills\cti-expert\scripts\install.ps1"
```

</td>
</tr>
</table>

> **Windows 用户：** `install.ps1` 是一个**完整的原生安装脚本**（winget 系统工具 + Python venv + OSINT 工具 + Camofox）—— 不需要 Git Bash 或 WSL。它接受同样的 `-Go`、`-Telegram`、`-GHunt`、`-All` 参数（例如 `install.ps1 -All`）。Git Bash / WSL 用户可以改用 `install.sh`。DOCX 生成器会自愈 UTF-8 输出并自动定位 pandoc，因此报告在 Windows 上无需额外环境配置即可构建。技能本身会在运行时检测操作系统，并用正确的包管理器（`winget` / `brew` / `apt`）安装任何缺失的工具 —— 参见 `scripts/platform-setup.md`。

### 安装选项

**macOS / Linux / Git Bash / WSL：**

```bash
bash scripts/install.sh               # 核心：Python 依赖 + 系统工具 + OSINT 工具 + Camofox 浏览器
bash scripts/install.sh --go          # + Go 工具（subfinder、amass、gau、gitleaks、httpx）
bash scripts/install.sh --telegram    # + Telegram 组件（telethon、opentele2）—— 仅限研究账号
bash scripts/install.sh --ghunt       # + GHunt CLI（uv tool / pipx）
bash scripts/install.sh --all         # + 以上全部
```

**Windows（PowerShell）：**

```powershell
powershell -ExecutionPolicy Bypass -File scripts\install.ps1              # 核心（含 Camofox 浏览器）
powershell -ExecutionPolicy Bypass -File scripts\install.ps1 -Go          # + Go 工具
powershell -ExecutionPolicy Bypass -File scripts\install.ps1 -Telegram    # + Telegram 组件
powershell -ExecutionPolicy Bypass -File scripts\install.ps1 -GHunt       # + GHunt CLI
powershell -ExecutionPolicy Bypass -File scripts\install.ps1 -All         # + 以上全部
```

| 参数 | 安装内容 | 体积 |
|------|-----------------|------|
| *(无)* | Python 包、whois、dig、asn、jq、exiftool、maigret、sherlock、holehe、h8mail、theHarvester、waymore、xeuledoc、agentflow、Camofox 浏览器（npm 包 `camofox-browser` 及其下载的 Camoufox 引擎；用 `NO_CAMOFOX=1` 跳过） | 新机器最多 12 GB，其中浏览器占 2.5 GB |
| `--go` | subfinder、amass、gau、gitleaks、httpx、trufflehog、phoneinfoga | +150 MB |
| `--telegram` | telethon、opentele2、qrcode[pil]、python-socks[asyncio] 装入 venv（之后由分析员用专用研究账号在终端运行：`python3 scripts/backend/intel.py telegram login --qr --profile desktop`；使用 opentele2 时 TELEGRAM_API_ID/HASH 可选；违反 Telegram API 条款） | +10 MB |
| `--ghunt` | GHunt 独立 CLI（之后用研究用 Google 账号运行 `ghunt login`） | +30 MB |
| `--all` | 全部（可逐项关闭：`NO_CAMOFOX=1`、`NO_TELEGRAM=1`、`NO_GHUNT=1`） | 以上各项之和 |

> **例行更新会自动运行。** 首次安装之后，每天一次（失败后 6 小时），会话启动、调度器或 MCP 服务器会在后台启动一次更新。它会下载最新的 CTI Expert（若会改动你自己编辑过的文件则跳过），新版本无法启动时退回上一版本；随后以本机已用的组重新运行安装脚本，并在 `scripts/smoke-test.sh` 与 Bash 都存在时运行冒烟测试。已打开的代理重启后才会加载新版本。失败或被跳过的运行会在下次会话启动时报告；请手动运行安装脚本修复其指出的问题。`python3 scripts/autoupdate.py status` 显示上次和下次运行，`python3 scripts/autoupdate.py now` 在前台运行一次，`CTI_AUTOUPDATE=0` 关闭。

### 第三步 &mdash; 把命令注册到 Claude Code 及其他所有代理

`install.sh` 安装的是 OSINT **工具**。这一步只需做一次，它把**技能、9 条 `/cti*` 斜杠命令以及 MCP 工具**接入 Claude Code，使它们在任意项目的冷启动提示符下都能用 —— 它会把 `commands/*.md` 软链接进 `~/.claude/commands/`，并写出这台机器专属的 `.mcp.json`。随后它会把 `/cti` 注册到本机检测到的其他所有编码代理（见[在其他代理中使用](#在其他代理中使用codex--chatgpt--cursor--gemini--omp--pi-)）。该步骤是幂等的，`git pull` 之后重跑也安全。

```bash
# 注册技能 + 9 条命令 + 写出本机专属的 .mcp.json + 检测到的其他代理
bash ~/.claude/skills/cti-expert/scripts/register.sh

# 推荐：把内置深度流水线（intel_engine）的依赖安装一次
cd ~/.claude/skills/cti-expert && uv venv && uv pip install -r requirements.txt
```

> **Windows（原生 PowerShell）：** 请从 **Git Bash** 运行 `register.sh` —— Git Bash 的 `~` 就是 `%USERPROFILE%`，即 Windows 原生代理（Claude Code、Codex、Cursor、Gemini …）读取配置的位置。**不要用 WSL：** 在 WSL 中 `~` 是 Linux 家目录，因此在 WSL 里运行只会为同样运行在 WSL 内的代理注册。Git Bash 的 `ln -s` 默认会悄悄复制文件，因此 `register.sh` 会请求真正的 Windows 符号链接（需要**开发者模式**或管理员 shell），若 Windows 拒绝，则改写指针存根 —— 两种方式下命令都会随 `git pull` 更新；开启开发者模式后重跑即可把存根升级为链接。存根与其他代理需要 Python 3.10+ —— 依次尝试仓库 `.venv`、安装脚本创建的共享 `.venv`（`~/.claude/skills/.venv`）、`python3`、`python` 与 `py` 启动器；若都无法运行，`register.sh` 会打印 **Registration INCOMPLETE** 并以退出码 1 结束，而不是报告成功。单独注册其他代理这一步也可直接用 `py scripts\register_agents.py` 原生运行。之后，在所有平台上都要**重启每个代理**，让技能与命令在启动时加载。

> **卸载：** `bash scripts/register.sh --uninstall` 会移除指向本克隆的 Claude Code 链接，以及 `register_agents.py` 写入的所有存根。你自己写的同名命令或技能永远不会被触碰 —— 安装时如此，卸载时也一样。

<details>
<summary><b>备选方案 —— 作为 Claude Code 插件安装（技能 + 命令 + MCP + 安全 hook 合为一个整体）</b></summary>

`register.sh` 会接好技能、命令与 MCP server，但它装不了 **hook** —— 而 cti-expert 有两项安全属性恰恰在那里执行：

| Hook | 作用 |
|---|---|
| `hooks/leakguard.py` | 作用于 `Write`/`Edit` 的 **PreToolUse** —— 用 `scripts/leakcheck.sh` 扫描待写入的内容，并**拒绝**任何会把案件数据写进*被跟踪*文件的写入。git 的 pre-commit hook 只在提交时触发，而 `git commit --no-verify` 会跳过它；这个 hook 在写入那一刻触发，那里根本不存在这个开关。写入 git 忽略的案件存储、以及写到 cti-expert 检出目录之外的操作，都不受影响。 |
| `hooks/actionguard.py` | 作用于向外动作的 **PreToolUse** —— `engage_account`、`harvest_authenticated`、`anyrun_submit` 以及任何 `--submit` —— 返回**询问**并附上风险简报。这些工具本身在未确认时就会拒绝，但那部分代码是 *vendor* 进来的；这道闸门住在 cti-expert 自己的代码树里，所以一次糟糕的引擎同步删不掉它。探测类（`detect_login`、`url_paths`、`passive_ssl`）与常规采集**不**设闸。 |
| `hooks/sessionguard.py` | **SessionStart** —— 报告已解析出的 backend 层级，并在引擎的 `@tool` 数量相对上一场会话发生变化时发出警告。Claude Code 在 MCP server *连接*时缓存它的工具列表，因此一份过期的注册会在没有任何报错的情况下驱动一套旧的工具面。 |

```bash
# 从本地克隆安装
claude
/plugin marketplace add ~/.claude/skills/cti-expert
/plugin install cti-expert
```

然后重启 Claude Code。用 `/hooks`（三条记录）和 `/mcp`（`intel` server）验证。

一切行为保持不变：两个 `PreToolUse` hook 在内部出错时都会**向开放方向失败**，因此一个 hook 的 bug 绝不会把你的仓库搞瘫 —— `scripts/audit.sh` 与 git 的 pre-commit hook 仍然是兜底。

</details>

### 验证安装

```bash
claude              # 打开 Claude Code CLI，然后输入：
/cti-status         # 健康检查 —— 后端层级、MCP 工具、API 额度余额
/cti example.com    # ……或者直接开始调查
```

> `/cti-status` 一次性确认后端、MCP 工具与 API 额度余额。如果 `/cti*` 命令没有被识别，请重跑**第三步**（`register.sh`）并重启对应代理；`python3 scripts/register_agents.py --list` 会列出检测到的代理以及每个代理的命令存放位置。在 Codex 中命令是 `$cti`。你也可以输入 `/cti-expert`（Claude Code）直接加载技能，然后用自然语言描述你的目标。

### 在其他代理中使用（Codex · ChatGPT · Cursor · Gemini · omp · pi …）

CTI Expert 是可移植的：分析逻辑是纯 Markdown，脚本是自带操作系统检测的 Python/shell，因此它能在任何支持 [`AGENTS.md`](../AGENTS.md) 的编码代理中运行，而不只是 Claude Code。[`scripts/register_agents.py`](../scripts/register_agents.py)（由 `register.sh` 调用）会把 `/cti` 注册到它检测到的每个代理：

| 代理 | 注册形式 | 调用 |
|---|---|---|
| oh-my-pi (omp) | `~/.omp/agent/commands/cti*.md` | `/cti example.com` |
| pi | `~/.pi/agent/prompts/cti*.md` | `/cti example.com` |
| OpenCode | `~/.config/opencode/commands/cti*.md` | `/cti example.com` |
| Gemini CLI | `~/.gemini/commands/cti*.toml` | `/cti example.com` |
| Qwen Code | `~/.qwen/commands/cti*.md` | `/cti example.com` |
| Factory droid | `~/.factory/commands/cti*.md` | `/cti example.com` |
| Windsurf | `~/.codeium/windsurf/global_workflows/cti*.md` | `/cti example.com` |
| Cursor · GitHub Copilot CLI | agent skill `~/.agents/skills/cti/` | `/cti example.com` |
| OpenAI Codex（CLI / IDE） | 同一个 agent skill | `$cti example.com` —— Codex 自 0.117 起移除了自定义提示词，技能只能用 `$` 调用，不能用 `/` |
| ChatGPT 桌面应用 | 同一个 agent skill | `@cti example.com` |

```bash
python3 scripts/register_agents.py --list            # 检测到哪些代理，以及各自的存根写到哪里
python3 scripts/register_agents.py --host all        # 为所有代理注册，无论是否已安装
python3 scripts/register_agents.py --host gemini,pi  # 只注册这些
python3 scripts/register_agents.py --uninstall       # 移除本脚本写入的全部存根
```

- 使用命令文件的代理获得全部 9 条命令；使用共享技能的代理获得 `/cti`（唯一入口）。每个存根只是一个短指针，按绝对路径指向本克隆的 `commands/<cmd>.md` 与 `SKILL.md`，因此一次 `git pull` 就能同时更新所有代理 —— 只有在移动克隆目录或新增命令后才需要重跑。你自己写的同名文件永远不会被覆盖或删除。
- **[`AGENTS.md`](../AGENTS.md)** 是跨代理的运行时契约（操作系统检测、uv、路径）。Codex 会从仓库根目录自动拼接它；你也可以从 `~/.codex/AGENTS.md` 引用它。
- Codex 与 omp 的 **MCP 工具**：`python3 scripts/backend/intel.py mcp --host codex|omp|all --write`。没有它们时，所有命令仍通过 CLI 调度器（Tier 2）运行。
- **网页版 ChatGPT（无代码执行）：** 没有斜杠命令注册机制；推理、查询生成与报告起草都能工作（把 `SKILL.md`/`AGENTS.md` 作为指令或 Custom-GPT 知识加载）；只有本地步骤（DOCX 构建、CLI 工具运行）需要具备代码能力的运行环境。

> 路径都相对技能目录（包含 `SKILL.md` 的那个文件夹）解析，因此没有任何地方假定 Claude 专属的 `~/.claude/skills/` 位置。

### 备选方案 &mdash; Claude Code 桌面版（macOS / Windows）

> 下载：[claude.ai/download](https://claude.ai/download) &mdash; 支持 **macOS** 与 **Windows**

1. **安装 Claude Code 桌面版** &mdash; 从 [claude.ai/download](https://claude.ai/download) 下载并安装应用
2. **打开终端** &mdash; 在 macOS 上按 **Cmd + Space** 并输入 `Terminal`；在 Windows 上打开**开始**菜单并输入 `PowerShell`
3. **运行安装程序** &mdash; 粘贴适合你系统的[安装命令](#一条命令安装推荐)，等待大约 15 分钟
4. **重启 Claude Code 桌面版** &mdash; 关闭并重新打开应用
5. **验证** &mdash; 在对话中输入 `/cti-status`，确认技能与命令均已加载（或输入 `/cti-expert` 直接加载技能）

<details>
<summary><b>系统要求</b></summary>
| 要求 | 版本 | 用途 |
|-------------|---------|---------|
| [Claude Code CLI](https://docs.anthropic.com/en/docs/claude-code/overview) | 最新版 | **推荐**的终端运行时 |
| [Claude Code 桌面版](https://claude.ai/download) | 最新版 | 图形界面运行时（macOS/Windows） |
| Node.js | ^22.23.4、^24.22.1 或 26.12.1+ | Claude Code CLI（22+）、REA 7.2.0、Camofox（22+）、Pele、Archify —— 缺失或过旧时安装脚本从 nodejs.org 安装最新 LTS（校验 checksum） |
| [uv](https://docs.astral.sh/uv/) | 最新版 | **推荐** —— 由安装脚本自动引导；管理 Python、venv、包与 CLI 工具 |
| Python | skill venv 需 3.12+ | 最新 numpy / networkx 需要 3.12+；系统 Python 较旧时（如 Ubuntu 22.04 的 3.10）安装脚本用 uv 装 CPython 3.14。已有的旧 venv 绝不删除：在旁边构建并验证新 venv，迁移其他 skill 安装的包，原 venv 保留为带时间戳的备份并打印恢复命令（`--keep-venv` / `CTI_KEEP_VENV=1` 可跳过）。仅用标准库的引擎层仍可在 3.10+ 运行 |
| Go | 1.21+（仅 `--go` / `--all`） | 缺失时从 go.dev 安装（校验 checksum）；`GOTOOLCHAIN=auto` 拉取工具所需的新版工具链 |
| pandoc | 3.0+ | PDF/DOCX 报告；发行版自带版本过旧时安装上游版本（Ubuntu 22.04 自带 2.9） |
| pip 包 | 见 `requirements.txt` | 图表、示意图、样式 |
| git | 任意版本 | 下载和更新 CTI Expert；缺少时安装程序会自动安装 |

</details>

## 快速入门

> [!TIP]
> **新手，或在一台全新 VPS 上？** 下面几步带你从一台空机器到一个完成的案件。安装大约需要 15 分钟。核心功能无需 API 密钥。

```bash
# 1 — 安装全部内容（macOS、Linux、WSL），然后重启编码代理
curl -fsSL https://raw.githubusercontent.com/7onez/cti-expert/main/get.sh | bash
#     （Windows PowerShell：irm https://raw.githubusercontent.com/7onez/cti-expert/main/get.ps1 | iex）
# 2 — 调查任何东西（无密钥，运行至闭合）。Codex 中命令是 $cti。
/cti example.com
# 3 — 可选：解锁反向枢轴 + 图像视觉
/apikeys set shodan <KEY>     # 主机 / favicon 反查
/apikeys set gemini <KEY>     # 图像 OCR、招牌/地标识读、音视频转写
```

Windows、`--all` 及其他代理（Codex · ChatGPT · Cursor · Gemini · omp · pi …）的变体：见[安装](#安装)。

### 命令是怎么工作的 —— 请先读这段

**只需要记住一条命令：`/cti <目标>`。** 它会看你给了什么 —— 域名、IP、邮箱、用户名、电话、钱包、哈希或 APK —— 并自动运行相应的调查链。通常这就够了。

它之下还有 **9 条已注册命令**，Claude Code 以及 `register.sh` 接入的所有命令文件型代理（omp · pi · OpenCode · Gemini CLI · Qwen Code · Factory droid · Windsurf）在任意项目的冷启动提示符下都能识别，无需先加载技能。Cursor、Copilot CLI、Codex（`$cti`）与 ChatGPT 桌面应用（`@cti`）获得的是入口命令 `/cti` 本身：

| 命令 | 作用 |
|---------|--------------|
| **`/cti <target>`** | **入口** —— 按目标类型路由并运行整条链 |
| `/cti-recall <seed>` | *"这个我以前见过吗？"* —— 比对每一个既往案件。**务必先跑这条。** |
| `/cti-case <ID> <seeds>` | 完整的确定性流水线：采集 → 入库 → 聚类 → 研判 |
| `/cti-pivot <url\|ip>` | 从单个目标采集枢轴要素 |
| `/cti-cluster <domain>` | 扩展并关联一个已有案件 |
| `/cti-check <indicator>` | 误报控制 —— 是真实的同一运营者链接，还是共享噪声？ |
| `/cti-report <ID>` | 渲染关系图 + 一份精美的 PDF/DOCX |
| `/cti-status` | 健康检查 —— 后端、MCP 工具、API 额度余额 |
| `/cti-proxy [op]` | 为**所有**出站调用提供出口代理 / 轮换池 |

本页上**其余每一条**命令（`/case`、`/webpivot`、`/report`、`/sweep`…）都是**约定命令**：技能加载之后可用的简写 —— 通过 `/cti`，或直接输入 `/cti-expert` 打开技能。在冷启动提示符下，请使用上面的已注册命令，或者干脆用自然语言描述你的目标 —— 效果完全相同。

### 最初 60 秒 —— 开启全部能力

在第一个真实案件之前，先在 Claude Code 里各跑一次这些命令，避免在无密钥/降级状态下悄悄运行：

```bash
/cti-expert      # 先加载技能 —— 下面四条是约定命令
/onboard         # 交互式首次运行引导
/capabilities    # 当前缺失哪些证据类别 + 可替代的免费路径；REA 过期或缺失时给出 npm 与 REA_BIN 修复命令
/backend         # 确认 Tier-1 类型化 MCP（117 个工具）在跑，而非 Tier-3 无状态
/apikeys status  # 无密钥也能跑；添加免费/付费密钥以解锁反向枢轴
```

### 1 &mdash; 调查任何东西

```bash
/cti example.com          # 域名  → 完整流水线
/cti user@domain.com      # 邮箱  → 泄露 + 基础设施 + 跨平台
/cti @username            # 账号  → 3000+ 平台枚举，然后枢轴
/cti 185.1.1.1            # IP    → ASN、同居主机、开放端口、被动 DNS
/cti ./trader.apk         # 文件  → 静态 IOC，与 Web 基础设施聚类
```

> `/cti` 会为目标挑选合适的技术，然后把枢轴图**扩展至闭合 —— 无需批准提示**。加 `--deep` 触发并行子代理扇出，加 `--quick` 只跑单轮，加 `--passive` 应对敌意目标（不做任何直接接触）。默认输出：基础包（Markdown + JSON + CSV + IOC 包）外加你所选的展示用报告（PDF、DOCX、HTML 或全部）。

### 2 &mdash; 端到端跑完一个案件

```bash
/cti-recall example.com               # 永远第一步——这个种子我们见过吗？
/cti-case CASE-0001 example.com       # 对一个或多个种子运行完整流水线
/cti-cluster CASE-0001                # 扩展：同伙、共享指标、TLS 重叠
/cti-report CASE-0001                 # 交付：关系图 + house 报告（PDF/DOCX）
```

### 3 &mdash; 引导式流程

> 下面这些命令是**约定命令** —— 技能加载之后再输入。

```bash
/flow person           # 人员调查流程
/flow domain           # 域名侦察流程
/flow image            # 图像验证流程
```

### 4 &mdash; 定向侦察

```bash
/sweep @username                    # 对账号做多向量侦察
/query example.com                  # 12-15 条高级搜索查询
/username johndoe                   # 平台枚举（3000+）
/email-deep user@domain.com         # 深度邮箱调查
/subdomain example.com              # 证书透明度 + 暴力枚举
/github-osint github.com/org/repo   # GitHub 资料、仓库、代码、提交、分叉
/filmot subtitles '"@handle"'       # 字幕里说出它的 YouTube 视频（需密钥）
/threat-check 185.1.1.1             # IP/域名/URL 威胁情报（有密钥时含 Spamhaus 黑名单）
/scam-check suspicious-site.xyz     # 钓鱼／诈骗域名核查
/breach-deep user@domain.com        # 多源泄露查询
```

### 5 &mdash; 分析与研判

```bash
/exposure domain.com                # 综合风险评分（0-100）
/threat-model                       # 基于发现构建威胁模型
/validate                           # 验证全部发现
/coverage                           # 检查调查完整度
```

### 6 &mdash; 报告

```bash
/report                             # 技术 INTSUM 报告
/report brief                       # 高管摘要
/brief                              # 通俗语言摘要
/workspace save                     # 保存案件工作区状态（稍后恢复）
```

### 7 &mdash; 完整流水线与完整 harness（最深模式）

`/cti` 是日常入口。若要一个**带版本、持久化、跑到收敛并跨既往案件关联**的案件，请使用深度层。先运行 `/backend` —— 它报告层级（Tier-1 类型化 MCP `intel-harness` = 117 个工具 → Tier-2 CLI → Tier-3 无状态）；随附安装器已经预置好（`SELF`，仓库内，无需外部设置）。

> **`/case` 本身就会持久化一个带版本的案件 —— 持久化这一步没有任何额外出网。** 当 `/backend` 在线（Tier 1/2）时，一次 `/case` 运行会**复用它刚刚采集到的枢轴**（**不会**重新抓取）：把它们写入 `$SKILL_DIR/intel_engine/cases/<CASE-ID>/raw/`，并以复用模式运行确定性流水线 —— `intel.py pipeline open <CASE-ID> <seeds> --no-collect` —— 跳过实时抓取，在这份原始数据上跑完整条链（入库 → recall → 风险 → 聚类 → `case_graph.json` → ICD-203 `assessment.md`）。完整的带版本案件落在 `$SKILL_DIR/intel_engine/cases/<CASE-ID>/`（**不是你的当前目录**），并与每一个既往案件做关联。**如果案件尚未收敛**（`intel.py convergence <ID>` 报告的状态 ≠ `converged`，或 `/frontier` 仍列出未结线索）**且**姿态为主动，`/case` 随后会**自动升级到 `/harness` 深化循环** —— 免密钥优先（使用 CLI 自身的模型），对敌对基础设施的出网**硬性设闸**（harness 的 `audit.py` 在 `hostile=True` 时拒绝出站采集），用 `--no-harness` 关闭。不带 `--no-collect` 的普通 `/pipeline open` 与 `/cti-case` 仍会**采集** —— 它们直接重新抓取每个种子 —— 因此只应在设置好出网姿态（`/scope`、`/cti-proxy`，或对敌对基础设施用 `--passive`）之后，为一个此前从未采集过的**全新**案件手动运行。Tier 3 / 没有主机种子 → `/case` 静默跳过这次交接。

```bash
/cti-expert                           # 先加载技能（下面是约定命令）
/backend                              # 确认深度层在线（Tier-1 = 117 个 MCP 工具）

# A — 完整确定性流水线（无需 LLM 密钥，可复现，持久化到 cases/<ID>/）
printf "example.com\nsibling.com\n" > seeds.txt
/pipeline open CASE-0001 seeds.txt    # 采集 → 入库 → recall → 风险 → 聚类 → ICD-203 研判
                                      #   + 源站 MO-neighbour 枢轴 · 测量套餐权益 · IntelX 自动触发
                                      #   --free-only：不消耗计费额度 · --whois-history purchase：注册人纪元
/clusters CASE-0001                   # 以同一运营者聚类为单位判断，附全库普遍度
/frontier CASE-0001                   # 未解决的缺口：已发现的免费下一批种子 + 被推迟的计费线索

# B — 完整 HARNESS（智能体驱动；案件未收敛时也会在 /case 内自动升级）
/harness open CASE-0001 example.com sibling.com
/harness continue CASE-0001 --depth 4 # 采集→关联→研判，跨案件，直到 frontier 耗尽
/harness status CASE-0001             # status 无需密钥
/loop CASE-0001                       # 或：采集↔研判反复直到收敛

/cti-report CASE-0001                 # 交付：关系图 + house 报告（从案件目录拼装的编辑级 PDF/DOCX）
```

> **流水线 vs harness：** `/pipeline` 是确定性的基础链（无需 LLM 密钥，逐字节可复现）。`/harness` 是**智能体驱动**、跨案件推理至收敛的整案编排（最深模式），并会在确定性流水线**未收敛**且姿态为主动时**在 `/case` 内自动升级**（用 `--no-harness` 关闭）。**免密钥优先：** 在 Claude Code 交互式运行时，它使用 CLI 自身的模型、走你的订阅（无需单独的 LLM 密钥）；仅无人值守的 SDK `continue` 才需要 `HARNESS_BACKEND=local`（Ollama/vLLM/LM Studio，免密钥）或一个 API 密钥。两者都持久化在 `cases/<ID>/` 下；已注册的冷启动别名 `/cti-case <ID> <seeds>` 运行确定性流水线。

## 最佳实践

让调查保持快速、低成本且正确的一些习惯 —— 大部分由技能自身强制执行，
但了解它们会有帮助。

**跑一个案件**
- **从 `/cti <目标>` 开始。** 它是唯一入口，会按目标类型路由
  （域名、IP、邮箱、用户名、电话、钱包、哈希、APK）。不要手动调用采集器。
- **先回忆，再采集。** `/cti-recall <seed>`（或 `/cti` 的第 0 步）是整个工具箱里
  最便宜的一次调用 —— 它告诉你某个种子是否已经被归因，从而省下额度，也避免
  与既往研判自相矛盾。
- **对任何敌意目标用 `--passive`。** 出网门控会拒绝直接抓取敌意基础设施；被动模式基于
  Wayback/urlscan 的存档工作，你的 IP 永远不会接触它。
- **聚类前先筛查指标。** `/cti-check <indicator>`（误报控制）——
  错误的合并会指认无辜者，错误的拆分会丢掉整个案件。
- **`--deep` 在 3 个以上活跃种子时才划算**（并行子代理扇出）；单个种子则直接
  内联运行。
- **行为异常时用 `/cti-status`** —— 后端层级、MCP 工具与 API 余额，一次
  全部看清。

**成本与密钥**
- **两本独立的账：** 模型推理（`/cost`）与第三方 API 额度（`api_usage`）——
  永远不是同一个数字。
- **默认无密钥；`/apikeys` 用于升级。** 密钥能丰富枢轴（Shodan/Censys/FOFA/…），但
  没有任何功能强制要求它们。

**如果你在开发这个技能**
- 每个克隆运行一次 `bash scripts/install-hooks.sh` —— 把泄露检查挂成 pre-commit 钩子。
- 推送前运行 `bash scripts/audit.sh` —— 漂移／泄露／测试门禁（每个 PR 的 CI 也会跑）。
- 分类逻辑的改动必须**连同**它的测试一起提交（RULE 5）。

## 功能特性

<table>
<tr>
<td width="33%" valign="top">

### 身份与人员

- 人员查询 —— 50+ 数据点
- 电话 —— 运营商、声誉、关联关系
- 邮箱 —— 账号、泄露、基础设施
- 用户名 —— 3000+ 平台枚举
- GitHub 开发者足迹 —— 资料、组织、仓库、提交、分叉
- YouTube 字幕、标题与频道历史搜索（Filmot）
- 在九个社交平台搜索帖子，优先使用免费来源
- Discord 账号、邀请与服务器，以及 ID 的泄露情况（`/discord`）
- 页面加载时调用的后端服务器（`/api-map`）
- 身份主张阶梯 L1 字符串 &rarr; L4 具名身份；用户名稀有度限制用户名枢轴

</td>
<td width="33%" valign="top">

### 域名与基础设施

- 通过 CT 日志做子域枚举
- CMS、CDN、分析工具指纹识别
- DNS 取证与 WHOIS 深度／反向查询
- 流量分析与受众画像
- ICP 备案 &rarr; 在华主体 + 兄弟域名枢轴
- IBAN／银行账号校验与归因
- 被动边界／VPN 设备扫描 &rarr; KEV 匹配 + 补丁滞后
- 通过 HTTPS 查询 Spamhaus 黑名单 —— 当前是否列入 ZEN、AUTHBL、DBL、ZRD
- 基于 SPF/MX/NS/TXT/CNAME／证书证据的供应商图谱

</td>
<td width="33%" valign="top">

### 分析与验证

- 人脸检索（FaceCheck.id）与反向图搜（TinEye）
- 图像取证（FotoForensics、Forensically）
- AI 照片地理定位（picarta.ai、GeoSpy）
- 文档／邮件元数据取证
- Google Docs 身份提取
- 100+ 粘贴站与泄露库
- 带概率区间的可能性判断、5W1H 覆盖度、ACH
- 按领域的组织风险（十个由分析师评分的领域）
- 证据保管链——封存采集、保管日志、完整性抽检
- 以研究为基础的规程与评估卫生
- Actor Threat Score 与 Severity Tier Matrix（P1–P4）
- 新兴威胁响应流程
- 运营者作息节奏（仅作线索）与 67 条链接式狩猎查询
- REA 7.2.0——REA 返回完整结果（`--detail complete`），不在 REA 缓存中留下任何内容
- Yamato 狩猎移交——389 个 ATT&CK 技术 &rarr; Hayabusa/Suzaku 规则 + Senrigan 狩猎（只链接）

</td>
</tr>
<tr>
<td width="33%" valign="top">

### WiFi、地理与交通

- 通过 Wigle.net 查询 SSID/BSSID
- W3W、Plus Codes、MGRS、街景
- 航空器追踪（ADS-B Exchange、Flightradar24）
- 船舶追踪（Marine Traffic、VesselFinder）
- 车辆 VIN 查询与车牌识别

</td>
<td width="33%" valign="top">

### 安全审计

- 云审计（AWS/GCP/Azure）
- OWASP Top 10 源码审计
- CVE 与供应链漏洞检查
- LLM／代理／MCP 提示注入审计
- Windows 日志基线——按遥测需求给出审核设置与日志大小

</td>
<td width="33%" valign="top">

### 报告与导出

- INTSUM、高管简报、通俗语言版
- 带图表、示意图、时间线的 DOCX
- 保存／加载案件工作区
- 法务、记者、HR、威胁分析师格式
- 面向对外分享的可逆 PII 脱敏
- 关系卡片图——人员、威胁态势、供应商
- 关键发现、合作方暴露、威胁事件、"已检查——无发现"
- 符合 STIX 2.1 的 IOC 包，TLP 2.0 标记
- 行为体威胁画像报告——归因附可能性、置信度与异议
- 行为体画像的每项遥测优先级打印 "Windows audit setting"

</td>
</tr>
</table>

## AEAD 案件生命周期

每一次调查都经历四个自动化阶段：

```
                         ╭──────────────────────────────────────╮
                         │          AEAD 案件生命周期           │
                         ╰──────────────────────────────────────╯

   ┌─── ACQUIRE 获取 ───────────────────────────────────────────────────┐
   │  通过 /sweep、/query、/username、/phone 等采集原始数据             │
   │  数据库检索、枚举、采集缺口记录                                    │
   └────────────────────────────────┬───────────────────────────────────┘
                                    ▼
   ┌─── ENRICH 富化 ────────────────────────────────────────────────────┐
   │  通过 /branch、/crossref、/link-subjects、/signatures 扩展线索     │
   │  共享标识符检测、关系测绘                                          │
   └────────────────────────────────┬───────────────────────────────────┘
                                    ▼
   ┌─── ASSESS 研判 ────────────────────────────────────────────────────┐
   │  通过 /exposure、/threat-model、/validate、/coverage 评分与验证    │
   │  风险评分、完整性检查、证据链                                      │
   └────────────────────────────────┬───────────────────────────────────┘
                                    ▼
   ┌─── DELIVER 交付 ───────────────────────────────────────────────────┐
   │  通过 /report、/brief、/render、/workspace save 打包输出           │
   │  自动保存 .md、.html、.json、.csv + IOC 集合                       │
   └────────────────────────────────────────────────────────────────────┘
```

> 任何时候运行 `/progress` 都能看到当前阶段与待办任务。

### 工作流程图

**端到端工具与技能流** —— 一次 `/cti` 调用即跨越两层依次完成回忆（recall）、接案、可选的 Quarry 复用、采集、跨类型富化循环（默认自动批准计费枢轴；`--review` 改为逐轮批准）、研判与交付：第 1 层的 9 条已注册命令与 60 项技术，以及运行在内置 `intel_engine` 之上的 117 个 harness `@tool`（后端可为 claude、codex、omp 或任何兼容 OpenAI 的后端）：

<div align="center">
<img src="../assets/workflow-skills.svg" alt="cti-expert 端到端工具与技能流 —— 跨双层时序图" width="900">
</div>

**完整 `/cti` · `/case` 流水线（AEAD）** —— 一个递归的 Acquire → Enrich → Assess → Deliver 循环：每个采集器都记录逐层结果（失败的层可重跑，绝不记为"空"），命中不超过 25 条的免费枢轴自动运行，计费或超量的枢轴经由 `proposal.json`——默认 AUTO 模式下自动批准，`--review` 下等待批准——只有与所有者关联的结果才会成为新种子：

<div align="center">
<img src="../assets/workflow-case.svg" alt="cti-expert /case 流水线（AEAD）" width="820">
</div>

**`/webpivot` + 关联 + 付费 API 密钥流程** —— 无密钥基线始终运行，外加使用免费密钥的 ChongLuaDao、Validin 与 Webamon；计费引擎只有在设置了对应密钥且 `--free-only` / `no_spend` 关闭时才会加入；用量阈值只告警、绝不拦截，因此厂商返回的 HTTP 402/429 是唯一的限制：

<div align="center">
<img src="../assets/workflow-apikeys.svg" alt="cti-expert /webpivot + 关联 + API 密钥工作流" width="820">
</div>

<sub>来源：<a href="../workflow-skills.puml"><code>workflow-skills.puml</code></a> · <a href="../workflow-case.puml"><code>workflow-case.puml</code></a> · <a href="../workflow-apikeys.puml"><code>workflow-apikeys.puml</code></a> —— 由 <a href="https://plantuml.com">PlantUML</a> 渲染为 <b>SVG</b> 存放于 <a href="../assets/"><code>assets/</code></a>（矢量图，任意缩放都清晰，且无需 Git-LFS）。修改源文件后重新渲染：</sub>

```bash
plantuml -tsvg -o assets workflow-case.puml workflow-apikeys.puml workflow-skills.puml
# 需要用于幻灯片的位图时追加 -tpng
```

<sub>参见 <a href="../handbook/api-keys.md">API 密钥与 webpivot 指南</a>。</sub>

## 命令参考

> 下面的表格都是**约定命令** —— 技能加载之后（通过 `/cti` 或 `/cti-expert`）可用的完整技术词汇表。那 9 条已注册的入口命令（`/cti`、`/cti-recall`、`/cti-case`…）在上面的 [快速入门](#快速入门) 中。权威参考请见 **[SKILL.md](../SKILL.md)**。

<details>
<summary><b>Acquire 采集</b> —— 数据收集类命令</summary>
| 命令 | 用途 |
|---------|---------|
| `/case [target]` | 完整流水线 —— 所有适用的技术（**`/cti` 的别名**；建议用 `/cti`） |
| `/sweep [target]` | 多向量侦察（个人／域名／组织／用户名／邮箱／IP） |
| `/query [subject]` | 12-15 条高级搜索运算符查询 |
| `/username [handle]` | 3000+ 平台枚举 |
| `/phone [number]` | 运营商查询、声誉、关联关系 |
| `/email-deep [email]` | 账号、泄露、基础设施 |
| `/subdomain [domain]` | CT 日志 + 被动枚举 |
| `/github-osint [target]` | GitHub 用户／组织／仓库资料、代码、提交、分叉 |
| `/filmot [mode] [query]` | Filmot —— YouTube 字幕／自动字幕、标题（含不公开视频）、频道查询与改名历史（需密钥；只是提及，绝不归因） |
| `/social-search [text]` | 含有某个账号、钱包、域名或电话的公开社交帖子；先用免费来源，必要时才用付费来源（只是提及，绝不归因） |
| `/discord [id\|invite\|name\|text]` | Discord 账号、邀请或服务器；先用免费来源，有密钥时加上 CordCat 与 DisDog（只是线索，绝不归因） |
| `/api-map [url]` | 页面加载时调用的后端服务器与路径（只打开一次页面，不点击、不重放任何请求） |
| `/cld [target]` ⭐ | ChongLuaDao 第一方高级——URL／AI／IoC／泄露／CVE 裁定；客户端只连 CLD，由 CLD 在服务器侧抓取（需密钥） |
| `/threat-check [target]` | IP／域名／URL／哈希威胁情报 —— 无密钥来源；有密钥时查询 Spamhaus 黑名单（ZEN/AUTHBL/DBL/ZRD）；Spamhaus Intelligence API 作后备 |
| `/free-feeds [target]` | 只查本地保存的 OpenPhish（默认关闭，需 `CTI_OPENPHISH_OPT_IN=1`）与 Feodo Tracker——不查其他信誉来源 |
| `/breach-deep [email]` | 多源泄露查询 |
| `/breach-names [email]` | 来自 XposedOrNot 的泄露事件名称与日期，无需密钥（会把地址发给第三方，因此仅在你要求时运行） |
| `/tor-history [ip]` | 该 IP 在某日是否为 Tor 中继（是／否／未知） |
| `/traffic [domain]` | Tranco 流行度排名，加 `--netapi` 可再查 NetAPI Top 1M |

</details>

<details>
<summary><b>Enrich 富化</b> —— 横向扩展类命令</summary>
| 命令 | 用途 |
|---------|---------|
| `/branch [data]` | 横向扩展（邮箱&rarr;用户名、用户名&rarr;邮箱等） |
| `/crossref` | 跨主体的共享标识符检测 |
| `/link-subjects [A] [B]` | 定义主体之间的关联 |
| `/show-connections` | 展示已记录的关联 |
| `/graph` | 完整的 ASCII 主体关系图 |

</details>

<details>
<summary><b>Assess 研判</b> —— 评分与验证类命令</summary>
| 命令 | 用途 |
|---------|---------|
| `/exposure [target]` | 综合风险评分（0-100） |
| `/threat-model` | 基于发现构建威胁模型 |
| `/validate` | 验证发现的证据链 |
| `/coverage` | 检查调查完整度 |
| `/c2pa [file]` | 在本地读取图片或视频的 Content Credentials（没有并不能证明什么） |
| `/egress-report [case]` | 案件暴露了你的哪些信息：代理或直连、DNS、主机与评级 |
| `/opsec` | 当前案件的 OPSEC 检查清单 |

</details>

<details>
<summary><b>Deliver 交付</b> —— 报告生成类命令</summary>
| 命令 | 用途 |
|---------|---------|
| `/report` | 技术 INTSUM 报告 |
| `/report brief` | 高管摘要 |
| `/brief` | 通俗语言摘要 |
| `/workspace save` | 持久化案件工作区状态（稍后恢复） |

</details>

<details>
<summary><b>Web 基础设施枢轴与关联</b> —— 基础设施与同一运营者分析</summary>
| 命令 | 用途 |
|---------|---------|
| `/webpivot [url]` | 提取 favicon／追踪码／钱包／SaaS 运营者要素 &rarr; 排序后的枢轴查询（Shodan/FOFA/urlscan）。参数：`--rank`、`--cert`、`--graph`、`--history`、`--whois` |
| `/rank-relations` | 跨页面为同一运营者关系评分并排序（加权信号、噪声过滤、聚类） |
| `/cert-pivot [domain]` | 找出使用同一 TLS 证书的其他主机 + SAN 兄弟域名（无需密钥；有密钥则用 Shodan/Censys） |
| `/pivot-suggest` | 从发现中排序"接下来该枢轴什么"（leet／变体／时间／域名簇，**CJK 拼音 + 繁体 + 公司名词干**） |
| `/crypto-balance [addr]` | 钱包的链上余额 + 全生命周期流水，按现价计值 |
| `/iban [value]` | 校验并拆解一个银行账号（mod-97、BBAN 拆分、银行代码、钱骡信号） |
| `/email-hygiene [email]` | 为邮箱域名打 0-100 分 + A-F 等级（一次性／MX／免费／角色地址） |
| `/sensitive-paths [list]` | 对 Wayback／URL 列表分类，找出暴露路径（.git/.env/备份/配置） |
| `/appliance-scan [domain\|ip]` | 被动边界／VPN 设备指纹 &rarr; CISA KEV 匹配 + 已核实公告后的补丁滞后；从不接触目标。仅在分析师确认版本时判 **CRITICAL**，否则为 TENTATIVE |
| `/suppliers <CASE> --subject <apex>` | 根据已存储原始数据（TXT 令牌、SPF、MX、NS、CNAME 链、证书签发者、文档元数据）绘制对象的供应商图谱 &rarr; `cases/<id>/suppliers.json`；是对象的关系，绝不是运营者关联 |

</details>

<details>
<summary><b>中国／华语圈侦察</b> —— ICP 备案、中国注册机构、CN 索引</summary>
| 命令 | 用途 |
|---------|---------|
| `/icp [domain\|serial]` | ICP 备案 &rarr; 注册的在华主体 + 备案号；用**备案序列号**反查同一备案下的兄弟域名 |
| `/cn-corp [name\|USCC]` | GSXT &rarr; 天眼查／企查查／爱企查 &rarr; 信用中国 链条：高管、股东、子公司、UBO、吊销状态标记 |
| `/dork-sweep [t] --baidu` | Baidu 层 —— 第 1&ndash;4 层（Google/Bing/DDG）几乎不收录中国境内托管的内容 |
| `/pivot-suggest --cjk` | 拼音、简&harr;繁与公司名词干变体 |

需要中国大陆出网的注册机构（天眼查／企查查／爱企查）会被记为**采集缺口**，绝不作为阻断项。

</details>

<details>
<summary><b>报告卫生</b></summary>
| 命令 | 用途 |
|---------|---------|
| `/redact [file]` | 可分享的报告变体 —— 稳定的 `[EMAIL_1]` 占位符 + 可逆 JSON 映射（`.md`/`.json`/`.csv`）。按需启用；基础数据包保持未脱敏 |
| `/hash-id [hash]` | 在查询前先识别哈希的算法 —— 文件哈希还是凭据材料 |

</details>

<details>
<summary><b>深度流水线与知识库</b> —— 内置（vendored <code>intel_engine</code>）</summary>
内置于技能的 `intel_engine/` 之下（`intel_engine/harness/`、`tools/`、`knowledge/`、`cases/`）。`/backend` 解析为 SELF —— 无需配置。深度层依赖只需安装一次：`uv venv && uv pip install -r requirements.txt`。参见 [connectors/intel-backend.md](../connectors/intel-backend.md)。

| 命令 | 用途 |
|---------|---------|
| `/backend` | 检测后端并报告层级 —— 第 1 层（typed MCP）→ 第 2 层（CLI）→ 第 3 层（无状态）。`/backend check` 展示完整的解析轨迹 |
| `/kb [query]` | 查询共享知识库 —— 统计、实体／簇／共享指标查找、已确认运营者账本 |
| `/recall [seed]` | *"这个我以前见过吗？"* —— 在采集前把种子比对每一个既往案件 |
| `/risk [case]` | 为案件中的主机评分：新注册域／防弹托管／资金链路等红旗 |
| `/reverse-whois [email\|name]` | 对注册人做反向 WHOIS → 只保留高价值枢轴（过滤隐私代理与批量注册） |
| `/cert-overlap [d1 d2 …]` | 跨域名的、知识库感知的 TLS/SAN 同一运营者判定 |
| `/reference [check\|add\|list]` | 误报控制账本 —— BENIGN 与 SIGNAL 指纹 |
| `/harness [open\|continue\|status]` | 智能体驱动的全案件编排 —— 持久、带版本、跨案件直至收敛；**在 `/case` 内自动升级**（免密钥优先） |
| `/graph --render` | IntelGraph 出版级案件图渲染 → PNG/SVG |
| `/report pdf` | IntelReport 用 pandoc 渲染研判报告 → 精美 PDF/DOCX |
| `/binary [file\|url]` | 从诈骗 APK/exe 提取静态 IOC（签名证书、包名、C2 主机、钱包）→ 与 Web 基础设施聚类 |

所有后端命令在第 2 层通过 `scripts/backend/intel.py` 调度（第 1 层则走 typed MCP 工具）；不可用时 → 降级为一条提示。

</details>

## 技能层级

输出的信息密度与自动化程度会随你的熟练度自动调整。**随时切换层级 —— 输出会立即改变：** `/novice` 进入新手层级，`/novice off` 给你专家层级，中间的熟练者是默认层级。

<table>
<tr>
<th width="33%">新手</th>
<th width="33%">熟练者</th>
<th width="33%">专家</th>
</tr>
<tr>
<td valign="top">

低术语模式、分步引导，以及尽职调查、背景核查、安全审查的预置模板。

**切换：** `/novice`

**试试：** `/flow person`、`/flow domain`、`/template list`

</td>
<td valign="top">

高级搜索运算符、手动枢轴扩展、自定义威胁建模、带讲解的引导式流程。

**切换：** 默认层级 —— 无需命令

**试试：** `/query [target]`、`/branch [data]`、`/crossref`、`/threat-model`

</td>
<td valign="top">

原始技术直调、自定义证据权重、CONTESTED 发现的裁定、直接数据库查询。

**切换：** `/novice off`

**试试：** `/username [handle]`、`/email-deep [email]`、`/secrets [target]`、`/threat-check [target]`

</td>
</tr>
</table>

## 技术目录

<details>
<summary><b>60 种技术</b> —— 点击展开完整目录</summary>
| 技术 | 覆盖范围 | 是否需要 API 密钥？ |
|-----------|----------|-------------------|
| `fx-metadata-parsing.md` | EXIF、邮件头、文档取证 | 否 |
| `fx-image-verification.md` | 图像真实性、来源溯源、反向检索 | 否 |
| `media-vision-analysis.md` | 图像 / 文档 / 音视频证据的内容——OCR、logo、地标、人脸、转写 → 新种子 | 可选（视觉 + 转写需通过 `multix` 使用 Gemini 密钥） |
| `fx-breach-discovery.md` | 泄露库 + 粘贴站枚举 | 可选（HIBP 批量、DeHashed 付费） |
| `fx-http-fingerprint.md` | HTTP 签名分析、服务器指纹识别 | 否 |
| `fx-leak-monitoring.md` | 泄露与失窃数据监控自动化 | 混合（IntelligenceX/Shodan 付费） |
| `fx-dns-cert-history.md` | 历史 DNS + SSL/TLS 证书时间线 | 否 |
| `fx-document-forensics.md` | PDF/Office 作者、生成链、隐藏内容 | 否 |
| `fx-network-mapping.md` | 网络拓扑、实体图构建 | 否 |
| `username-osint.md` | 3000+ 平台枚举 | 否 |
| `phone-osint.md` | 运营商查询、VoIP、FreeCNAM、WhoCalld | 否 |
| `email-osint.md` | 深度邮箱调查、泄露历史 | 否 |
| `people-records-global.md` | 按地区使用公开的民事、法院、选民与企业记录，佐证某一身份主张；登记簿技巧（用案卷编号推断年代、拒绝访问的登记簿、阴性检查即结果）；越南：判决书、身份证号结构、税务登记 | 大多不需要（部分登记簿需要免费账户或按条收费） |
| `threat-intel.md` | GreyNoise、AbuseIPDB、OTX、VirusTotal、CIRCL CVE、NVD | 可选（VT/URLScan 免费密钥） |
| `web-traffic-analysis.md` | SimilarWeb、Semrush 估算 | 否 |
| `domain-advanced.md` | CT 日志、Amass、Subfinder、被动枚举 | 否 |
| `social-media-platforms.md` | Twitter/X、Discord、Strava、BlueSky、ShareTrace、Reddit、Instagram、TikTok、Telegram | 部分（CordCat、DisDog 需要密钥） |
| `image-forensics-and-face-search.md` | FaceCheck.id、TinEye、FotoForensics、Forensically、picarta.ai、GeoSpy、Pic2Map | 否 |
| `blockchain-investigation.md` | Blockchair、Etherscan、WalletExplorer、OXT.me、Chainabuse、Breadcrumbs | 可选（批量查询需 Etherscan API） |
| `drainer-investigation.md` | 钱包盗取（drainer）页面 —— Web3 页面特征 → 疑似 drainer 模式 → 工具包级线索，绝不点名运营者 | 否 |
| `fiat-payment-osint.md` | IBAN mod-97 + BBAN 拆解、BIC、VietQR/NAPAS BIN、卡 BIN、账号复用枢轴 | 否 |
| `china-recon.md` | ICP 备案、GSXT/信用中国/天眼查/企查查/爱企查、USCC、Quake/ZoomEye/FOFA、Baidu dork、CJK 变体 | 部分（CN 索引需免费密钥；聚合站需中国大陆出网） |
| `transport-tracking.md` | ADS-B Exchange、Flightradar24、Marine Traffic、VesselFinder、VIN 解码 | 否 |
| `darknet-investigation.md` | Ahmia.fi、onionsearch、DarknetLive、ransomwatch | 否 |
| `advanced-geolocation-techniques.md` | W3W、Plus Codes、MGRS、Overpass Turbo | 否 |
| `wifi-ssid-osint.md` | Wigle.net SSID/BSSID 地理定位 | 免费账号（Wigle API） |
| `web-dns-forensics.md` | 区域传送、GitHub、Telegram、WHOIS | 可选（WHOIS API） |
| `scam-check.md` | 钓鱼／诈骗域名核验 | 否 |
| `ioc-export.md` | IOC 导出（STIX 2.1、扁平列表） | 否 |
| `cloud-audit.md` | AWS/GCP/Azure 的 IAM、网络、计算审计 | 否 |
| `dependency-audit.md` | CVE、供应链、CI/CD 安全 | 否 |
| `disk-forensics.md` | Sleuth Kit、文件雕复、痕迹恢复 | 否 |
| `incident-triage.md` | NIST 800-61、遏制、IOC 提取 | 否 |
| `owasp-audit.md` | OWASP Top 10 源码审计 | 否 |
| `prompt-injection-audit.md` | LLM／代理／MCP 安全评估 | 否 |
| `fx-visitor-intelligence.md` | 访客统计、技术栈、地理分析 | 否 |
| `fx-social-topology.md` | 社交图谱构建与分析 | 否 |
| `fx-geolocation.md` | GPS、W3W、Plus Codes、MGRS、街景 | 否 |
| `secret-scanning.md` | 代码中的凭据／密钥检测 | 可选（GitDorker 需 GitHub token） |
| `github-osint.md` | GitHub 资料、组织、仓库、代码、提交、分叉与协作关系侦察 | 可选（GitHub token 提升 API 限额） |
| `fx-email-header-analysis.md` | 邮件头分析、SPF/DKIM | 否 |
| `fx-edge-appliance-recon.md` | 边界／VPN 设备指纹 → CISA KEV/CVE 目录 + 端口风险矩阵 + 被动补丁滞后推断（扫描索引运行时长 → "自某日起未重启"，公布的构建版本 → 已核实公告后的滞后） | 否（Shodan/Censys 可选） |
| `fx-saas-identity-recon.md` | SaaS 租户（DNS-TXT）+ IdP 指纹 + API/GraphQL/规范发现 | 否 |
| `fx-supplier-exposure.md` | 基于已采集的 DNS/邮件/证书/文档证据绘制供应商图谱（`wp_suppliers.py` → `cases/<id>/suppliers.json`）+ 逐供应商第三方风险：公开泄露、供应商产品中的 KEV、供应商员工中的窃密木马感染。供应商是主体的一种关系，绝不是运营者关联 | 否 |
| `web-pivot.md` | Web 基础设施枢轴 —— favicon mmh3、追踪码／钱包／SaaS 运营者要素 → 排序后的枢轴 | 可选（付费密钥可升级层级） |
| `whois-universal.md` | 面向多 TLD 的通用 WHOIS 级联 —— gTLD/ccTLD（.vn/.th/.sg/.kr）、反向与历史查询 | 可选（反向／历史需 Whoxy/WhoisXML） |
| `web-collection.md` | 自适应网页采集 —— 静态抓取 → Camofox 渲染 → Cloudflare 升级 | 否 |
| `camofox-browser.md` | 交互式浏览器采集 —— Camofox CLI、无障碍树快照、截图证据 | 否 |
| `agentflow-enrichment.md` | 面向 3 个以上主体的并行 DAG 富化编排 | 否 |
| `microsoft-tenant-recon.md` | M365/Azure 租户侦察 —— 租户 ID、联合身份、MDI、SharePoint | 否 |
| `stealer-log-analysis.md` | 信息窃取日志分流 —— 家族识别、受害者与运营者画像、跨日志关联、IOC | 否 |
| `fx-dork-sweep.md` | 零认证 dork 扫描 —— Telegram 生态、文档托管站、文件类型族 | 否 |
| `fx-document-leak-hunt.md` | 覆盖 18 个平台的文档泄露搜寻，并做严重度分级 | 否 |
| `phishing-domain-survival.md` | 注册/DNS 策略 → 恶意注册 vs 被入侵 + 存活预期（eCrime 2026 "Built to Last?"） | 否 |
| `clickfix-clipboard-hijack.md` | ClickFix / PasteJacking 剪贴板劫持检测 + `-enc` 解码 → C2 IOC（eCrime 2026 "PasteJacked"） | 否 |
| `visibility-aware-html.md` | 隐藏凭据表单 / 跨源链接 / 屏外品牌文本（eCrime 2026 "Visibility-Aware HTML Analysis"） | 否 |
| `apk-permission-scope.md` | APK 权限范围评分 —— 设备端欺诈权限组合，能力≠罪证（eCrime 2026 "The 'Allow' Reflex"） | 否 |
| `kit-template-attribution.md` | 钓鱼套件/模板结构指纹 + 相似度；商品化模板匹配判为噪声（eCrime 2026 树状结构归因） | 否 |
| `renderer-confirmation.md` | ClickFix + 可见性的渲染器级确认（运行时剪贴板 / 计算隐藏 → 调和）；渲染器可选（eCrime 2026 PasteJacked + Visibility-Aware HTML） | 否 |
| `phishtrace-dynamic-features.md` | 运行时轨迹钓鱼刻画 → 判断 + 外传 IOC；被标记页面的稀薄轨迹 = cloaked（eCrime 2026 "PhishTrace"） | 否 |

</details>

## 报告格式

你从不需要专门索要输出。每一次 `/report`、`/brief` 与 `/case` 都会自动写出完整一套 —— 一个用于探索案件的交互式网页，外加供工具链与取证使用的机器可读文件。需要把报告分享到团队之外？加上 `--redact`，PII 就会被替换成稳定的占位符（之后还能还原）。

<table>
<tr>
<td width="50%" valign="top">

### 🌐 交互式 HTML 报告 —— *你真正会去读的那一份*

单个自包含文件 —— 不联网、不需服务器，任何浏览器都能打开。

- **概览** —— 摘要、案件的各项关联、事件的时间分布，以及按严重程度和置信度划分的发现
- **关系图** —— 可拖拽、可缩放，将光标移到某个实体上可点亮它的关联，点击可查看详情
- **拓扑与时间线** —— 基础设施图和每一个有日期的事件
- **指标** —— 每一个 IOC、联系方式、账号与钱包，可直接复制
- **导航** —— 搜索、深色和浅色主题、打印成 PDF

</td>
<td width="50%" valign="top">

### 📄 Markdown · JSON · CSV · IOC 包 —— *供工具链与取证使用*

同一个案件，换成其他工具能读的格式。

- **Markdown** —— 书面报告：INTSUM、高管简报、通俗语言版或法务版
- **JSON** —— 结构化案件数据，可喂给流水线与其他工具
- **CSV** —— 发现与指标，可直接导入表格或 SIEM
- **IOC 包** —— 全部选择子的 STIX 2.1、扁平列表、CSV 与 JSONL
- **Word (.docx) / PDF** —— 在提示时选择（选项 **a**/**b**/**d**），或用 `/report legal`；含封面、目录、图表

</td>
</tr>
</table>

**每一种报告变体都只是一条命令** —— 基础数据套件（`.md` · `.json` · `.csv` · IOC 包：`.stix.json`/`.txt`/`.csv`/`.jsonl`）在每次 `/report`、`/brief` 与 `/case` 时始终自动保存，随后会询问你要渲染哪种呈现报告：**(a) PDF · (b) DOCX · (c) HTML · (d) 全部**；当 HTML 在其中时，会再确认一次 Archify **Blueprint** 将嵌入的内容（`cti_archify.py --plan`），并在写入文件前让你选择 Auto / force / off（`--yolo`/引导自动模式跳过两次提示，默认 HTML 且 Blueprint 为 Auto）；下面的变体则用于指定某种具体格式或读者对象：

| 命令 | 格式 | 最适合 |
|---------|--------|----------|
| `/report html` · 选择 **c**/**d** | 交互式 HTML *（面向人的主交付物）* | 所有人 —— 从分析师到高管 |
| `/report` | 技术 INTSUM（Markdown） | 分析师、安全团队 |
| `/report brief` | 高管简报 | 决策者、管理层 |
| `/brief` | 通俗语言摘要 | 非技术相关方 |
| `/report legal` | 法务证据格式 *（默认全部：PDF + DOCX + HTML）* | 律师、合规团队 |
| `/report journalist` | 侧重信源引用 | 记者、媒体 |
| `/report json` · `/report csv` | JSON · CSV 导出 | 流水线、电子表格、SIEM |
| `/report ioc` | IOC／选择子包（STIX 2.1 · 扁平 · CSV） | SIEM / TIP 摄入、威胁情报共享 |
| `/report docx` · `/report pdf` · 选择 **a**/**b**/**d** | Word / PDF 文档 *（图表、封面、目录）* | 正式分享 |
| `/cti-report <ID>` | **House 报告**——从案件目录拼装的编辑级 PDF/DOCX *（图表、落地页截图、档案、附录 A–E）* | 精美的、出版级案件交付物 |

<sub>由 <code>scripts/build_report_data.py</code>（报告 JSON）· <code>scripts/generate-cti-html.py</code>（HTML）· <code>scripts/generate-cti-iocs.py</code>（IOC）· <code>scripts/generate-cti-docx-hybrid.py</code>（dashboard DOCX）· <code>intel_engine/tools/house_report.py</code> + <code>intel_engine/IntelReport</code>（house PDF/DOCX）生成</sub>

## 架构

<details>
<summary><b>项目结构</b> —— 点击展开</summary>
cti-expert 是**一个技能，两个层次** —— 一个广度*采集器*，加上一条内置、自包含的*深度流水线*。`STRUCTURE.md` 是权威的布局图。

```
cti-expert/
├── SKILL.md                    技能的唯一入口 —— 命令与技艺
├── README.md                   本文件  ·  README.vi.md · README.zh-CN.md
├── STRUCTURE.md                权威布局 + 防漂移规则
├── AGENTS.md                   跨代理运行时契约（所有支持 AGENTS.md 的编码代理）
├── CLAUDE.md                   贡献者规则（仅在构建本仓库时加载）
│
├── commands/                   9 条已注册斜杠命令 —— 冷启动即可用
│   ├── cti.md                  /cti —— 入口，按目标类型路由
│   ├── cti-recall.md · cti-case.md · cti-pivot.md · cti-cluster.md
│   └── cti-check.md · cti-report.md · cti-status.md · cti-proxy.md
│
│  ── LAYER 1 · 广度采集层 —— cti-expert 自有工具 ───────────────────
├── scripts/                    采集器、后端调度器、报告生成器
│   ├── backend/                backend.py（层级解析）· intel.py（T2 CLI 调度）
│   ├── webpivot/               pivot_extract · cert_pivot · wayback_* · rank_relations …
│   ├── osint/                  18 个优先无密钥的 CLI，支撑 SKILL.md 命令 —— hash_id · vuln_check · username_enum · phone_osint · github_osint · reputation_check · cn_recon · kb_crossref · case_drift …
│   ├── build_report_data.py    案件目录 → REPORT.json（确定性报告数据桥）
│   ├── generate-cti-html.py    交互式、离线、自包含的 HTML 报告
│   ├── generate-cti-iocs.py    IOC／选择子导出（STIX 2.1 · 扁平 · CSV · JSONL）
│   ├── generate-cti-docx-hybrid.py   Dashboard DOCX/PDF（图表、示意图、封面）
│   ├── iban_analyze.py · redact.py · stealer_log_parse.py · pivot_orchestrator.py
│   ├── register.sh · register_agents.py   为 Claude Code 及其他所有编码代理注册 /cti
│   ├── install.sh · install.ps1      一体化跨平台安装脚本
│   ├── autoupdate.py           到期时在后台更新技能及其工具（每日；CTI_AUTOUPDATE=0 关闭）
│   └── audit.sh · leakcheck.sh · install-hooks.sh   漂移 · 泄露 · 预提交门禁
│
├── techniques/                 60 种采集技术（OSINT 技艺本体）
├── handbook/                   枢轴要素、API 密钥、运营者查询、分析规范
├── engine/                     案件数据模型设计文档（schema、发现、枢轴逻辑）
├── analysis/ · validation/     模式与暴露面引擎 · QA + 覆盖度矩阵
├── experience/                 UX —— 技能层级、引导式流程、案件模板
├── workflows/ · guides/        专业场景指南 · 实战演练
├── connectors/                 intel-backend · Maltego · Notion · Obsidian 导出
│
│  ── LAYER 2 · 深度流水线 —— 内置、自包含 ─────────────────────────
└── intel_engine/               Collect → Correlate → Assess 流水线 + 知识库
    ├── harness/                流水线大脑 —— orchestrator.py · mcp_server.py · tools.py（117 个 @tool）
    ├── tools/                  intel.py（确定性流水线）· house_report*.py · case_state · kb/（KB + 关联）
    ├── WebPivot/               规范采集器 —— pivot_extract · wp_* 厂商客户端 · enrich_live
    ├── IntelGraph/             出版级案件图渲染（PNG/SVG）
    ├── IntelReport/            用 Pandoc 渲染拼装好的 house 报告 → PDF/DOCX
    ├── IntelAnalysis/          关联、归因、置信度校准
    ├── IntelShare/             MISP 导出 · 暂存 · 发布（两个独立决策）
    ├── Engage/                 登录探测 · 合成人设 · 带门控的会员区采集
    ├── BinaryPivot/            从诈骗 APK / exe 提取静态 IOC · ANY.RUN 查询 + 带门控的提交
    └── knowledge/ · cases/     本地运行时数据 —— 已 gitignore，绝不提交
```

</details>

## 专业工作流

| 工作流 | 适用人群 | 文件 |
|----------|----------|------|
| **记者信源核实** | 记者、事实核查员 | `workflows/wf-journalist.md` |
| **HR 背景筛查** | HR 从业者、招聘人员 | `workflows/wf-hr-screening.md` |
| **网络威胁情报** | 安全分析师、IR 团队 | `workflows/wf-threat-analyst.md` |
| **新兴威胁响应** | 回应 CVE、公告、攻击活动或行为体触发事件的 CTI 分析师 | `workflows/wf-emerging-threat.md` |
| **私家侦探** | 持照 PI、法务团队 | `workflows/wf-private-investigator.md` |

> 用 `/flow [type]` 启动交互式引导提示。

## 插件披露：运行、发送与获取的内容

把 CTI Expert 作为插件安装（或克隆）会给 Claude Code 带来以下内容。在你调用命令、开始会话或批准一次工具调用之前，这里的东西都不会运行——自动更新除外：会话启动、某条命令或 MCP 服务器每天在后台启动它一次（见下文；`CTI_AUTOUPDATE=0` 关闭）。

**它启动的本地进程**

- **钩子**（`hooks/hooks.json`，均为 `python3`）：
  - `leakguard.py` —— 在 `Write` / `Edit` / `NotebookEdit` 之前，阻止会把案件数据（运营者邮箱、案件域名、案件 ID）写入受跟踪文件的写入。
  - `actionguard.py` —— 在 `Bash` 和 MCP 工具调用之前，对外发动作（沙箱引爆、创建账户、发布到 MISP）请求确认。
  - `sessionguard.py` —— 会话开始时，报告可用的后端层级、MCP 工具数量是否变化、上次自动更新的结果，并在到期时启动一次更新。它写入 `intel_engine/MEMORY/hook_state.json`。
- **MCP 服务器** `intel` —— `intel_engine/harness/mcp-server`，一个在技能 venv 下运行 `mcp_server.py`（stdio JSON-RPC）的 bash 垫片。它只在本地运行。
- **脚本**：技能让 Claude 运行的 `scripts/` 和 `intel_engine/` 下的脚本（采集、知识库、报告渲染）。`scripts/install.sh` 用 uv 和 pip 安装 Python 包，从 npm 安装 Camofox 浏览器，并可添加可选二进制文件（pandoc、Graphviz、Node.js）。它在你运行它时运行，也通过自动更新运行。
- **自动更新** —— `scripts/autoupdate.py`，由 SessionStart 钩子、`scripts/backend/intel.py` 调度器和 MCP 服务器检查。到期时（上次成功运行 24 小时后，失败运行 6 小时后），它把 CTI Expert 的 Git 副本更新到 `main` 分支的最新版本，以本机已用的可选组重新运行安装脚本，命令有变化时运行 `scripts/register.sh`，再在 `scripts/smoke-test.sh` 与 Bash 都存在时运行该冒烟测试，在后台低优先级执行，上限 3 小时。它从不覆盖你编辑过的文件，新版本无法启动时会退回上一版本。插件自身的代码则由 Claude Code 更新。日志在 `intel_engine/MEMORY/autoupdate/`，状态在 `intel_engine/MEMORY/autoupdate.json`；`CTI_AUTOUPDATE=0` 关闭。

**网络目的地——只针对你给出的目标**

- **目标本身** —— 被调查的域名、URL 或 IP 的页面、DNS 记录和 TLS 证书。敌对目标只以被动方式或经你配置的代理获取。
- **无需密钥的公开来源** —— 证书透明度（crt.sh）、RDAP/WHOIS（`.vn` 使用 ChongLuaDao 的 WHOIS 端点）、Internet Archive Wayback Machine、被动 DNS（CIRCL、HackerTarget）、AlienVault OTX、urlscan.io 搜索、CIRCL cve-search 与 NVD、Shodan InternetDB、GLEIF、Tranco、ScanMalware 页面源码搜索（`CTI_SCANMALWARE=0` 可关闭）、PullPush Reddit 存档（`CTI_PULLPUSH=0` 可关闭）、abuse.ch Feodo Tracker、Tor Metrics（ExoneraTor、Onionoo）、PGP 密钥服务器、公开区块链浏览器、公开容器镜像仓库，以及 `search_pivot` 查询的搜索引擎。配置代理后，DNS 查询经代理发往 Google 与 Cloudflare 的 DNS-over-HTTPS。仅在你要求时查询：XposedOrNot（`/breach-names`）、NetAPI Top 1M（`/traffic --netapi`）和 OpenPhish（`CTI_OPENPHISH_OPT_IN=1`）。
- **需要密钥的供应商——仅当你把密钥加入 `.env`**。每家只收到你正在拓展的那个选择器。[`scripts/apikeys/registry.json`](../scripts/apikeys/registry.json) 列出每个密钥解锁的内容。包括 ANY.RUN、Censys、Cert Spotter、ChongLuaDao、UK Companies House、DNSlytics、Filmot、FOFA、GrayHatWarfare、Hudson Rock、Hunter.how、Intelligence X、IPinfo、Monid（会把搜索内容转给各端点背后的供应商）、Netlas、OpenCorporates、OSINT Industries、CIRCL Passive DNS、PublicWWW、Quake、Quarry、SecurityTrails、SerpApi、Shodan、SocialListeningAPI、Spamhaus（HTTPS 黑名单与 Intelligence API）、Telegram（你自己的研究账号）、THINKPOL、urlscan.io、Validin、VirusTotal、AbuseIPDB、Webamon、WhoisXML、WiGLE 和 ZoomEye。`--free-only`（或案件范围中的 `no_spend`）会关闭所有计费调用。
- **更新来源——只经由安装脚本**（你运行的或自动更新运行的）：GitHub 上的本仓库、PyPI、npm、nodejs.org、go.dev 与 Go 模块代理，以及 GitHub releases；每个下载的归档都会对照上游公布的校验和检查。
- **受门控的外发动作** —— 在 ANY.RUN 或 Webamon 中引爆样本、在目标上创建账户（`engage_account`，可能使用公共临时邮箱或短信服务）、推送或发布到 MISP。每个工具在没有明确确认时都会拒绝，`actionguard.py` 还会再问一次。

**它从不做的事**：没有遥测、没有分析统计，也不向作者发送任何内容。API 密钥从你的环境变量或被 gitignore 的 `.env` 读取，只发给所属的供应商。案件数据留在磁盘上：克隆中位于 `intel_engine/cases/`、`intel_engine/knowledge/` 和 `intel_engine/MEMORY/`，均被 gitignore；插件安装中位于数据根目录 `~/.config/cti-expert/`（或 `$CTI_DATA_HOME`），并从这些路径链接过去。

> [!IMPORTANT]
> **ANY.RUN：查询只读；配置密钥后的案件运行会自动提交文件。** `/cti` 将发现的 APK/安装包下载到 `cases/<case>/bin/` 并进行静态分析；若已设置 `ANYRUN_API_KEY` 且本次运行允许花费配额，则提交每个完整文件。**在默认的自动模式下，该任务是公开的：任何人都能查看文件，且无法撤回。** 使用 `--review` 时，则通过默认私有的沙箱客户端提交。`--free-only`、案件 `no_spend`、默认的 `loop`（除非使用 `--full`）及敌对/禁止直接接触目标的态势均会阻止提交；套餐检查与隐私回读仍然生效。使用 `--review` 时，仅有公开任务权限的账号会被拒绝，除非另设 `ANYRUN_ALLOW_PUBLIC=1`。直接调用 `anyrun_submit` 仍须逐次确认，并需设置 `HARNESS_ALLOW_SUBMIT=1`。详见 [`SKILL.md`](../SKILL.md)。

## 道德与负责任使用

> **本技能仅用于合法研究与专业安全调查。**

<table>
<tr>
<th>允许</th>
<th>禁止</th>
</tr>
<tr>
<td valign="top">

- 记者事实核查与信源核实
- HR 背景筛查（需征得同意）
- 企业安全研究与威胁情报
- 授权的渗透测试与安全审计
- 法律／合规调查
- 个人声誉监控（自查）

</td>
<td valign="top">

- 人肉搜索、骚扰或跟踪
- 未经授权的监控
- 社会工程或欺诈
- 侵犯隐私
- 犯罪活动

</td>
</tr>
</table>

**你对本技能的一切使用负责。** 请遵守当地法律、法规与平台服务条款。始终尊重隐私与同意的边界。

## 参与贡献

我们欢迎研究贡献、新技术与工作流改进。

<details>
<summary><b>贡献指南</b></summary>
**新增技术：**
1. 创建 `techniques/fx-[name].md`，包含方法说明、免费工具清单、局限性

**工作流改进：**
1. 在 `workflows/` 中记录，并写明成功标准

**Pull request 流程：**
1. Fork 并创建特性分支：`git checkout -b feature/technique-name`
2. 在 SKILL.md 与 README.md 中记录变更
3. 至少在 3 个真实目标上测试
4. 提交带说明的 PR

**Bug 反馈：** 提交 issue 时附上命令输出、运行环境与目标类型。

</details>
