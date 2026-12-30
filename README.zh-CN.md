<div align="center">

<img src="https://github.com/7onez/cti-expert/releases/download/demo-media/hero-zh-CN.webp" width="100%" alt="CTI Expert：一条线索，一份完整报告">

<p><b>一款免费开源的 Claude Code 技能，用于威胁情报分析和 OSINT 调查</b></p>

<p>
<a href="CHANGELOG.md"><img src="https://img.shields.io/badge/version-2.12-1d8bff?labelColor=0b1b33" alt="Version 2.12"></a>&nbsp;
<a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-1d8bff?labelColor=0b1b33" alt="MIT license"></a>&nbsp;
<a href="handbook/api-keys.md"><img src="https://img.shields.io/badge/API_keys-optional-1d8bff?labelColor=0b1b33" alt="API keys: optional"></a>&nbsp;
<a href="https://github.com/7onez/cti-expert/stargazers"><img src="https://img.shields.io/github/stars/7onez/cti-expert?style=flat&label=stars&color=ff8a1f&labelColor=0b1b33" alt="GitHub stars"></a>
</p>

<p><a href="README.md">English</a> &nbsp;|&nbsp; <a href="README.vi.md">Tiếng Việt</a> &nbsp;|&nbsp; <b>中文</b></p>

<sub>作者 <a href="https://www.linkedin.com/in/hieu-minh-ngo-hieupc/"><b>Hieu Ngo</b></a> &bull; <a href="mailto:hieu.ngo@chongluadao.vn">hieu.ngo@chongluadao.vn</a> &bull; <a href="https://chongluadao.vn">chongluadao.vn</a></sub><br>
<sub>核心贡献者 &bull; <a href="https://github.com/Zeroska"><b>Zeroska</b></a> &bull; <a href="mailto:khuong.nguyen@chongluadao.vn">khuong.nguyen@chongluadao.vn</a></sub>

</div>

<br>

只需给 CTI Expert 一个链接、邮箱地址、用户名、电话号码、加密货币钱包地址或文件。它会收集公开记录，找出相关的网站和账号，并排除误判，然后生成报告，为每条发现注明来源和评级。没有 API 密钥也可以开始使用。

<p align="center">
<a href="#安装"><b>安装</b></a> &nbsp;|&nbsp;
<a href="#真实案例从一个链接开始"><b>报告示例</b></a> &nbsp;|&nbsp;
<a href="#命令"><b>命令</b></a> &nbsp;|&nbsp;
<a href="docs/guide.zh-CN.md"><b>完整指南</b></a> &nbsp;|&nbsp;
<a href="docs/changelog.zh-CN.md"><b>更新日志</b></a>
</p>

https://github.com/user-attachments/assets/4899ab27-c767-4510-9330-ce71ded9b519

## 真实案例：从一个链接开始

链接指向一个仿冒的 WhatsApp 网页版登录页面。如果受害者扫描页面上的二维码，诈骗者的设备就会与受害者的账号关联。

<table>
<tr>
<td width="50%" valign="top"><a href="https://github.com/7onez/cti-expert/releases/download/demo-media/graph-network-zh-CN.webp"><img src="https://github.com/7onez/cti-expert/releases/download/demo-media/graph-network-zh-CN.webp" width="100%" alt="48 个域名全部指向同一位买家"></a><br>同一位买家在 6 周内注册了 48 个域名，全部使用同一个客户编号。</td>
<td width="50%" valign="top"><a href="https://github.com/7onez/cti-expert/releases/download/demo-media/graph-calendar-zh-CN.webp"><img src="https://github.com/7onez/cti-expert/releases/download/demo-media/graph-calendar-zh-CN.webp" width="100%" alt="48 个域名的购买日历：34 个购于首次封停之后"></a><br>逐个封停域名未能制止这场诈骗活动。</td>
</tr>
</table>

**截至 2026 年 12 月 29 日，仍有 6 个相关域名未被封停。** 报告建议在一周内向各注册商举报。

<p align="center">
<a href="https://github.com/7onez/cti-expert/releases/download/demo-media/sample-report.pdf"><img src="https://github.com/7onez/cti-expert/releases/download/demo-media/sample-pages.webp" width="100%" alt="示例报告的页面，背后是报告所描述的域名网络"></a>
</p>

**打开完整示例（英文）：** [PDF，44 页](https://github.com/7onez/cti-expert/releases/download/demo-media/sample-report.pdf) | [Word](https://github.com/7onez/cti-expert/releases/download/demo-media/sample-report.docx) | [4 页摘要](https://github.com/7onez/cti-expert/releases/download/demo-media/sample-brief.pdf) | [网页版](https://github.com/7onez/cti-expert/releases/download/demo-media/sample-report.html)

<table>
<tr>
<td width="50%" valign="top"><a href="https://github.com/7onez/cti-expert/releases/download/demo-media/sample-key-judgments.webp"><img src="https://github.com/7onez/cti-expert/releases/download/demo-media/sample-key-judgments.webp" width="100%" alt="关键判断"></a><br><b>关键判断</b><br><sub>结论在前，每一点都附有置信度和评级</sub></td>
<td width="50%" valign="top"><a href="https://github.com/7onez/cti-expert/releases/download/demo-media/sample-linked-domains.webp"><img src="https://github.com/7onez/cti-expert/releases/download/demo-media/sample-linked-domains.webp" width="100%" alt="关联域名"></a><br><b>关联域名</b><br><sub>按共用的客户编号或证书分组</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><a href="https://github.com/7onez/cti-expert/releases/download/demo-media/sample-same-page.webp"><img src="https://github.com/7onez/cti-expert/releases/download/demo-media/sample-same-page.webp" width="100%" alt="同一个仿冒页面"></a><br><b>同一个仿冒页面</b><br><sub>30 张截图并列，二维码已遮盖</sub></td>
<td width="50%" valign="top"><a href="https://github.com/7onez/cti-expert/releases/download/demo-media/sample-attribution.webp"><img src="https://github.com/7onez/cti-expert/releases/download/demo-media/sample-attribution.webp" width="100%" alt="结论依据"></a><br><b>结论依据</b><br><sub>哪些证据支持结论，哪些假设已排除，哪些问题尚无答案</sub></td>
</tr>
</table>

<p align="center">
<img src="https://github.com/7onez/cti-expert/releases/download/demo-media/sample-web.webp" width="100%" alt="同一份报告的网页版：可搜索，也可查看关系图、时间线和证据。">
<br><sub>同一份报告的网页版：可搜索，也可查看关系图、时间线和证据。</sub>
</p>

## 安装

一条命令即可装好 CTI Expert、它使用的工具和 `/cti` 命令。安装大约需要 15 分钟，最多占用 12 GB 磁盘空间，其中大部分用于 CTI Expert 打开网页时使用的浏览器，以及生成 PDF 的软件。

**macOS、Linux 和 WSL**

```bash
curl -fsSL https://raw.githubusercontent.com/7onez/cti-expert/main/get.sh | bash
```

**Windows PowerShell**

```powershell
irm https://raw.githubusercontent.com/7onez/cti-expert/main/get.ps1 | iex
```

重启 [Claude Code](https://code.claude.com/docs/en/overview)，然后输入：

```text
/cti example.com
```

如果电脑上还没有 Claude Code，安装程序会询问是否一并安装。它还会为电脑上已安装的 Codex、Cursor、Gemini CLI、GitHub Copilot CLI 等编程助手添加 `/cti` 命令。在 Codex 中请输入 `$cti`。

需要更新时，再次运行同一条命令即可。

<details>
<summary><b>分步安装</b></summary>
<br>

macOS、Linux 和 WSL：

```bash
git clone https://github.com/7onez/cti-expert.git ~/.claude/skills/cti-expert
bash ~/.claude/skills/cti-expert/scripts/install.sh     # 工具和 Python 依赖
bash ~/.claude/skills/cti-expert/scripts/register.sh    # 添加 /cti 命令
```

Windows PowerShell：

```powershell
git clone https://github.com/7onez/cti-expert.git "$env:USERPROFILE\.claude\skills\cti-expert"
powershell -ExecutionPolicy Bypass -File "$env:USERPROFILE\.claude\skills\cti-expert\scripts\install.ps1"
```

然后打开 Git Bash（不要用 WSL），运行 `bash ~/.claude/skills/cti-expert/scripts/register.sh`。

</details>

<details>
<summary><b>Claude Code 插件</b></summary>
<br>

```bash
claude plugin marketplace add 7onez/cti-expert
claude plugin install cti-expert@7onez
```

插件包含技能、命令、MCP 服务器和安全钩子。Python 依赖需要单独安装：克隆本仓库后，运行一次 `bash scripts/install.sh`。

</details>

[安装指南](docs/guide.zh-CN.md#安装)介绍了安装选项、桌面应用和其他编程助手。

## 可以调查什么

<table>
<tr>
<td width="50%" valign="top"><img src="assets/targets/domain.svg" width="44" alt=""><br><b>域名或链接</b><br><code>/cti example.com</code><br>注册信息、托管服务、证书、相关网站</td>
<td width="50%" valign="top"><img src="assets/targets/ip.svg" width="44" alt=""><br><b>IP 地址</b><br><code>/cti 203.0.113.10</code><br>网络所属机构、开放的服务、同一服务器上的其他网站</td>
</tr>
<tr>
<td width="50%" valign="top"><img src="assets/targets/email.svg" width="44" alt=""><br><b>邮箱地址</b><br><code>/cti user@example.com</code><br>与该地址相关的账号、数据泄露记录和域名</td>
<td width="50%" valign="top"><img src="assets/targets/username.svg" width="44" alt=""><br><b>用户名</b><br><code>/cti @username</code><br>3,000 多个平台上的账号资料，以及账号之间的关联</td>
</tr>
<tr>
<td width="50%" valign="top"><img src="assets/targets/phone.svg" width="44" alt=""><br><b>电话号码</b><br><code>/cti +12025550123</code><br>运营商、号码信誉、公开提及的信息</td>
<td width="50%" valign="top"><img src="assets/targets/discord.svg" width="44" alt=""><br><b>Discord 账号或邀请链接</b><br><code>/cti discord.gg/example</code><br>创建日期、公开资料、泄露记录、邀请链接对应的服务器</td>
</tr>
<tr>
<td width="50%" valign="top"><img src="assets/targets/wallet.svg" width="44" alt=""><br><b>加密货币钱包</b><br><code>/cti &lt;address&gt;</code><br>余额、转入和转出记录、可能的变现渠道</td>
<td width="50%" valign="top"><img src="assets/targets/app.svg" width="44" alt=""><br><b>应用或程序</b><br><code>/cti ./app.apk</code><br>服务器、权限和签名证书，无需运行文件</td>
</tr>
</table>

用 `--quick` 只查一轮，用 `--deep` 查更多轮。使用 `--passive` 时，CTI Expert 只查阅公开存档，不会访问目标。

## 工作方式

<table>
<tr>
<td width="50%" valign="top"><img src="https://github.com/7onez/cti-expert/releases/download/demo-media/loop-recall.webp" width="100%" alt=""><br><b>1. 回查</b><br><sub>检查目标是否出现在你以往的案件中</sub></td>
<td width="50%" valign="top"><img src="https://github.com/7onez/cti-expert/releases/download/demo-media/loop-collect.webp" width="100%" alt=""><br><b>2. 收集</b><br><sub>查询公开记录、网页扫描结果、网页存档和账号信息</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><img src="https://github.com/7onez/cti-expert/releases/download/demo-media/loop-connect.webp" width="100%" alt=""><br><b>3. 关联</b><br><sub>找出共用的编号、证书和账号，再排除误判</sub></td>
<td width="50%" valign="top"><img src="https://github.com/7onez/cti-expert/releases/download/demo-media/loop-report.webp" width="100%" alt=""><br><b>4. 报告</b><br><sub>写出每条发现，并注明来源、评级和置信度</sub></td>
</tr>
</table>

## 命令

CTI Expert 提供 9 条已注册斜杠命令。只需记住 `/cti`。

| 命令 | 用途 |
|---|---|
| [`/cti <目标>`](commands/cti.md) | 调查任意目标，由 CTI Expert 选择步骤 |
| [`/cti-recall <目标>`](commands/cti-recall.md) | 查看目标是否出现在你以往的案件中 |
| [`/cti-case <案件编号> <目标>`](commands/cti-case.md) | 对一个或多个目标开展完整调查 |
| [`/cti-pivot <链接或 IP>`](commands/cti-pivot.md) | 从单个网站收集线索 |
| [`/cti-cluster <域名>`](commands/cti-cluster.md) | 找出同一方运营的其他网站 |
| [`/cti-check <指标>`](commands/cti-check.md) | 区分真实关联与巧合 |
| [`/cti-report <案件编号>`](commands/cti-report.md) | 生成 PDF 和 Word 报告 |
| [`/cti-status`](commands/cti-status.md) | 检查 CTI Expert 是否正常工作 |
| [`/cti-proxy`](commands/cti-proxy.md) | 通过代理发送所有请求 |

加载技能后，还可以使用 120 多条短命令，例如 `/breach-deep` 和 `/report brief`。详见[命令参考](handbook/command-reference.md)。

## 报告格式

| 格式 | 适合 |
|---|---|
| PDF 和 Word | 发送给管理层、合作伙伴或警方 |
| 网页 | 在一个文件中离线查看关系图、时间线和证据 |
| Markdown、JSON 和 CSV | 将数据导入自己的工具和电子表格 |
| STIX 2.1 和指标列表 | 将指标导入 SIEM 和威胁情报平台 |

分享 Markdown、JSON 或 CSV 文件前，请用 `/redact` 将邮箱地址、电话号码等个人信息替换为占位符。

## 隐私与安全

- **API 密钥不是必需的。** 添加自己的免费或付费密钥，可以查到更详细的信息。CTI Expert 只会把每个密钥发送给签发它的服务。[设置 API 密钥](handbook/api-keys.md)
- **案件资料保存在你的电脑上。** CTI Expert 不收集使用数据。你的 AI 助手会在调查时读取案件资料，因此 AI 服务商的隐私条款也适用。
- **付费密钥会自动消耗额度。** 使用 `--review` 可逐轮确认后续的付费查询，使用 `--free-only` 则不消耗任何额度。
- **上传到 ANY.RUN 的文件默认公开。** 添加 ANY.RUN 密钥后，`/cti` 会把找到的应用和程序文件上传到该沙箱，任何人都能查看。使用 `--review` 可设为私有，使用 `--free-only` 则不上传任何文件。
- **配套工具每天在后台自动更新一次。** 技能本身的代码不会自动更新。设置 `CTI_AUTOUPDATE=0` 可关闭。

[插件运行、发送和下载的全部内容](docs/guide.zh-CN.md#插件披露运行发送与获取的内容)

> [!IMPORTANT]
> CTI Expert 仅限用于合法研究和经授权的调查。不得用它骚扰、跟踪或暗中监视他人，也不得用它公开他人的个人信息。你有责任遵守法律和各项服务的条款。[允许与禁止的用途](docs/guide.zh-CN.md#道德与负责任使用)

## 赞助与支持方

CTI Expert 完全开放构建。以下机构以数据、工具和一线调查经验支持本项目。

| 支持方 | 他们带来什么 | 在工具链中的位置 |
|--------|--------------|------------------|
| [**Rexxfield**](https://rexxfield.com) | 自 2008 年起从事网络犯罪调查与受害者侧办案——本技能的办案流程与归因标准正是以其实战方法论为蓝本 | 调查方法论 |
| [**APWG**](https://apwg.org) | 反网络钓鱼工作组（Anti-Phishing Working Group）——全球跨行业的反钓鱼与电子犯罪联盟，也是 [eCrime 研究研讨会](https://ecrimeresearch.org)的主办方；本工具箱有八项技术以该研讨会 2026 年的论文为依据 | 钓鱼检测器（ClickFix、域名存活、钓鱼工具包指纹、可见性感知 HTML、PhishTrace、APK 权限范围）、`/threat-model` AAM 叠加层 |
| [**Hudson Rock**](https://www.hudsonrock.com) | 信息窃取器感染情报——哪台主机泄露了哪些凭据、在什么时间 | `/breach-deep`、`/stealer-log` |
| [**ParanoidLab**](https://paranoidlab.com) | 覆盖论坛、交易市场与私密 Telegram 的暗网、初始访问代理（IAB）与窃取器日志监控 | 暗网采集与研判 |
| [**ANY.RUN**](https://any.run) | 交互式恶意软件沙箱 + **TI Lookup**——从加壳样本中获取沙箱实测的 C2 与真实端点 | `/binary`、`/hash-id` |
| [**ZETAlytics**](https://zetalytics.com) | 具备罕见地理多样性的全球被动 DNS——历史解析与同址共存枢轴 | `/webpivot`、`/cti-pivot` |
| [**IntelX**](https://intelx.io) | Intelligence X——粘贴站、泄露库、暗网与 phonebook 选择符检索 | `/webpivot`、`/email-deep` |
| [**Shodan**](https://www.shodan.io) | 互联网主机与服务情报——开放端口、Banner、标签与已知 CVE，经 InternetDB 被动优先获取 | `/webpivot`、`/appliance-scan`、`/cert-pivot` |
| [**Censys**](https://censys.com) | 全网主机与证书扫描——服务器侧视角；返回同一叶证书上的每个主机（免费版即可用） | `/censys`、`/cert-pivot` |
| [**URLScan.io**](https://urlscan.io) | 被动网站扫描——页面提供了什么、与谁通信，无需触碰目标即可抓取 | `/webpivot`、`/impersonate` |
| [**SerpApi**](https://serpapi.com) | 搜索引擎 + Google 广告透明度结果 API——谁**付费**引流，以及多引擎 dork 结果 | `/serp`、`/search-pivot` |
| [**GrayHatWarfare**](https://grayhatwarfare.com) | 开放云存储桶与暴露文件检索（S3/Azure/GCS/Spaces）、短链接语料库（goo.gl/bit.ly 短链背后的历史长 URL）与公开 git 语料库（提交者、代码中的令牌、泄露密钥文件）——评级为**暴露**，并非同一运营者枢轴 | `/grayhatwarfare`、`/secrets`、`/docleak`、在 `pipeline open` 中按 apex 自动执行 |
| [**Social Links**](https://sociallinks.io) | OSINT 调查平台——覆盖社交媒体、区块链与暗网的 1000+ 方法（SL Professional / Crimewall、Maltego transforms） | OSINT 方法论与数据 |
| [**Validin**](https://validin.com) | DNS + 证书 + favicon + 响应体哈希汇于一张图谱——被动 DNS、子域枚举、反向 IP 与主机响应哈希枢轴（免费 Community 密钥） | 已原生接入 `/webpivot`（域名查询、信誉、按证书与 favicon 反查主机）、MO-neighbour 数据源、`/cti-pivot` |
| [**Netlas**](https://netlas.io) | 独立的互联网资产索引——一把密钥背后的 DNS、扫描响应、WHOIS 与证书四个集合；`domains a:<origin-ip>` 可把一个未经 CDN 的源站反查到每个 apex 并附带日期 | `/webpivot` MO-neighbour 数据源、`intel.py netlas`、套餐权益探测 |

<sub>此处列出仅表示对本项目的支持，<b>不</b>意味着上述机构与本工具存在任何隶属、背书或认证关系。上表标注的集成均为可选且需要 API 密钥——<b>所有核心技术在零密钥情况下依然可用</b>。请始终遵守各提供方的服务条款。本技能所依赖的开源项目与免费公益服务的完整清单见<a href="#致谢与鸣谢">致谢与鸣谢</a>。</sub>

## 致谢与鸣谢

CTI Expert 站在开源社区与免费公益数据提供方的肩膀上。在此向下面每一个项目、厂商与免费 API 致以诚挚的感谢 —— 没有你们的工作，就没有这个技能。*（列出并不代表关联或背书；请始终遵守各提供方的服务条款。）*

<details>
<summary><b>查看全部项目和服务</b></summary>
<br>

| 类别 | 我们致谢的项目与免费服务 |
|----------|---------------------------------------------|
| **代理与运行时** | [Anthropic — Claude Code](https://claude.com/claude-code)；[Claude Agent SDK](https://github.com/anthropics/claude-agent-sdk-python)；[OpenAI — Codex](https://developers.openai.com/codex)；[Astral — uv](https://docs.astral.sh/uv/)；[Python](https://www.python.org)；[Node.js](https://nodejs.org)；[Bun](https://bun.sh)；[Rust](https://www.rust-lang.org)；[Pydantic](https://docs.pydantic.dev)；[Rich](https://github.com/Textualize/rich)；[python-socks](https://github.com/romis2012/python-socks)；[ipify](https://www.ipify.org)（`/cti-proxy` 背后的出口 IP 检查）；local model backends [Ollama](https://ollama.com)；[vLLM](https://github.com/vllm-project/vllm)；[LM Studio](https://lmstudio.ai)；OpenAI 兼容服务商，如 [DeepSeek](https://www.deepseek.com)；[Moonshot AI](https://www.moonshot.cn)；`/cti` 同时注册进的代理：[OpenCode](https://opencode.ai)；[Gemini CLI](https://github.com/google-gemini/gemini-cli)；[Qwen Code](https://github.com/QwenLM/qwen-code)；[Cursor](https://cursor.com)；[GitHub Copilot CLI](https://github.com/features/copilot/cli)；[Windsurf](https://windsurf.com)；[Factory Droid](https://factory.ai)；omp；pi；[Go](https://go.dev)；[Homebrew](https://brew.sh) |
| **浏览器与网页采集** | [Camofox — redf0x1](https://github.com/redf0x1/camofox-browser)、[Camoufox — daijro](https://github.com/daijro/camoufox)、[Requests](https://requests.readthedocs.io)、[FlareSolverr](https://github.com/FlareSolverr/FlareSolverr)、[cloudscraper](https://github.com/venomous/cloudscraper)、[Brotli](https://github.com/google/brotli)、[camofox-browser — jo-inc](https://github.com/jo-inc/camofox-browser)（可选的 MCP 浏览器） |
| **用户名、人物与社交** | [Maigret](https://github.com/soxoj/maigret)、[Sherlock](https://github.com/sherlock-project/sherlock)、[Blackbird](https://github.com/antoniaci/blackbird)、[instaloader](https://github.com/instaloader/instaloader)、[Osintgram](https://github.com/Datalux/Osintgram)、[toutatis](https://github.com/megadose/toutatis)、[ShareTrace](https://github.com/7onez/sharetrace)、[Telethon](https://github.com/LonamiWebs/Telethon)、[opentele2 — DedInc](https://github.com/DedInc/opentele2)、[GHunt — mxrch](https://github.com/mxrch/GHunt)、[Telegram API](https://core.telegram.org/api)、[TGStat](https://tgstat.com)、[Telemetr.io](https://telemetr.io)、[Keybase](https://keybase.io)、[Gravatar](https://gravatar.com)、[Disdex](https://disdex.io)、[CordCat](https://cord.cat)、[DisDog](https://dis.dog)、[Disboard](https://disboard.org)、[JAPI](https://docs.japi.rest/)、[Lanyard](https://github.com/Phineas/lanyard)、[FamilySearch](https://www.familysearch.org)、[FreeBMD](https://www.freebmd.org.uk)、[Filmot](https://filmot.com)（YouTube 字幕与频道历史）、[Monid](https://github.com/monid-ai/monid)、[SocialListeningAPI](https://sociallisteningapi.com)、[PullPush](https://pullpush.io)、[THINKPOL](https://think-pol.com)、[reverse-api-engineer — kalil0321](https://github.com/kalil0321/reverse-api-engineer)（`/api-map` 的思路来源；未复制代码）、[WhatsMyName — WebBreacher](https://github.com/WebBreacher/WhatsMyName)、[CreationDate — WizardLoop](https://github.com/WizardLoop/CreationDate)（MIT，Telegram 账号注册时间数据）、[TelegramDB](https://telegramdb.org)、[Lyzem](https://lyzem.com)、[Tokcount](https://tokcount.com)、[InstaHunt](https://instahunt.co)、[RedditMetis](https://redditmetis.com)、[Reddit Comment Search](https://www.redditcommentsearch.com)、[Reddit User Analyser](https://reddit-user-analyser.netlify.app)、[IDCrawl](https://www.idcrawl.com)、[Epieos](https://epieos.com)、[BillionGraves](https://billiongraves.com)、[Find a Grave](https://www.findagrave.com) |
| **邮箱与泄露数据** | [Holehe](https://github.com/megadose/holehe)、[h8mail](https://github.com/khast3x/h8mail)、[theHarvester](https://github.com/laramies/theHarvester)、[Have I Been Pwned](https://haveibeenpwned.com)、[Hudson Rock](https://www.hudsonrock.com)、[Intelligence X](https://intelx.io)、[OSINT Industries](https://www.osint.industries)、[LeakCheck](https://leakcheck.io)、[Lunar Domain Exposure](https://lunarcyber.com)、[keys.openpgp.org](https://keys.openpgp.org)、[Ubuntu keyserver](https://keyserver.ubuntu.com)、[Proton OpenPGP keyserver](https://proton.me)、[XposedOrNot](https://xposedornot.com)（`/breach-names` 背后的泄露事件名称）、[Guerrilla Mail](https://www.guerrillamail.com)、[Maildrop](https://maildrop.cc)（供已确认的 `/engage` 使用的临时邮箱）、[EmailRep](https://emailrep.io)、[Hunter.io](https://hunter.io)、[MXToolbox](https://mxtoolbox.com)、[Kickbox](https://kickbox.com)、[IntelBase](https://intelbase.is)、[Reverse Contact](https://www.reversecontact.com) |
| **域名、DNS、证书与基础设施** | [Subfinder](https://github.com/projectdiscovery/subfinder)、[Amass](https://github.com/owasp-amass/amass)、[assetfinder](https://github.com/tomnomnom/assetfinder)、[findomain](https://github.com/Findomain/Findomain)、[httpx](https://github.com/projectdiscovery/httpx)、[GAU](https://github.com/lc/gau)、[crt.sh](https://crt.sh)、[Shodan](https://www.shodan.io) (search、[InternetDB](https://internetdb.shodan.io)、[CTL](https://ctl.shodan.io))、[Censys](https://censys.io)、[Netlas](https://netlas.io)、[Validin](https://validin.com)、[SecurityTrails](https://securitytrails.com)、[DNSlytics](https://dnslytics.com)、[ZETAlytics / ZoneCruncher](https://zetalytics.com)、[SSLMate CertSpotter](https://sslmate.com/certspotter/)、[crt.name](https://crt.name)、[agniops](https://app.agniops.in)、[CIRCL Passive DNS / Passive SSL](https://www.circl.lu/services/)、[WhoisXML API](https://whoisxmlapi.com)、[Whoxy](https://www.whoxy.com)、[whoisdomain](https://github.com/mboot-github/WhoisDomain)、[IPinfo](https://ipinfo.io)、[ipwho.is](https://ipwho.is)、[ViewDNS](https://viewdns.info)、[HackerTarget](https://hackertarget.com)、[Tranco](https://tranco-list.eu)、[Mozilla Public Suffix List](https://publicsuffix.org)、[CertKit](https://certkit.io)、[CertIndex](https://ctindex.io)、[IANA RDAP bootstrap](https://data.iana.org/rdap/)、[Hurricane Electric BGP Toolkit](https://bgp.he.net)、[ip-api](https://ip-api.com)、[JARM — Salesforce](https://github.com/salesforce/jarm)、[mmh3](https://github.com/hajimes/mmh3)、[BIND `dig` — ISC](https://www.isc.org/bind/)、[Sysinternals Whois](https://learn.microsoft.com/sysinternals/downloads/whois)、[psycopg](https://www.psycopg.org)（crt.sh PostgreSQL 备用通道）、[Cloudflare DNS over HTTPS](https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/)（用于邮件与 CNAME 检查的 1.1.1.1 解析器）、[NetAPI Top 1M](https://netapi.com)（`/traffic --netapi`）、[Majestic Million](https://majestic.com)、[Google Public DNS](https://dns.google)、[Cloudflare 1.1.1.1](https://one.one.one.one)（使用代理时的 DNS-over-HTTPS）、[RDAP.org](https://rdap.org)、[ARIN](https://www.arin.net)、[RIPE NCC](https://www.ripe.net)、[VNNIC](https://vnnic.vn)、[bgp.tools](https://bgp.tools)、[who.is](https://who.is)、[mnemonic Passive DNS](https://www.mnemonic.no)、[Netcraft](https://www.netcraft.com)、[BuiltWith](https://builtwith.com)、[HypeStat](https://hypestat.com)、[StatsCrop](https://www.statscrop.com)、[web-check — Lissy93](https://github.com/Lissy93/web-check)、[SynapsInt](https://synapsint.com) |
| **威胁情报与沙箱** | [ChongLuaDao](https://chongluadao.vn)（自有 feed、Shield 与 WHOIS）；[VirusTotal](https://www.virustotal.com)；[urlscan.io](https://urlscan.io)；[ScanMalware](https://scanmalware.com)；[Webamon](https://webamon.com)；[ANY.RUN](https://any.run)；[GreyNoise](https://www.greynoise.io)；[AbuseIPDB](https://www.abuseipdb.com)；[AlienVault OTX](https://otx.alienvault.com)；[abuse.ch](https://abuse.ch) (URLhaus；ThreatFox；MalwareBazaar；Feodo Tracker)；[CIRCL cve-search](https://www.circl.lu)；[NVD](https://nvd.nist.gov)；[ransomware.live](https://www.ransomware.live)；[MISP](https://www.misp-project.org)；[PublicWWW](https://publicwww.com)；[Spamhaus](https://www.spamhaus.org)；[OpenPhish](https://openphish.com)（需手动启用）；[Tor Metrics — The Tor Project](https://metrics.torproject.org)（`/tor-history` 背后的 ExoneraTor 与 Onionoo）；[PhishTank](https://phishtank.org)；[ScamAdviser](https://www.scamadviser.com)；[destroy.tools](https://destroy.tools)；[Fox-IT](https://www.fox-it.com)（NetScaler 版本哈希研究）；Cisco、Citrix、F5、Fortinet 与 Palo Alto Networks 的安全公告 |
| **搜索引擎与广告** | [SerpApi](https://serpapi.com)、[Bright Data SERP API](https://brightdata.com)、[Brave Search](https://search.brave.com)、[DuckDuckGo](https://duckduckgo.com)、[grep.app](https://grep.app)、[Google Ads Transparency Center](https://adstransparency.google.com)、[Common Crawl](https://commoncrawl.org)、[Google sellers.json](https://iabtechlab.com/sellers-json/)（IAB Tech Lab）、[DorkSearch](https://dorksearch.com)、[Sogou](https://www.sogou.com) |
| **密钥、代码与暴露面** | [TruffleHog](https://github.com/trufflesecurity/trufflehog)、[Gitleaks](https://github.com/gitleaks/gitleaks)、[GitHub CLI](https://cli.github.com)、[GrayHatWarfare](https://grayhatwarfare.com)、[Docker Hub](https://hub.docker.com)、[GitHub Container Registry](https://ghcr.io)、[Quay.io](https://quay.io)、[Sourcegraph](https://sourcegraph.com)、[GitDorker — obheda12](https://github.com/obheda12/GitDorker) |
| **电话** | [PhoneInfoga](https://github.com/sundowndev/phoneinfoga)、FreeCNAM、WhoCalld、[NumVerify](https://numverify.com)、[Twilio Lookup](https://www.twilio.com)、[Moriarty Project — AzizKpln](https://github.com/AzizKpln/Moriarty-Project)、[receive-sms-free.cc](https://receive-sms-free.cc)、[receive-sms.cc](https://receive-sms.cc)（供已确认的 `/engage` 使用的公共号码） |
| **地理定位与 WiFi** | [OpenStreetMap](https://www.openstreetmap.org)、[what3words](https://what3words.com)、[Overpass Turbo](https://overpass-turbo.eu)、[WiGLE](https://wigle.net)、[MAC Vendors](https://macvendors.com)、[GeoSpy](https://geospy.web.app)、[EarthCam](https://www.earthcam.com) |
| **图像、媒体与视觉** | [ExifTool](https://exiftool.org)、[TinEye](https://tineye.com)、[FaceCheck.id](https://facecheck.id)、[FotoForensics](https://fotoforensics.com)、[picarta.ai](https://picarta.ai)、[Tesseract OCR](https://github.com/tesseract-ocr/tesseract)、[FFmpeg](https://ffmpeg.org)、[ImageMagick](https://imagemagick.org)、[RMBG](https://huggingface.co/briaai/RMBG-1.4)、[rmbg-cli — mrgoonie](https://github.com/mrgoonie/rmbg)、[multix CLI — mrgoonie](https://github.com/mrgoonie/multix-cli)、[Google Gemini](https://ai.google.dev)、[pyzbar](https://github.com/NaturalHistoryMuseum/pyzbar) / [ZBar](https://github.com/mchehab/zbar)、[whisper-ctranslate2](https://github.com/Softcatala/whisper-ctranslate2)、[Yandex Images](https://yandex.com/images)、[Bing Visual Search](https://www.bing.com/visualsearch)、[Google Lens](https://lens.google)、[PimEyes](https://pimeyes.com)、[python-qrcode](https://github.com/lincolnloop/python-qrcode)、[Face2social](https://face2social.com)、[Forensically — 29a.ch](https://29a.ch/photo-forensics/)、[Pic2Map](https://www.pic2map.com)、[Metadata Remover](https://metadataremover.ai)、[c2pa-rs / c2patool — Content Authenticity Initiative](https://github.com/contentauth/c2pa-rs)（`/c2pa` 背后的可选签名校验） |
| **区块链** | [Blockchair](https://blockchair.com)、[Etherscan](https://etherscan.io)、[Blockscout](https://www.blockscout.com)、[litecoinspace.org](https://litecoinspace.org)、[Koios (Cardano)](https://www.koios.rest)、[Subscan](https://subscan.io)、[WalletExplorer](https://www.walletexplorer.com)、[Chainabuse](https://www.chainabuse.com)、[Blockstream Esplora](https://blockstream.info)、[Tronscan](https://tronscan.org)、[CoinGecko](https://www.coingecko.com)（价格换算）、[SomeNano](https://somenano.com)（公共 Nano 节点）、[Nanexplorer](https://nanexplorer.com/nano)、[Breadcrumbs](https://www.breadcrumbs.app)、[Blockchain.com](https://www.blockchain.com/explorer)、[BscScan](https://bscscan.com)、[Polygonscan](https://polygonscan.com)、[Snowtrace](https://snowtrace.io)、[Solscan](https://solscan.io)、[Ransomwhere](https://ransomwhe.re) |
| **中国／中文圈侦察** | [ENScan_GO](https://github.com/wgpsec/ENScan_GO)、[Kunyu](https://github.com/knownsec/Kunyu)、[fofax](https://github.com/xiecat/fofax)、[PyDork](https://github.com/blacknon/pydork)、[MediaCrawler](https://github.com/NanmiCoder/MediaCrawler)、[pypinyin](https://github.com/mozillazg/python-pinyin)、[OpenCC](https://github.com/BYVoid/OpenCC)、[jieba](https://github.com/fxsjy/jieba)、[FOFA](https://fofa.info)、[Quake (360)](https://quake.360.net)、[ZoomEye](https://www.zoomeye.ai)、[Hunter.how](https://hunter.how)、[GSXT](https://www.gsxt.gov.cn)、[信用中国](https://www.creditchina.gov.cn)、[Cninfo](http://www.cninfo.com.cn)、[MIIT ICP register](https://beian.miit.gov.cn)、vvhan ICP mirror（`api.vvhan.com`，2026-11 起离线）、[Tianyancha](https://www.tianyancha.com)、[Qichacha](https://www.qcc.com)、[Baidu](https://www.baidu.com) |
| **支付通道与哈希** | [ISO 13616 / ISO 7064](https://www.iso.org) (IBAN + mod-97 standards)、[NAPAS / VietQR](https://vietqr.vn)、[name-that-hash](https://github.com/HashPals/Name-That-Hash) |
| **企业与应用注册信息** | [masothue.com](https://masothue.com)、[hsctvn.com](https://hsctvn.com)、[doanhnghiep.biz](https://doanhnghiep.biz)、[thuvienphapluat.vn](https://thuvienphapluat.vn)、[infocom.vn](https://infocom.vn)、[tratencongty.com](https://www.tratencongty.com)（越南税号／企业注册库）、[GLEIF](https://www.gleif.org)、[UK Companies House](https://find-and-update.company-information.service.gov.uk)、[OpenCorporates](https://opencorporates.com)、[recherche-entreprises (France)](https://recherche-entreprises.api.gouv.fr)、[Brønnøysund Register Centre (Norway)](https://data.brreg.no)、[PRH (Finland)](https://avoindata.prh.fi)、[SEC EDGAR](https://www.sec.gov/edgar)、[Google Play](https://play.google.com)（应用开发者法定名称）、[Bundesanzeiger (Germany)](https://www.bundesanzeiger.de)、[BODACC (France)](https://www.bodacc.fr)、[FINRA BrokerCheck](https://brokercheck.finra.org)、[Apple App Store](https://apps.apple.com) |
| **技艺与方法论** | [Rexxfield](https://rexxfield.com)、[ParanoidLab](https://paranoidlab.com)、[Social Links](https://sociallinks.io)、[SOsintOps — Speculator Project](https://github.com/SOsintOps/Speculator-Project)、[Wukong](https://github.com/SOsintOps/Wukong) (China-layer tool survey & access-reality matrix)、[Exploratores](https://github.com/SOsintOps/Exploratores) (reversible-redaction and IBAN-analysis *techniques* — independently reimplemented from its published documentation; that project is AGPL-3.0 and **no code was copied**)、[APWG eCrime 研究](https://ecrimeresearch.org)（八项技术背后的 2026 年论文）、[ISECOM](https://www.isecom.org)（Pete Herzog 的对手建模框架，AAM 叠加层即以此为基础）、[Bellingcat](https://www.bellingcat.com)（历史分析 ID 枢轴方法与 TikTok Timestamp）、[OSINT-BIBLE — AlexandreVandamme59](https://github.com/AlexandreVandamme59/OSINT-BIBLE)、[OPSEC — 0xbitx](https://github.com/0xbitx/OPSEC)、[OPSEC-OSINT-Tools — airborne-commando](https://github.com/airborne-commando/OPSEC-OSINT-Tools)（最后三项仅借鉴思路；**未复制任何文字或代码**） |
| **二进制分析** | [REA — morluto](https://github.com/morluto/rea)（npm `rea-agents`，MIT；固定 7.2.0，仅静态命令——`/binary` 背后的深度静态分析层）、[Koodous](https://koodous.com)（APK 信誉查询） |
| **检测内容与狩猎（只链接、绝不复制）** | [Yamato Security](https://github.com/Yamato-Security)：[Hayabusa](https://github.com/Yamato-Security/hayabusa)、[Takajō](https://github.com/Yamato-Security/takajo)、[Suzaku](https://github.com/Yamato-Security/suzaku)、[Senrigan](https://github.com/Yamato-Security/senrigan)（AGPL-3.0——仅署名与链接，从不打包或运行）、[hayabusa-rules](https://github.com/Yamato-Security/hayabusa-rules)、[suzaku-rules](https://github.com/Yamato-Security/suzaku-rules)（Detection Rule License 1.1——每条规则的作者保留在 `hunt_rules_yamato.json` 中，任何报告的命中都必须保留）、[EventLog-Baseline-Guide](https://github.com/Yamato-Security/EventLog-Baseline-Guide)（MIT——改编为 `telemetry_baselines.json`）、[SigmaHQ](https://github.com/SigmaHQ/sigma)（Sigma 规则格式及 hayabusa-rules 中的上游规则）、[Packt — *Advanced Cyber Threat Intelligence and Hunting* companion repo](https://github.com/PacktPublishing/Advanced-Cyber-Threat-Intelligence-and-Hunting)（MIT，© 2026 Packt——改编了行为体评分、严重度分级、新兴威胁响应与行为体画像方法；链接 67 条狩猎查询）、[MITRE Cyber Analytics Repository](https://car.mitre.org)、[PEAK threat hunting — Splunk SURGe](https://www.splunk.com/en_us/blog/security/peak-threat-hunting-framework.html)、[IOK rules — phish.report](https://github.com/phish-report/IOK)（ODbL-1.0，仅在你要求时下载，从不打包） |
| **研究与分析技艺** | Richards J. Heuer Jr.，[*Psychology of Intelligence Analysis*](https://www.cia.gov/resources/csi/books-monographs/psychology-of-intelligence-analysis-2/)（CIA CSI——ACH 与偏差检查）；Caltagirone, Pendergast & Betz，[*The Diamond Model of Intrusion Analysis*](https://www.activeresponse.org/wp-content/uploads/2013/07/diamond.pdf)；Strom et al.，[*MITRE ATT&CK: Design and Philosophy*](https://attack.mitre.org/docs/ATTACK_Design_and_Philosophy_March_2020.pdf)；Daszczyszak et al.，[*TTP-Based Hunting*](https://www.mitre.org/news-insights/publication/ttp-based-hunting)（MITRE）；David J. Bianco，[*The Pyramid of Pain*](https://detect-respond.blogspot.com/2013/03/the-pyramid-of-pain.html)；OHCHR & UC Berkeley Human Rights Center，[*Berkeley Protocol on Digital Open Source Investigations*](https://www.ohchr.org/sites/default/files/2024-01/OHCHR_BerkeleyProtocol.pdf)；论文：[EXPOSURE](https://www.ndss-symposium.org/ndss2011/exposure-finding-malicious-domains-using-passive-dns-analysis/)（Bilge et al.）；[Notos](https://www.usenix.org/conference/usenixsecurity10/building-dynamic-reputation-system-dns) 与 [Understanding the Mirai Botnet](https://www.usenix.org/conference/usenixsecurity17/technical-sessions/presentation/antonakakis)（Antonakakis et al.）；[FANCI](https://www.usenix.org/conference/usenixsecurity18/presentation/schuppen)（Schüppen et al.）；[匿名市场测量](https://www.usenix.org/conference/usenixsecurity15/technical-sessions/presentation/soska)（Soska & Christin）；[暗网／深网挖掘](https://arxiv.org/abs/1607.08583)（Nunes et al.）；[地下市场评价体系](https://www.ndss-symposium.org/ndss-paper/understanding-and-analyzing-appraisal-systems-in-the-underground-marketplaces/)（Li & Liao）；[欺诈账号交易](https://www.usenix.org/conference/usenixsecurity13/technical-sessions/paper/thomas)（Thomas et al.）；[互联网规模的作者识别](https://intelli-sec.cs.berkeley.edu/papers/sp12.pdf)（Narayanan et al.）；[社交网络去匿名化](https://www.cs.utexas.edu/~shmat/shmat_oak09.pdf)（Narayanan & Shmatikov）；*How Unique and Traceable Are Usernames?*（Perito et al., PETS 2011）；[*A Fistful of Bitcoins*](https://cseweb.ucsd.edu/~smeiklejohn/files/imc13.pdf)（Meiklejohn et al.）；[勒索软件追踪](https://research.google/pubs/tracking-ransomware-end-to-end/)（Huang et al.）；[Zcash 的匿名性](https://www.usenix.org/conference/usenixsecurity18/presentation/kappos)（Kappos et al.）；[*Dos and Don'ts of ML in Computer Security*](https://www.usenix.org/conference/usenixsecurity22/presentation/arp)（Arp et al.）；[CTIBench](https://proceedings.neurips.cc/paper_files/paper/2024/file/5acd3c628aa1819fbf07c39ef73e7285-Paper-Datasets_and_Benchmarks_Track.pdf)（Alam et al.）；[CTI2TTP](https://arxiv.org/abs/2605.25836v2)（Cheng et al.，预印本）——完整引用及各自的影响见 [`docs/research-sources.md`](docs/research-sources.md)；使用 [book-to-skill — virgiliojr94](https://github.com/virgiliojr94/book-to-skill)（MIT）提取 |
| **交通追踪** | [ADS-B Exchange](https://www.adsbexchange.com)、[Flightradar24](https://www.flightradar24.com)、[MarineTraffic](https://www.marinetraffic.com)、[VesselFinder](https://www.vesselfinder.com)、[FlightAware](https://www.flightaware.com)、[Icarus Flights](https://icarus.flights)、[LiveATC](https://www.liveatc.net)、[NICB VINCheck](https://www.nicb.org/vincheck)、[FAXVIN](https://www.faxvin.com)、[Plate Recognizer](https://platerecognizer.com) |
| **暗网** | [Ahmia](https://ahmia.fi)、[OnionSearch](https://github.com/megadose/OnionSearch)、[ransomwatch](https://github.com/joshhighet/ransomwatch)、[OnionScan — s-rah](https://github.com/s-rah/onionscan)、[darknetlive](https://darknetlive.com)、[DDoSecrets](https://ddosecrets.org) |
| **云与文档** | [MSFTRecon](https://github.com/Arcanum-Sec/msftrecon)、[Xeuledoc](https://github.com/Malfrats/xeuledoc)、[oletools](https://github.com/decalage2/oletools)、[poppler](https://poppler.freedesktop.org)、[qpdf](https://github.com/qpdf/qpdf)、[mat2](https://0xacab.org/jvoisin/mat2)、[The Sleuth Kit](https://www.sleuthkit.org)、[LiME](https://github.com/504ensicsLabs/LiME)（Linux 内存采集） |
| **网页存档** | [Internet Archive — Wayback](https://web.archive.org)、[archive.today](https://archive.today)、[Common Crawl](https://commoncrawl.org)、[Waymore](https://github.com/xnl-h4ck3r/waymore)、[wayback-google-analytics — Bellingcat](https://github.com/bellingcat/wayback-google-analytics) |
| **报告、图表与渲染** | [pandoc](https://pandoc.org)、[TeX Live / XeLaTeX](https://tug.org/texlive/)、[MiKTeX](https://miktex.org)、[LibreOffice](https://www.libreoffice.org)、[python-docx](https://github.com/python-openxml/python-docx)、[openpyxl](https://openpyxl.readthedocs.io)、[Matplotlib](https://matplotlib.org)、[NumPy](https://numpy.org)、[NetworkX](https://networkx.org)、[Graphviz](https://graphviz.org)、[Mermaid](https://mermaid.js.org)、[Pele — Obsidian](https://github.com/obsidianmd/pele)（Mermaid → SVG 渲染器）、[librsvg](https://gitlab.gnome.org/GNOME/librsvg)、[Lucide](https://lucide.dev)（HTML 报告中的线条图标）、[Cytoscape.js](https://js.cytoscape.org) + [fCoSE、cose-base、layout-base — iVis@Bilkent](https://github.com/iVis-at-Bilkent/cytoscape.js-fcose)（交互式网络图）、[PlantUML](https://plantuml.com)、[diagrams](https://diagrams.mingrammer.com)、[CairoSVG](https://cairosvg.org)、[Pillow](https://python-pillow.org)、[Noto fonts](https://fonts.google.com/noto)、[DejaVu fonts](https://dejavu-fonts.github.io)、[jq](https://jqlang.github.io/jq/)、[ASN](https://github.com/nitefood/asn)、[bao-cao-tieng-viet — tadyuh76](https://github.com/tadyuh76/bao-cao-tieng-viet)（越南语报告写作配套技能） |
| **内置与改编的第三方代码（MIT / Apache-2.0）** | [Archify — tt-a1i](https://github.com/tt-a1i/archify) v3.3.4（Apache-2.0，精简后的渲染器，用于 HTML 报告的 Blueprint 图；保留 NOTICE 与早期 MIT 授权）；[Diagram Design — Cathryn Lavery](https://github.com/cathrynlavery/diagram-design)（MIT，保留风格指南与检查器；改编了编辑式实体／拓扑 SVG 规则）；[Diagram AI Generator — carlosmgv02](https://github.com/carlosmgv02/diagram-ai-generator)（MIT，改编云架构图思路；仅署名，未打包上游代码） —— 版本锁定、许可证与精简说明见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)；[DeadRecon — getdeadrecon](https://github.com/getdeadrecon/deadrecon)（MIT，重定向防护、经代理的 DNS 与 `/egress-report` 改编自该项目） |
| **标准与框架** | [OWASP](https://owasp.org)、[MITRE ATT&CK](https://attack.mitre.org)、[STIX 2.1 (OASIS)](https://oasis-open.github.io/cti-documentation/)、[ICD 203 — Analytic Standards (ODNI)](https://www.dni.gov/files/documents/ICD/ICD-203.pdf)、Admiralty / NATO source-reliability code、[FIRST TLP 2.0](https://www.first.org/tlp/)、[FIRST CVSS v3.1](https://www.first.org/cvss/v3.1/specification-document)、[CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)、[NIST SP 800-61](https://csrc.nist.gov/pubs/sp/800/61/r2/final)、[CWE](https://cwe.mitre.org)、[Sigma specification](https://sigmahq.io)、[Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License)、[AWS Threat Technique Catalog](https://aws-samples.github.io/threat-technique-catalog-for-aws/)、[C2PA Content Credentials](https://c2pa.org)、[IPTC digital source types](https://iptc.org) |

</details>

### 贡献者

感谢每一位提交代码、修复与想法的人：

| 贡献者 | 贡献内容 |
|-----|------|
| [Zeroska](https://github.com/Zeroska) | WebPivot 工具集与情报引擎，以及最初的 `/cti` 命令集（[#6](https://github.com/7onez/cti-expert/pull/6), [#7](https://github.com/7onez/cti-expert/pull/7)） |
| [Slava Olesik](https://github.com/slavaolesik) | `/traffic` 的 NetAPI Top 1M 与更严格的排名校验（[#15](https://github.com/7onez/cti-expert/pull/15)） |
| [dhyabi2](https://github.com/dhyabi2) | Nano（XNO）钱包余额（[#17](https://github.com/7onez/cti-expert/pull/17)） |
| [songwenlei](https://github.com/songwenlei) | 浏览器本地元数据查看器（[#10](https://github.com/7onez/cti-expert/pull/10)） |
| [hung-vietnix](https://github.com/hung-vietnix) | 修复 macOS 安装程序（[#8](https://github.com/7onez/cti-expert/pull/8)） |
| [jkirk-ctr](https://github.com/jkirk-ctr) | 修正 README（[#3](https://github.com/7onez/cti-expert/pull/3)） |
| [davidanderson-f2s](https://github.com/davidanderson-f2s) | Face2social 条目（[#12](https://github.com/7onez/cti-expert/pull/12)） |
| [jonaslejon](https://github.com/jonaslejon) | 提议 ScanMalware 页面源码搜索（[#19](https://github.com/7onez/cti-expert/issues/19)） |
| [rangeva](https://github.com/rangeva) | 提议 Lunar Domain Exposure（[#4](https://github.com/7onez/cti-expert/issues/4)） |

> 有我们应当致谢的项目，或希望修改／移除你项目的署名？欢迎提交 issue 或 PR —— 我们会尽快处理。💙

## 参与贡献与许可证

欢迎分享想法和新技术，也欢迎提交修复。可以提交 [issue](https://github.com/7onez/cti-expert/issues)，或阅读[贡献指南](docs/guide.zh-CN.md#参与贡献)。

CTI Expert 采用 [MIT 许可证及道德使用附录](LICENSE)。第三方许可证见[声明文件](THIRD_PARTY_NOTICES.md)。

<div align="center">
<br>
<sub>如果 CTI Expert 对你有帮助，欢迎为项目加星，让更多人找到它。</sub>
</div>
