<div align="center">

# CTI Expert

### 网络威胁情报与开源情报分析工具箱

**把 Claude 变成一名训练有素的情报分析师 —— 120+ 条命令、60 种技术，核心功能零 API 密钥。**

<br>

<p>
  <a href="#安装">安装</a>&nbsp;&nbsp;|&nbsp;&nbsp;<a href="#快速入门">快速入门</a>&nbsp;&nbsp;|&nbsp;&nbsp;<a href="#命令参考">命令列表</a>&nbsp;&nbsp;|&nbsp;&nbsp;<a href="#参与贡献">参与贡献</a>
</p>

<br>

<!-- Feature Badges -->
<p>
  <a href="https://github.com/7onez/cti-expert"><img src="https://img.shields.io/badge/version-2.12-0080ff?style=for-the-badge&logo=semver&logoColor=white" alt="Version 2.12"></a>&nbsp;
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-00c853?style=for-the-badge&logo=opensourceinitiative&logoColor=white" alt="License: MIT"></a>&nbsp;
  <a href="#命令参考"><img src="https://img.shields.io/badge/commands-120+-ff6d00?style=for-the-badge&logo=windowsterminal&logoColor=white" alt="120+ Commands"></a>&nbsp;
  <a href="#技术目录"><img src="https://img.shields.io/badge/techniques-60-aa00ff?style=for-the-badge&logo=hackthebox&logoColor=white" alt="59 Techniques"></a>&nbsp;
  <a href="#安装"><img src="https://img.shields.io/badge/API_keys-none_for_core-00bfa5?style=for-the-badge&logo=shield&logoColor=white" alt="No API Keys for Core"></a>
</p>

<!-- GitHub Stats -->
<p>
  <a href="https://github.com/7onez/cti-expert/stargazers"><img src="https://img.shields.io/github/stars/7onez/cti-expert?style=flat-square&logo=github&label=Stars" alt="Stars"></a>&nbsp;
  <a href="https://github.com/7onez/cti-expert/network/members"><img src="https://img.shields.io/github/forks/7onez/cti-expert?style=flat-square&logo=github&label=Forks" alt="Forks"></a>&nbsp;
  <a href="https://github.com/7onez/cti-expert/releases"><img src="https://img.shields.io/github/downloads/7onez/cti-expert/total?style=flat-square&logo=github&label=Downloads&color=brightgreen" alt="Downloads"></a>&nbsp;
  <a href="https://github.com/7onez/cti-expert/issues"><img src="https://img.shields.io/github/issues/7onez/cti-expert?style=flat-square&logo=github&label=Issues" alt="Issues"></a>&nbsp;
  <a href="https://github.com/7onez/cti-expert/pulls"><img src="https://img.shields.io/github/issues-pr/7onez/cti-expert?style=flat-square&logo=github&label=PRs" alt="Pull Requests"></a>&nbsp;
  <a href="https://github.com/7onez/cti-expert/commits"><img src="https://img.shields.io/github/last-commit/7onez/cti-expert?style=flat-square&logo=github&label=Last%20Commit" alt="Last Commit"></a>&nbsp;
  <a href="https://github.com/7onez/cti-expert"><img src="https://img.shields.io/github/repo-size/7onez/cti-expert?style=flat-square&logo=github&label=Size" alt="Repo Size"></a>&nbsp;
  <a href="https://github.com/7onez/cti-expert/graphs/contributors"><img src="https://img.shields.io/github/contributors/7onez/cti-expert?style=flat-square&logo=github&label=Contributors" alt="Contributors"></a>
</p>

<!-- Language Selector -->
<p>
  🇬🇧 <a href="README.md">English</a>&nbsp;&nbsp;·&nbsp;&nbsp;🇻🇳 <a href="README.vi.md">Tiếng Việt</a>&nbsp;&nbsp;·&nbsp;&nbsp;🇨🇳 <a href="README.zh-CN.md"><b>中文</b></a>
</p>

<br>

<sub>作者 <a href="https://www.linkedin.com/in/hieu-minh-ngo-hieupc/"><b>Hieu Ngo</b></a> &bull; <a href="mailto:hieu.ngo@chongluadao.vn">hieu.ngo@chongluadao.vn</a> &bull; <a href="https://chongluadao.vn">chongluadao.vn</a></sub>
<br>
<sub>核心贡献者 &bull; <a href="https://github.com/Zeroska"><b>Zeroska</b></a> &bull; <a href="mailto:khuong.nguyen@chongluadao.vn">khuong.nguyen@chongluadao.vn</a></sub>

</div>

<br>

---

<br>

## 🤝 赞助与支持方

<div align="center">

**CTI Expert 完全开放构建。以下机构以数据、工具和一线调查经验支持本项目。**

</div>

| 支持方 | 他们带来什么 | 在工具链中的位置 |
|--------|--------------|------------------|
| [**Rexxfield**](https://rexxfield.com) | 自 2008 年起从事网络犯罪调查与受害者侧办案——本技能的办案流程与归因标准正是以其实战方法论为蓝本 | 调查方法论 |
| [**APWG**](https://apwg.org) | 反网络钓鱼工作组（Anti-Phishing Working Group）——全球跨行业的反钓鱼与电子犯罪联盟，也是 [eCrime 研究研讨会](https://ecrimeresearch.org)的主办方；本工具箱有八项技术以该研讨会 2026 年的论文为依据 | 钓鱼检测器（ClickFix、域名存活、钓鱼工具包指纹、可见性感知 HTML、PhishTrace、APK 权限范围）· `/threat-model` AAM 叠加层 |
| [**Hudson Rock**](https://www.hudsonrock.com) | 信息窃取器感染情报——哪台主机泄露了哪些凭据、在什么时间 | `/breach-deep` · `/stealer-log` |
| [**ParanoidLab**](https://paranoidlab.com) | 覆盖论坛、交易市场与私密 Telegram 的暗网、初始访问代理（IAB）与窃取器日志监控 | 暗网采集与研判 |
| [**ANY.RUN**](https://any.run) | 交互式恶意软件沙箱 + **TI Lookup**——从加壳样本中获取沙箱实测的 C2 与真实端点 | `/binary` · `/hash-id` |
| [**ZETAlytics**](https://zetalytics.com) | 具备罕见地理多样性的全球被动 DNS——历史解析与同址共存枢轴 | `/webpivot` · `/cti-pivot` |
| [**IntelX**](https://intelx.io) | Intelligence X——粘贴站、泄露库、暗网与 phonebook 选择符检索 | `/webpivot` · `/email-deep` |
| [**Shodan**](https://www.shodan.io) | 互联网主机与服务情报——开放端口、Banner、标签与已知 CVE，经 InternetDB 被动优先获取 | `/webpivot` · `/appliance-scan` · `/cert-pivot` |
| [**Censys**](https://censys.com) | 全网主机与证书扫描——服务器侧视角；返回同一叶证书上的每个主机（免费版即可用） | `/censys` · `/cert-pivot` |
| [**URLScan.io**](https://urlscan.io) | 被动网站扫描——页面提供了什么、与谁通信，无需触碰目标即可抓取 | `/webpivot` · `/impersonate` |
| [**SerpApi**](https://serpapi.com) | 搜索引擎 + Google 广告透明度结果 API——谁**付费**引流，以及多引擎 dork 结果 | `/serp` · `/search-pivot` |
| [**GrayHatWarfare**](https://grayhatwarfare.com) | 开放云存储桶与暴露文件检索（S3/Azure/GCS/Spaces）、短链接语料库（goo.gl/bit.ly 短链背后的历史长 URL）与公开 git 语料库（提交者、代码中的令牌、泄露密钥文件）——评级为**暴露**，并非同一运营者枢轴 | `/grayhatwarfare` · `/secrets` · `/docleak` · 在 `pipeline open` 中按 apex 自动执行 |
| [**Social Links**](https://sociallinks.io) | OSINT 调查平台——覆盖社交媒体、区块链与暗网的 1000+ 方法（SL Professional / Crimewall、Maltego transforms） | OSINT 方法论与数据 |
| [**Validin**](https://validin.com) | DNS + 证书 + favicon + 响应体哈希汇于一张图谱——被动 DNS、子域枚举、反向 IP 与主机响应哈希枢轴（免费 Community 密钥） | 已原生接入 `/webpivot`（域名查询、信誉、按证书与 favicon 反查主机）· MO-neighbour 数据源 · `/cti-pivot` |
| [**Netlas**](https://netlas.io) | 独立的互联网资产索引——一把密钥背后的 DNS、扫描响应、WHOIS 与证书四个集合；`domains a:<origin-ip>` 可把一个未经 CDN 的源站反查到每个 apex 并附带日期 | `/webpivot` MO-neighbour 数据源 · `intel.py netlas` · 套餐权益探测 |

> [!IMPORTANT]
> **ANY.RUN：查询只读；配置密钥后的案件运行会自动提交文件。** `/cti` 将发现的 APK/安装包下载到 `cases/<case>/bin/` 并进行静态分析；若已设置 `ANYRUN_API_KEY` 且本次运行允许花费配额，则通过默认私有的沙箱客户端提交每个完整文件。`--free-only`、案件 `no_spend`、默认的 `loop`（除非使用 `--full`）及敌对/禁止直接接触目标的态势均会阻止提交；套餐检查与隐私回读仍然生效。仅有公开任务权限的账号会被拒绝，除非另设 `ANYRUN_ALLOW_PUBLIC=1`；公开任务全球可见且不可撤销。直接调用 `anyrun_submit` 仍须逐次确认，并需设置 `HARNESS_ALLOW_SUBMIT=1`。详见 [`SKILL.md`](SKILL.md)。

<sub>此处列出仅表示对本项目的支持，<b>不</b>意味着上述机构与本工具存在任何隶属、背书或认证关系。上表标注的集成均为可选且需要 API 密钥——<b>所有核心技术在零密钥情况下依然可用</b>。请始终遵守各提供方的服务条款。本技能所依赖的开源项目与免费公益服务的完整清单见<a href="#-致谢与鸣谢">致谢与鸣谢</a>。</sub>

<br>

---

<br>

## 什么是 CTI Expert？

一个 **Claude Code 技能**，把 Claude 变成一名训练有素的网络威胁情报与开源情报分析师。它以 **120+ 条命令**、**60 种技术**执行结构化情报收集 —— 核心功能无需任何 API 密钥。若想充分发挥能力，把你自己的**免费*或*付费** API 密钥写入技能的 `.env` —— 每个密钥都会被**自动检测**并解锁更高层级的访问（例如 Wigle、VirusTotal、URLScan.io、Shodan、Censys、SecurityTrails、WhoisXML）。

> [!TIP]
> **默认无密钥，有你的密钥则更强。** 每一项核心技术都能零密钥运行。把任意免费或付费密钥放入 `.env`（或运行 `/apikeys set <service> <KEY>`），技能会自动检测并解锁更高层级的枢轴：反向 favicon→主机、被动 DNS、证书检索、兄弟域名发现。缺失或失效的密钥绝不会中断运行 —— 它只会降级为一条提示。配置指南：[handbook/api-keys.md](handbook/api-keys.md)。

> [!TIP]
> **一个技能，两个层次。** cti-expert 是*广度采集器* —— 撒下大网（`/sweep`、`/webpivot`、`/subdomain`、`/username`、`/email-deep`…）。仓库内还内置了一条*深度流水线*（`intel_engine/`），把原始采集变成一个真正的案件：持久化知识库、带版本的案件、跨案件关联，以及经过校准的研判。整个流程读起来像一句话 —— **广泛采集 → "这个运营者以前见过吗？" → 聚类 → 过滤误报 → 研判。** 无需任何外部配置：后端解析为 `SELF`，**自 v2.9 起，内置安装器（`scripts/install.{sh,ps1}`）会自动配置深度层**（手动兜底：`uv venv && uv pip install -r requirements.txt`）。架构说明：[connectors/intel-backend.md](connectors/intel-backend.md)。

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

<br>

---

<br>

## 新功能 —— 尚未发布（下一版本）

> **这一版让分析师的判断可以被检验。** 已发表的研究与情报技艺变成写明局限的操作规程，身份主张必须沿阶梯逐级攀升，每一份支撑发现的采集都带有保管记录，报告也补齐了组织风险评估所需的章节——按领域的风险、供应商与合作方暴露、威胁事件，以及一份诚实列出"已查、无结果"的清单。新的采集器依旧是被动的：`/suppliers` 只读取案件已存储的原始数据，`/appliance-scan` 从不接触目标。

| 类别 | 新增内容 | 详情 |
|------|---------|------|
| **以研究为基础的情报技艺** | 19 篇论文加上 Heuer 的 *Psychology of Intelligence Analysis*，改写成规程并落到负责该主题的模块 | 每个思路都写成 触发条件 → 步骤 → 混杂因素 → 弃权条件；`[Pxx …]` 文字复述来源，*(adaptation)* 标注 cti-expert 的应用方式，论文中引用的数字只描述该论文的数据集——绝不是案件阈值。落点：`handbook/analytic-standards.md` 中的 ACH（8 步）+ 偏差检查 B1–B10；新增的 [`handbook/intrusion-modeling.md`](handbook/intrusion-modeling.md) 中的 Diamond 事件、活动线程／活动组、按痛苦金字塔（Pyramid of Pain）排序的枢轴优先级与 ATT&CK 映射局限；`fx-dns-cert-history.md` §2.6–2.7 中带混杂因素的被动 DNS 恶意性检查与**时间枢轴规则**（仅在时间窗重叠时才建立共解析关联）；`domain-advanced.md` 中作为线索生成器的 NXDOMAIN/DGA 分诊，以及从独立观测点重建僵尸网络／C2 资产群；暗网测量、评价与别名关联的局限；链上证据阶梯。与来源相矛盾的旧建议已在同一轮中修正——例如：共用的用户名不再被解读为同一个人（主张阶梯），"IDENTITY CONFIRMED (87%)" 改为单一的可能性术语，Jaccard > 0.35 不再算作"强作者关联"，钱包只有在向服务集群之外支出后才算运营者级别，同一 IP 上的两个域名意味着共享基础设施而非共同所有，`maliciously_registered` 是有待佐证的首要假设，而不是"可以安全聚类"。每个来源、阅读状态与落点见 [`docs/research-sources.md`](docs/research-sources.md)。没有实现任何论文的分类器 |
| **身份主张阶梯** | 同一用户名 ≠ 同一个人——四个层级，各有自己的证据门槛 | `username-osint.md` §7：**L1 字符串 → L2 控制者 → L3 个人 → L4 具名身份**。用户名稀有度分级（GENERIC / MODERATE / RARE——绝不是逐个用户名的概率）现在在 `pivot_suggest` 中为用户名枢轴的优先级设上限（常见 → 低，稀有 → 高；`scripts/references/handle_rarity.json`）。局限写在规则里：文体计量只能在给定候选集中排序，图拓扑关联会误配邻居节点，养号或转卖账号的历史不等于其当前控制者 |
| **证据保管链** | 支撑发现的采集会被哈希、封存并记账 | 只追加、哈希串链的 `cases/<case>/evidence/custody.jsonl`（`utc`、`action`、`actor`、`item`、`sha256`、`note`、`prev`）。`/screenshot --verify` / `capture_evidence verify=true` 依据**为其记录的首个摘要**重新哈希采集，并将其**封存**为只读（不一致即为 TAMPERED，绝不封存）；`working_copy=true` 复制到 `evidence/work/`；`fixity_sample=N [seed=S]` 随机抽样重新哈希；人工移交通过 `wp_capture.py --custody transfer\|export\|cite`，且只能在案件范围内。输出带有 `custody_head`（`SHA256:COUNT`）：请另行保存，并用 `--check-log --expected-head` 核对，以发现被截断或改写的日志末尾。每张截图记录 collector（除非设置 `CTI_COLLECTOR`，否则为按案件加盐的化名）、persona、egress_ip、clock_sync 以及浏览器／工具版本。新增 [`handbook/collection-preservation.md`](handbook/collection-preservation.md)，基于 **Berkeley Protocol**（OHCHR 2022）：采集前风险检查、逐项采集字段、三段式核验。案件存储之外的临时 `--outdir` 采集没有保管日志，也不会被封存 |
| **STIX 2.1 合规 · TLP 2.0** | IOC 包遵循 OASIS 规范；所有标签都是 FIRST TLP 2.0 | STIX 导出器（`generate-cti-iocs.py`）输出 SCO UUIDv5 id、毫秒级 `Z` 时间戳、indicator 必填字段、可解析的引用以及官方 TLP 2.0 标记 id（由本地合规测试检查）。TLP 2.0 全面统一——IntelReport、`/report`、`/misp-export`、STIX 标记：`clear` · `green` · `amber` · `amber+strict`（仅限接收方组织）· `red`；CLEAR 取代 WHITE。STIX 与 MISP 标记取案件各字段中最严格的一个，无论是否带 `TLP:` 前缀；无法识别的标记会中止导出，除非用 `--tlp` 明确指定；RED 案件需要 `--allow-red`；显式 `--tlp` 比案件标记更宽松时需要 `--allow-downgrade`（仍会打印警告） |
| **关系卡片图** | 对象与谁有关联，以中心加面板的图形呈现 | 对象位于顶部，下方是分组的卡片面板——姓名、角色、日期、国家代码标签、关系标签、Admiralty 徽章；**虚线 = 主张未确认**。house 报告绘制**人员**图（`subject_profile` + `relationships` 行）、**威胁态势**图（`actors`，按类型分组）和**供应商**图（`cases/<id>/suppliers.json`）——仅在有相应数据时绘制——这些图也随 REPORT.json / HTML / DOCX 一并输出。卡片文字经过报告的清洗／遮蔽，并会去除邮箱、电话和出生日期等模式（基于模式匹配，并不保证完全匿名）；`--mask` 会把人名缩为首字母。独立运行：`card_map.py spec.json -o map.svg --png map.png [--mask]` |
| **按领域的组织风险** | `/exposure --model organisation`——十个领域，每个由分析师评分 | affiliates · impersonation · edge · insider · personnel · actors · credentials · suppliers · mail_dns · code_docs，每个领域 **可利用性 0–3 × 危害 0–3**（危害为 3 时必须给出理由）→ 领域分 0–10；总分 = 已评分领域的平均值，Critical ≥8 · High ≥6 · Medium ≥4 · Low，P1 7 天 / P2 30 天 / P3 90 天。未评分领域列为覆盖缺口（不足一半时告警），不同覆盖度之间绝不比较。`--case` 写入 `cases/<id>/exposure_organisation.json`，即报告的 `risk_assessment`（总体风险在高管摘要，评分尺度在方法章节，暴露图表在发现章节）。这是分析师判断，不是概率 |
| **新报告章节** | `/report-sections` 承载组织、威胁与人员数据块 | 每节仅在有数据时渲染：`key_findings` {n, finding, severity, priority} 在高管摘要；合作方暴露——`affiliate_exposure` {org, country, infected_hosts, latest_infection, stealer_family, portal} 与带 **"N 项中 K 项已证实"** 计数的 `leak_claims`；`threat_events` {event, start, end, location, why_it_raises_risk, local_legal_notes, grade}；`email_services` {email, service, evidence, date} 在发现章节；`usernames_to_reserve` {platform, handle, available\|taken_by_other\|reserved} 在建议章节；`negative_checks` 以 **"已检查——无发现"** 呈现在已检查来源中 |
| **供应商暴露** | `/suppliers`——根据案件已采集的数据绘制对象的供应商图谱 | TXT 验证令牌、SPF include、MX、NS、**CNAME 链**（`artifacts.cnames`，来自对已采集主机运行的 `wp_recon.detect_cnames`；apex 下猜测的 `www`/`sso`/`mail`/`status` 仅在组织类案件中查询——这些查询对目标的权威 DNS 可见）、证书签发者与同站文档元数据 → `cases/<id>/suppliers.json`（high/medium/low）。随后逐供应商做泄露 / KEV / 窃密木马检查，并绘制供应商卡片图。供应商是对象的一种关系，绝不是运营者关联；`--kb` 只写入事实。技术：[`techniques/fx-supplier-exposure.md`](techniques/fx-supplier-exposure.md) |
| **`/appliance-scan`** | 被动的边界／VPN 设备扫描——从不接触目标 | Shodan InternetDB 无需密钥且最先运行；有密钥时运行 Shodan host / Censys，但只针对 InternetDB 显示了目录内产品、端口或标签的 IP，最多 4 个 IP，并在消耗前打印预计额度（`--free-only` 或范围 `no_spend` 下跳过，计费调用记账）。从 CPE 与已存储的 banner 识别 Citrix/F5/Cisco ASA+Expressway/Ivanti/FortiGate/PAN-OS/Exchange 及同类设备 → CISA KEV 家族匹配 → **已核实**公告发布后的补丁滞后天数（没有来源 URL 的条目被忽略；可用 `--advisory` 自行提供），以及索引中的运行时长 → "自某日起未重启"，附 497.1 天回绕说明。仅当分析师确认版本（`--version-confirmed`）且已核实的公告显示其低于某个 KEV CVE 的修复版本时才判 **CRITICAL**；从 CPE 或索引读到的版本始终为 **TENTATIVE**，只有分支号的版本（`13.1` 对比修复版 `13.1.49.15`）记为 `branch_only`，绝不判为修复前版本。从不说"存在漏洞"；`/case` 不会自动运行它；`--case` 写入 `cases/<id>/appliances.json` |
| **评估卫生 · 判断类测试夹具** | 任何"某方法有效"的主张都需要一张评估卡 | [`docs/evaluation-hygiene.md`](docs/evaluation-hygiene.md)：安全领域机器学习的十个陷阱（Arp 等）变成规则——按时间切分、说明基础比率、设置基线；没有评估卡 → 该主张只是未经检验的启发式，"未评估"胜过给出一个数字。来自 CTIBench：基准分数 ≠ 案件准确率、引用证据片段、弃权作为可计分结果。五个合成判断夹具（TTP 必须附片段、行为体被遮蔽时弃权、共享基础设施 ≠ 运营者、时间留出集、由代码根据向量计算 CVSS）由 `claim_scorer.py` 计分——**仅限本地**，不随仓库发布 |
| **Actor Threat Score** | `/exposure --model actor`——一个行为体针对一个组织，0–1 | intent / capability / sectoral_reach / org_exposure 以 0.25 为步长，每项都要有理由（intent ≥ 0.75 必须引用证据）；Opportunity = 0.6·reach + 0.4·exposure；Score = 0.5·I + 0.25·C + 0.25·O；**Intent 下限规则**（I = 0 → 0）。分档 Critical ≥ 0.85 / High ≥ 0.60 / Medium ≥ 0.35 / Low ≥ 0.10 / Negligible（需书面理由），每档都有常设防御姿态和复审日期。`--case` 保存 `cases/<id>/actor_scores.json` 及重新评分历史（无理由的变动 > 0.10 会被标记）。这是针对该组织的线索，绝不是归因；是分析师判断，不是概率。改编自 MIT 许可的 Packt 配套仓库 *Advanced Cyber Threat Intelligence and Hunting*（2026）——见 [`docs/research-sources.md`](docs/research-sources.md) |
| **Severity Tier Matrix** | `/exposure --model tier`——威胁严重度 × 暴露面 → P1–P4 | P1 7 天 / P2 30 天 / P3 90 天 / P4 仅跟踪；**P1 需要两个轴同时满足**，**任何事项都不会自动关闭**。`--case` + `item=` 保存 `cases/<id>/tier_log.json`，每次重新定级都必须写明触发条件。关键发现接受 **P4**（"仅跟踪——无截止日期"）；路线图仍为 P1–P3。规则见 `handbook/severity-tiers.md` 与 `analysis/weight-engine.md` §10（同一 Packt 配套仓库） |
| **新兴威胁响应流程** | 针对受保护组织，回应 CVE、厂商公告、攻击活动、行为体画像或供应链触发事件 | [`workflows/wf-emerging-threat.md`](workflows/wf-emerging-threat.md)：Admiralty 分级的受理、轴 1 → 临时定级、五维暴露面（被动可见 vs 由使用方掌握）、轴 1 × 轴 2 定级（`/exposure --model tier --case`）、先出 Threat Advisory 再出 house 报告 Threat Assessment、狩猎包、`cases/<id>/distribution.jsonl` 中的签收确认、+7/+30 天复跑（同一 Packt 配套仓库） |
| **行为体威胁画像报告** | 在发现章节之后加一章 **Actor Profile**——house 报告、REPORT.json、HTML 与 DOCX 按相同顺序呈现 | 报告块中的 `actor_profile`（名称、别名、归因 {assessment, likelihood term, confidence, dissent}、活动时间线、意图、能力、受害者画像、人设/OPSEC、节奏摘要），以及 `claim_confidence`、`pivot_opportunities`、每个 ATT&CK 战术一行的 `playbook`、`hunt_hypotheses`（HH-nn）和 `telemetry_priorities`，并附推导出的 ATT&CK 覆盖表。归因始终打印 ICD-203 可能性术语与置信度，**每一条异议都会显示**。Threat Score 只从 `actor_scores.json` 读取——是线索，绝不是归因。Lint 会标记：缺少可能性或置信度的归因、没有证据的意图、没有来源的 High 主张、没有遥测的狩猎假设、没有证据的 playbook ATT&CK id，以及处于 P4 的 Critical 关键发现。合成示例：`handbook/report-template.md` |
| **运营者作息节奏** | `case_timeline --tempo`——运营者何时工作，仅作线索 | 证据账本中的 `operator_tempo`：只统计**运营者自主选择**的时间戳的 UTC 小时 × 星期直方图（非机器人的提交作者时间、运营者的发帖／消息／面板事件、手动签发的证书、注册——ACME 证书、爬取、扫描、观测窗口和只有日期的时间戳会被剔除并注明原因），本地周一至周五 09:00–18:00 时段包含最多事件的 UTC 偏移、第二节奏标记、少于 30 个事件 / 10 个不同日期时标为 `insufficient`，以及混杂因素。绝不用于归因、聚类或知识库边（"与 UTC+N 工作时间相符——线索"；`handbook/intrusion-modeling.md` §10） |
| **狩猎包库** | 67 条已发布的狩猎查询，**只链接、绝不复制**，供掌握遥测的使用方使用 | `intel_engine/IntelAnalysis/references/hunt_packages.json` 为 Packt 配套仓库中的 ES\|QL / EQL / KQL / Sigma / SPL 查询建立索引，固定到一个提交，分为 13 个 ATT&CK 战术组——每条都附 ABLE 假设、CAR 风格遥测、前置条件、方法与误报说明。按 ATT&CK id → 战术 → 使用方的遥测来挑选；每条查询都要在使用方环境中用其自身数据的基线验证，cti-expert 从不运行它们。包含 **Time-Terrain-Behavior** 多样性评分及其面向机器速度活动的速度扩展。规程：`workflows/wf-threat-analyst.md` Phase 5 |
| **REA 6.9.0** | 二进制深度静态分析层的固定版本从 6.7.0 升至 6.9.0 | `/binary` 默认运行 REA（仅静态命令；`rea-agents@6.9.0` 需手动安装，Node ^22.23.4 / ^24.22.1 / >=26.12.1；`--no-rea` / `rea=false` 可跳过）。**Go 二进制**（PE、ELF、Mach-O）现在还会把内嵌的**字符串字面量**（`inspect-go-binary --include-string-literals`，上限 2000，引用为 `go string @<file offset>`）送入 IOC 扫描，因此编译进 Go 程序的 URL 会成为**线索**；含点号的字面量只有带 scheme、`@`、`host/path` 或 `ip:port` 时才计入，Go 运行时名称不会被误读成主机。REA 6.9.0 的新错误格式（只有 `code`/`category`、没有结果、exit 1）会被报告为错误，而不再被误读为一次成功运行 |
| **Yamato Security 狩猎移交** | 第二个**只链接**的狩猎索引，供掌握 Windows 或云日志的使用方使用 | `intel_engine/IntelAnalysis/references/hunt_rules_yamato.json` 把 **389 个 ATT&CK 技术**映射到 Yamato Security 的 Sigma 规则——**hayabusa-rules**（Windows 事件日志）与 **suzaku-rules**（AWS / Azure / M365 / Google Workspace），两者均为 DRL 1.1，任何共享的规则或报告的命中都保留每条规则的作者——外加 **187 个 Senrigan 狩猎**（AGPL-3.0：CloudTrail、Suzaku-timeline、VPC Flow Log）。Sigma 关联文件中的每一个文档都被索引，且都是有效的 `hunt_package_ref`。只有标题与元数据——**不含检测逻辑**。由使用方在自己的日志上运行 Hayabusa / Takajō、Suzaku 或 Senrigan；cti-expert 从不打包或运行它们 |
| **Windows 日志基线** | "使用方到底有没有记录这类日志？"——在任何狩猎之前先回答 | `intel_engine/IntelAnalysis/references/telemetry_baselines.json` 把每项遥测需求映射到对应的 Windows 审核子类别、Windows 默认值、Yamato、Microsoft 与 ASD 基线的设置，以及最小日志大小——改编自 Yamato Security 的 EventLog-Baseline-Guide（MIT，已固定版本）。行为体画像的 `telemetry_priorities` 行可带 `baseline_ref`，在所有报告输出中打印为 "— Windows audit setting: <name> (<event IDs>)"；无法解析的 ref 只是 lint 警告，绝不导致失败。新兴威胁流程（`wf-emerging-threat.md` §2、§3.4）的检测暴露检查就从这个问题开始 |
| **`--passive` 只读存档** | `cti --passive` 不再向目标发送任何请求 | 域名管道现在用 `pivot_extract --no-live` 采集：页面内容只来自 Wayback 存档与已存的 urlscan DOM；不直连抓取、不渲染、不爬取、不探测、不下载资源、不做 Save-Page-Now 或 urlscan 提交。CT、被动 DNS、WHOIS/RDAP 与扫描语料照常运行。范围标为 hostile / no-direct-contact 的案件在 `open`/`loop` 时也只经代理出口或存档采集，绝不直连 |
| **误报护栏** | 又四种"看似属于对象其实不是"的扫描结果 | **Soft-404：** 正文与首页相同（CDX 摘要/长度或传入的基线）的敏感路径命中记为 `soft404_baseline`，不算发现——Quarry 的路径命中同样处理。**DMARC 放错位置：** 发布在裸域名上的 `v=DMARC1` 标记为 `dmarc_misplaced`，按无策略评级。**轮换云地址：** AWS/GCP/Azure 弹性或负载均衡地址上的主机名标签或暴露服务，只有同一次观测出示的证书写有案件主机时才归属对象；客户自定的负载均衡名是事实，绝不是边。**手动重签证书：** 托管证书在续期周期之外被替换，记为 `cert_manual_reissue` 时间事件，仅作佐证 |
| **报告质检** | 与所概括报告相矛盾的简报会被标出 | `report-sections lint-brief BRIEF.md --report REPORT.md`：关键判断被以不同的可能性/置信度复述或结论被反转、低于点名门槛的 `candidates` 行被点名或附带电话/邮箱/地址、来源声明没有来源、非标准评级说明。`lint-prose`：带评级却无可链接来源列的表格、超过 40 词的句子、未解释的缩写、中点、处理标签——house 报告会对自身运行两者。拆分的 Admiralty 评级（`B2 (website: A1)`）原样保留，绝不取平均。新增章节 `exposed_services`（逐条处理扫描告警）与 `missing_evidence`（可了结每个未决判断的记录） |
| **投资尽职调查** | 隐身初创公司及其未具名创始人 | `tpl-due-diligence.md --focus investor`：声明与记录对照、空壳初创警示矩阵、索取文件清单及每项可确认的内容、7/30/90 天跟进。`email-osint.md` 带反向对照地预测团队邮箱；`username-osint.md` §7.7 在低于点名门槛时保持候选人匿名；登记处技巧（按档案号推定成立日期、拒绝访问的登记处列为人工检索、阴性结果也是结果）与注册商/注册局到期日差异 |
| **越南语报告** | 每份越南语交付物都按 `bao-cao-tieng-viet` skill 撰写 | 语体、数字/日期格式、术语首次出现时的解释与 *Thuật ngữ* 附录来自 [tadyuh76/bao-cao-tieng-viet](https://github.com/tadyuh76/bao-cao-tieng-viet)（MIT，配套安装）；`--lang vi` 渲染会运行其 `kiem_tra.py` 并保存 `<stem>.kiem_tra.json`。越南检索笔记：判决公开门户的限制、CCCD/CMND 结构、按证件号查税号、获许可的多层次销售名单，以及绝不使用社保查询（会向对象发送验证码） |
| **完整报告 + 执行简报** | 每次导出都同时提供完整报告及其执行简报，格式相同 | 简报**派生自**已定稿的完整报告（`report_brief.py`），从不单独撰写：结论、关键判断（可能性与置信度用词完全一致）、关键发现、证据局限与建议——去除链接、引用、评级代码、来源列与附录，结尾指向完整报告，并用 `lint-brief` 与完整报告核对。`house-report` 在 `CTI-REPORT-…` 旁写出 `CTI-BRIEF-<case>-<date>.{house.md,pdf,docx}`（`--no-brief` 可跳过）；`generate-cti-docx-hybrid.py` 写出 `<out>-BRIEF.docx/.pdf`；`scripts/generate-cti-brief.py <full .md> <stem> --format md\|pdf\|docx\|html\|all [--lang vi]` 用于手写报告与 HTML 路径 |
| **新 VPS 一键安装，全部最新版** | `bash scripts/install.sh --all` 在全新 Ubuntu 24.04、Debian 13 与 Ubuntu 22.04 上零失败完成 | **Node.js**：缺失或低于 REA 要求（^22.23.4 / ^24.22.1 / ≥26.12.1）时从 nodejs.org 安装最新 LTS；**Go**：缺失时从 go.dev 安装最新版，`GOTOOLCHAIN=auto` 满足需要更新工具链的工具；**Python** venv 3.12+（旧系统由 uv 提供 CPython 3.14；已有旧 venv 在旁重建并保留为备份，绝不删除）；**pandoc** 3.0+（在发行版旧版之前安装上游版本）。所有下载的归档（Node、Go、pandoc、gh、PhoneInfoga、TruffleHog）均与上游公布的校验和核对。npm 12 默认阻止安装脚本，仅 `camofox-browser` 获得 `--allow-scripts`（其脚本会下载并校验 Camoufox 引擎）。Amass 迁至 `owasp-amass/amass/v5`，Blackbird 迁至 `antoniaci/blackbird`。刷新 Python 依赖、uv 工具与公共后缀列表；CI 使用 `actions/checkout@v7`。house PDF 可在 pandoc ≥3.2 上构建（已修复 xcolor 选项冲突） |
| **REA 7.0.0** | 二进制深度静态分析层的固定版本从 6.9.0 升至 7.0.0 | 手动安装 `rea-agents@7.0.0`（Node ^22.23.4 / ^24.22.1 / ≥26.12.1；npm 安装脚本可保持阻止，仅 frida 需要）。REA 7.0.0 在记录超过 32 KiB 时只返回不含结果的摘要，因此 managed、Go 与 JavaScript 步骤传 `--detail complete`，`--no-retain` 使样本证据不进入 REA 缓存；仅有摘要的回复视为错误，绝不当作空结果。损坏或截断的样本（`failure_kind`）视为错误而非"不适用"。证据文件按 REA 新的 `subject.identity` 哈希命名。Dart `package:` 路径不再被误读为后端主机 |
| **渲染器全部最新** | Camofox 2.5.0、Pele 1.13.0、Archify 3.3.4、Diagram Design 已刷新 | **Camofox** 2.5.0（npm 包 `camofox-browser`，版本固定在 `intel_engine/WebPivot/references/camofox.json`；经带凭据的 http / https 代理出口，SOCKS 代理直接拒绝而不会改走直连）。**Pele** 1.13.0（sha512 固定；与外部相连的子图现在沿用父级方向，与 Mermaid 一致）。**Archify** 以 **Apache-2.0** 在 v3.3.4 重新内置（保留 NOTICE 与早期 MIT 授权；远程品牌图标抓取仍受限；关闭反馈页脚）。**Diagram Design** 已刷新：新强调色、4.5:1 文字对比度、按字符（含 CJK）计算文字宽度 |
| **唯一的浏览器引擎 —— Camofox** | 技能驱动的所有浏览器现在统一为一个引擎，默认安装 | [Camofox](https://github.com/redf0x1/camofox-browser) —— 一个封装 [Camoufox](https://github.com/daijro/camoufox) 的本地 REST 服务；Camoufox 是在 C++ 引擎内部伪造指纹的 Firefox 分支，能通过 Cloudflare 托管质询 —— 承担每一次 `--render`、`--solve-cf` 升级（先用 Camofox 更长的质询等待，**FlareSolverr** 作为兜底）、截图取证、渲染器级确认、Engage 以及 masothue / OpenCorporates 会话。安装脚本默认从 npm 安装（用 `NO_CAMOFOX=1` 跳过；`--headless` 参数已移除）；回环服务按需自动启动（`CAMOFOX_URL`、用于自建带密钥服务的 `CAMOFOX_API_KEY`、`CAMOFOX_BIN`）。保留 Camoufox 自身的 Firefox 指纹 —— 不覆盖 User-Agent；浏览器步骤只接受 http 代理，遇到 SOCKS 代理直接拒绝而不会改走直连；render_confirm 的剪贴板钩子在页面就绪后才安装（Camofox 没有 document-start 钩子）。分析员 CLI：`camofox` —— 参见 [`techniques/camofox-browser.md`](techniques/camofox-browser.md) |
| **`/filmot` —— 在 YouTube 内部搜索** | 找到字幕里*说出*某个选择器的视频，以及频道的改名历史 | [Filmot](https://filmot.com) API v1，一条命令加一个 MCP 工具（`filmot`），七种模式：`subtitles`（字幕——含自动字幕——说出某个账号名、钱包、域名（也包括念出来的形式，"example dot com"）、电话或邮箱的视频）、`titles`（标题／元数据搜索，**含不公开视频**）、`channel-lookup`、`channel`（频道资料以及以往的名称、账号名、简介和国家，附观察日期）、`channel-videos`、`videos`（元数据或原始字幕）和 `discover`。需要密钥（`FILMOT_API_KEY`，按月额度）：每次调用按公布价格记入额度账本，`--case` 用 `cases/<id>/filmot/` 中保存的副本回答重复查询、0 额度，`--free-only` 什么都不发送。`/cti` 循环会经每轮审批步骤，为 Telegram 账号名、钱包、案件自身的域名、电话、邮箱和用户名提供 `filmot.subtitles` / `filmot.titles`。命中只是一次**提及**——仅作为知识库事实，绝不成为边，也绝不点名运营者 |
| **自动更新** | cti-expert 在后台让自己的工具与依赖保持最新 | 每个入口——Claude Code 的 SessionStart 钩子、`scripts/backend/intel.py` 调度器（Codex、omp 及其他代理）和 MCP 服务器——都会检查 [`scripts/autoupdate.py`](scripts/autoupdate.py)。到期时（上次成功运行 24 小时后，失败运行 6 小时后），它以本机已在使用的可选组（`--go`、`--telegram`、`--ghunt`、`--camofox-mcp`）重新运行安装脚本，再在 `scripts/smoke-test.sh` 与 Bash 都存在时运行该冒烟测试，均以低 CPU／IO 优先级执行。同一时间只运行一次；3 小时上限会停止卡住的步骤及其启动的所有进程。日志位于 `intel_engine/MEMORY/autoupdate/`，状态位于 `intel_engine/MEMORY/autoupdate.json`；下一次会话的启动提示会报告结果并引用失败的行。锁定版本（Camofox、Pele）只会更新**到锁定版本**，不会越过；REA 需手动升级，技能自身的代码永远不会被 `git pull`。`python3 scripts/autoupdate.py status` / `now`；`CTI_AUTOUPDATE=0` 关闭（计划见 `scripts/references/autoupdate.json`） |
| **通过 HTTPS 查询 Spamhaus 黑名单** | 这个 IP 或域名**此刻**是否被列入——`/threat-check` 与 `/scam-check` 的首要 Spamhaus 来源 | Spamhaus Web Query Service（`SPAMHAUS_QUERY_KEY`）：IP 查询 **ZEN**（SBL、CSS、XBL、DROP、PBL）与 **AUTHBL**，域名查询 **DBL**（主机名及其可注册域名）与 **ZRD**（过去 24 小时内首次出现）。滥用列入计为一个信号；被劫持的合法域名的 DBL 列入也计分，并注明所有者是受害者；PBL 与 ZRD 只作备注。Spamhaus Intelligence API 仍是列入历史和信誉标签的后备来源，两者合计绝不超过**一个** Spamhaus 信号——部分基于 abuse.ch 数据构建的列入不会与 abuse.ch 的命中重复计数。返回码定义在 `scripts/osint/references/spamhaus_wqs.json`；密钥被拒为 `unavailable`，绝不当作"未列入" |
| **REA 7.2.0** | 二进制深度静态分析层的固定版本从 7.0.0 升至 7.2.0 | 手动安装 `rea-agents@7.2.0`，Node 版本范围不变。`/binary` 结果不变：ELF、PE、Mach-O、.NET、Flutter APK 与 `.asar` 样本的输出与 7.0.0 相同 |
| **更安全的采集，新增免费来源** | 技能现在也保护*你自己*，并多查询四个来源 | **安全：** 诈骗页面无法再把抓取器重定向到你的内网；启用代理后，DNS 查询也走代理；`/egress-report` 显示案件暴露了你的哪些信息；`/opsec` 输出真正的[检查清单](handbook/opsec-checklist.md)。**无需密钥的来源：** `/tor-history`（该 IP 当天是否为 Tor 中继）、`/threat-check` 中的 Feodo Tracker 与需手动启用的 OpenPhish、`/breach-names`，以及读取图片 Content Credentials 的 `/c2pa`。**Engage** 可完成已确认的注册：简单 CAPTCHA、临时邮箱或公共手机号，失败时向你询问 |
| **社区贡献** | 免费的页面源码搜索、Nano 钱包和第二个流量排名来源 | **ScanMalware**（`corpus-search` 路由 `scanmalware.source`，无需密钥）：查找哪些被公开扫描的页面包含某个套件字符串或文件名，因此仅用免费来源的运行也能搜索页面源码。命中只是 kit 级线索，绝不是所有者关联；没有命中也不代表该字符串未被使用。`crypto_balance` 支持 **Nano（XNO）** 余额。**`/traffic --netapi`** 仅在你要求时增加 NetAPI Top 1M；子域名按其可注册域名查询 |
| **社交帖子搜索与后端映射** | 查找谁在社交媒体上发布了某个账号、钱包或域名，以及页面实际调用了哪些服务器 | **`/social-search`** —— Reddit、TikTok 和 YouTube 使用免费来源（[Monid](https://monid.ai) 的免费调用、无需密钥的 [PullPush](https://pullpush.io) 存档），X、Telegram、Facebook、Threads、LinkedIn 和 Instagram 使用付费来源（Monid、[SocialListeningAPI](https://sociallisteningapi.com)）；[THINKPOL](https://think-pol.com) 的存档含已删除的 Reddit 帖子，需其付费套餐。`/cti` 也会自动运行：每个案件都用免费来源，有密钥且案件允许花费时才用付费来源。只是提及，绝不归因。**`/api-map`** —— 只打开一次页面，列出其加载时调用的后端；不点击、不重放任何请求。**Filmot** 链接现在也提供其第二个域名 filmot.org |
| **`/discord` —— 账号、邀请与服务器查询** | 查明一个 Discord ID、一个邀请（包括已失效的）或一个服务器背后是什么，以及哪些服务器提到某个品牌 | 免费且无需密钥：Discord 自身的邀请数据、[Disdex](https://disdex.io)、[JAPI](https://docs.japi.rest/) 与 [Lanyard](https://github.com/Phineas/lanyard)。[CordCat](https://cord.cat) 的免费密钥可按 ID 查询泄露记录（邮箱、IP、ASN、国家）；[DisDog](https://dis.dog) 的付费套餐可查曾用名、所在服务器与消息。[Disboard](https://disboard.org) 等目录通过搜索引擎检索。`/cti` 现在可直接接受 Discord ID 或邀请，并会解析网站所链接的邀请。只是线索，绝不归因。免费与付费的替代工具见 [`social-media-platforms.md`](techniques/social-media-platforms.md) §5 |
| **`/cti` 自动执行的内容大幅增加** | 文档中写明“自动”、此前却没有任何环节触发的查询，现在会在无人值守运行中执行 | 默认路径的完整运行现在也会枚举子域名、按证书搜索、检查公开存储桶并归类相关站点，并查询案件中的每个域名、IP、账号、文件哈希、AdSense 编号和应用编号：信誉、Microsoft 365 租户、邮件伪造风险、流量排名、账号是否存在、网页搜索、收款方、应用开发者、页面后端。后续轮次发现的主机也会得到免费查询。结果只是线索，绝不是归因；未应答的服务保持待办状态。注册账号、公开扫描和发布仍须先征得同意。详见 [`technique-activation.md`](handbook/technique-activation.md) |

<details>
<summary><b>v2.12 新功能</b></summary>

## v2.12 新功能

> **这一版让付费密钥真正开始干活——报告也能自己写出来。** v2.11 交付的是检测器。v2.12 把一份针对付费厂商的八项审计结论变成了实际行为（每条计费分支都有门控，且**按案件买一次**而不是按主机买一次），新增 **Netlas** 作为独立索引，把编辑级 PDF/DOCX 变成从案件目录**确定性拼装**出来的产物，并补上 ANY.RUN 文档里最后一处不诚实：引爆通路确实存在，而且被五道门控守着。

| 类别 | 新增内容 | 详情 |
|------|---------|------|
| **跨类型自动枢轴循环** | 每种选择器都是 frontier 节点；`/cti` 默认自动批准计费花费（`--review` 恢复逐轮的 digest 绑定批准） | 类型化节点（`selector_types` + `rungs.json` 的 owner/kit/neighbour）→ `case_state.propose` → 必选 Plan 阶段（只读 `PLAN_TOOLS`）→ 免费/urlscan 且 ≤ **N=25** 命中的枢轴自动跑，否则写入 `proposal.json` 由 `audit.gate` 门控——AUTO 模式下自动批准（`proposal.json` 与台账中记 `approved_by: auto`；`engage_account` · `webamon_scan` · `misp_publish` · `misp_push` 永不自动批准），`--review` 下走 `harness approve` · `case_approve` · TTY。调度 op `propose` + `corpus-search`（`corpus_search` 工具）。Assessment 增加可加字段 `kit_siblings` / `neighbours` / `mentions`——可采集、绝不归因。护栏：采集 ≠ 归因 |
| **MO-neighbour 枢轴** | 把未经 CDN 的源站反查到同址租户——且只在拿到注册人连接键时才播种 | `wp_mo_neighbours.discover` 通过 **Netlas · Validin · urlscan** 反查该资产群未经 CDN 的源站 IP（含 MX 源站），对每个候选 apex 做 WHOIS 核验，并分类为 `same_registrant`（仅限当前注册人邮箱/电话连接键——代理隐私记录**不**贡献电话）/ `same_mo`（参考数据策略）/ `unrelated` / `unverifiable`。**只有 `same_registrant` 才进入前沿播种**；同一 MO 的人设在报告中呈现为第 10 级的 *Related personas* 表（`--mask-personas` 可聚合）。批量托管守卫在任何花费*之前*触发；按源站加锁 + 磁盘缓存 + 按运行记账的 WhoisXML 账本跨采集器子进程生效，因此一个源站每案件只买一次。RULE 5 护栏完好：知识库只以 fact 写入，绝不成 edge，绝不成 `operator_lead` |
| **WHOIS 纪元 · urlscan Pro 生命周期** | 时间线现在知道在这个运营者*之前*是谁持有该域名 | WHOIS 历史是显式的 `--whois-history purchase`，限定于种子与聚类成员（渲染路径绝不购买）；house 报告渲染 **Registrant eras** 表（同日抖动折叠、注册商占位记录归类），并以当前纪元起点作为归档截图的截止点。urlscan **Pro** 提供主机名生命周期索引——A/NS 纪元、CT 与 zonefile 首见、遍历被截断时做左截尾——喂入时间视图；verdict 行仅在有信号时出现，API 密钥只发送给 urlscan.io |
| **套餐权益靠测量，不靠假设** | 测得为 *free* 的密钥会跳过那些注定 403 的调用 | `wp_capabilities.discover_plans` 每案件一次探测各厂商的**免费账户端点**（urlscan 配额、Netlas 套餐、SecurityTrails/DNSLytics 用量、IntelX `/authenticate/info`、Validin `/api/paths`），写入 `cases/<id>/capability_plans.json`；`enrich_live` 读取该存储，**仅在明确测得 `free` 时**才做门控——未知则保留那次有产出的调用作为探测本身。Censys 搜索自行记录其 verdict。探测失败只在本次运行报告、绝不冻结，下一进程会重新测量 |
| **Netlas 及其余厂商接线** | 每把已注册的密钥背后现在都有一个枢轴 | [`wp_netlas.py`](intel_engine/WebPivot/tools/wp_netlas.py)——覆盖 `domains` · `responses` · `whois_domains` · `whois_ip` · `certs` 集合的 Bearer 客户端（search、count、facet、反向 IP、plan），无密钥查询构造器 + web-UI 链接，记账，Cloudflare 安全 UA；`intel.py netlas ip\|ns\|spf\|domain\|san\|title\|plan\|raw`。实测：`domains a:<origin>` 在一个 32 域名的资产群上返回 **32 个 apex**（15 个成员 + 其他人设名下的同 MO 姊妹站）。同期：**SecurityTrails** DNS 历史纪元 + DSL 反向 WHOIS（与 WhoisXML 比对）、**DNSLytics** 反向 IP（使用独立的同址路由密钥）、**GrayHatWarfare** 暴露线索 + 报告小节、**Shodan** 证书/JARM 搜索、每案件一次的 **Censys** 证书搜索并带共享证书扇出守卫、**IntelX** 在 `pipeline open` 中自动触发（loop 仅在 `--full` 下；排除角色邮箱），以及 **Validin** 原生接线（域名查询、信誉、按证书与 favicon 反查主机）。前沿把所有者链接候选排在仿冒域之前 |
| **确定性拼装的 house 报告** | 编辑级 PDF/DOCX 不再需要模型来撰写 | `intel.py house-report <CASE-ID>` 从案件目录拼装 IntelReport 文档：第 I–XI 节、两套置信度标尺 + **ICD-203 × Admiralty 散点图**、关系图 + **实体关系图**、归因推理链、时间视图 + **注册热力图** + **域名 × 共享指标矩阵**（遵守 §2.5 误报控制并携带 WHOIS 连接键）、每个资产群主机一张**落地页截图**（经代理门控的出网；无法渲染的页面依次回退到最新的公开 **web-scan** 截图、再到 **web-archive** 快照——标注来源、按归档日期标日、早于当前注册的则标为*前任所有者的页面*）、逐域名**档案**、术语表、附录 **A–E**。按 Rule 12 洗掉工具/厂商/路径名；第三方经单一闸门遮蔽（[`scripts/cti_third_party_mask.py`](scripts/cti_third_party_mask.py)）。单一图源（[`scripts/cti_report_figures.py`](scripts/cti_report_figures.py)）同时供给 dashboard DOCX 与 house PDF，两份交付物不可能互相矛盾。`--no-screenshots` 完全离线；`--no-archive-fallback` 禁止替代截图 |
| **ANY.RUN：门控是真的，文档现在也这么说** | 引爆通路存在——在五道门控之后，每一道都是代码 | SKILL.md、README 提示框、`.env.example` 与密钥注册表曾声称"没有提交通路"。自带门控的层落地以来这就是错的。`anyrun_submit` 受以下门控：逐次提交确认（先以 `confirm=false` 取回**简报**——`tool_policy.json` 中数据驱动的 `approval_briefing` 例外现在允许这一步通过 MCP 审批门，文件不可读时 fail-closed 回到全门控）；**默认私有**，`public` 被拒绝，除非 `ANYRUN_ALLOW_PUBLIC=1` 给予*常设*授权，而且即便如此也只是一次显式、有记录的降级；**fail-closed 套餐检查**（`/user` 私有配额——为 0 即拒绝，任何声明都无法覆盖——否则看先前的私有任务，否则需 `--i-have-a-paid-plan`）；**提交后轮询式隐私回读**，撤回并标记仍落入公开的任务（任务超出等待时间时用 `verify-privacy <uuid>` 完成检查）；以及 harness 拒绝，除非 `HARNESS_ALLOW_SUBMIT=1`。`test_intelx_anyrun` §7b–7c 中 103 项打桩检查；`test_tool_gate` §2 钉住"简报放行 / 确认拒绝 / fail-closed" |
| **仓库卫生** | 代码树自检是否有粘贴进来的密钥 | `audit.sh` §5b 对每个被跟踪文件 grep 厂商密钥形态与 `KEY=value` 行——已证明对植入值会触发、对现有代码树保持干净，因此密钥只能存在于 `.env`。[AGENTS.md](AGENTS.md) 重写为跨代理的 *Repository Guidelines*。密钥别名注册表与每个工具的 `_secret()` 查询对齐并锁定（`tests/test_key_alias_registry.py`）；SecurityTrails / DNSLytics / CertSpotter 完成注册，能力横幅不再对它正在使用的密钥保持沉默。三张工作流图从当前源文件重新渲染——79 个 `@tool`、9 条命令、Netlas、带门控的 ANY.RUN |
| **每一条文档中的命令都是真的** | 26 条原先没有代码支撑的 SKILL.md 命令现在会解析到工具——或如实说明其身份 | 18 个优先无密钥的新 CLI，位于 [`scripts/osint/`](scripts/osint/)（`hash_id` —— 提交*前*区分 MD5 与 NTLM，`vuln_check`，`username_enum`，`phone_osint`，`github_osint`，`reputation_check`，`msft_recon`，`cn_recon`，`traffic_rank`，`sharelink_resolve`，`dork_builder`，`exposure_score`，`signature_scan`，`kb_crossref`，`case_drift`，`deep_profile`，`wifi_ssid` …）外加 8 个既有的 `scripts/webpivot/` 垫片（`cert_pivot`，`email_hygiene`，`wayback_fetch/harvest`，`rank_relations`，`sensitive_paths`，`pivot_suggest`，`crypto_balance`）注册为 `@tool` 与 `intel.py` 操作；每一行 SKILL.md 命令现在都点名其 **T2** CLI 与 **T1** 工具，或标注为 `[model]` / `[unimplemented]`。**79 个 `@tool`**，且 SDK 白名单锁定到带装饰器的集合（`test_tool_registry.py`）。聚类强制执行**双制品规则**：每个聚类携带 `corroboration`，仅共享一件制品的被标为 `LEAD ONLY`，绝不作为已归因资产群。内置引擎自身的测试现在跑在 `audit.sh` §9–10 与 CI 中——此前它们无处可跑 |
| **ChongLuaDao 进入流水线 · 子域名 · 统一超时上限** | 自有 feed 给每台主机打分，存活子域名加入案件，且没有任何调用会拖死一次运行 | `wp_cld.py` 在 `enrich_live` 内对每个已采集主机运行——黑名单裁决 + IoC 分析以**信誉事实**落地（绝不成聚类边），且 CLD WHOIS 是 **`.vn` 域名的主来源**。`subdomain_enum` 合并 subfinder（从 `.env` 自动取密钥）、amass、assetfinder 与 findomain，DNS 核验名称写入 `cases/<id>/subenum/<apex>.json`，前沿把**存活**的排入下一轮队列（主机商管线是事实，不是种子）。统一的每次调用上限——`CTI_CALL_TIMEOUT`，默认 **18000 s**，来自 `WebPivot/references/timeouts.json`（env → `.env` → references）——托住每一次 fetch、厂商调用、采集器与渲染器子进程，但在 harness 阶段内任何调用都不会越过阶段截止时间（`HARNESS_PHASE_TIMEOUT`，默认 18000 s，减 120 s）：超时调用会被连同整个进程组终止，工具返回错误；耗尽时间的阶段会被入库并标记为 `partial`，而不是整轮失败。原始 DNS/TLS 探测保留其快速失败边界，正在运行的 MCP server 在重启前保持其取值 |
| **可注册 apex · 房东 IP · 套件绑定器** | 前沿与知识库就何为 apex、哪类 IP 是房东达成一致 | 内置的 **Public Suffix List**（`public_suffix_list.json`，`wp_psl_update.py`）驱动单一 `_registrable()` 归约器，因此 `shop.id.vn` 与 `panel.co.uk` 在各处——前沿、入库、报告、Blueprint——都折叠到正确的 apex。`shared_hosting_max_cohosts`（12）是标记 IP 为共享/批量托管的**唯一**数字：其 `hosted_on` 边变为事实，聚类分区忽略它们，同址租户仅作为线索保留。扩展深度被锚定：与*上一跳*所有者链接的主机是 `related_hosts`，绝不成成员。抓取到的社交链接解析到**账号**——按网络的保留路径、第二段路由器以及库/厂商署名账号属于参考数据，裸平台 apex（`t.me`，`facebook.com`）绝不是 handle |
| **Blueprint 折叠到 apex 级** | 上百主机的资产群不再悄无声息地丢掉 HTML 报告的架构页 | Archify 的架构类型最多画 ≤ 12 个节点 · 18 条边，因此 [`cti_archify.py`](scripts/cti_archify.py) 现在**把主机折叠到其可注册 apex 之下**（`Estate · N hosts`），把长尾折进 `+N more apexes`，优先排列带发现的 apex，并把运营者枢纽放在中行、辐条上下分布。`CTI_ARCHIFY=1`（自动：能放下就全图，否则折叠）· `force`（最宽的 25 节点网格）· `0`；`--plan` 离线打印两种结果，每次 HTML 导出现在先确认 Blueprint 模式（步骤 C——`--yolo` 保持 Auto）。由 `tests/test_archify_blueprint.py` 锁定 |
| **`/cti` 覆盖所有编码代理** | 一步注册，把命令接入本机所有代理，而不只是 Claude Code | [`scripts/register_agents.py`](scripts/register_agents.py)（由 `register.sh` 调用）把 9 条命令注册到 **omp · pi · OpenCode · Gemini CLI · Qwen Code · Factory droid · Windsurf**，并把 `/cti` 安装为共享技能 `~/.agents/skills/cti`，供 **Cursor · Copilot CLI**（`/cti`）、**Codex**（`$cti` —— Codex 自 0.117 起移除了自定义提示词，因此旧的 `codex/cti-expert.md` 已删除）与 **ChatGPT 桌面应用**（`@cti`）使用。每个文件都是指向本克隆的指针存根，一次 `git pull` 即可同时更新所有代理。安装与 `--uninstall` 只触碰自己写入的内容 —— 带标记的存根，以及解析到本仓库的 `~/.claude` 符号链接 —— 绝不触碰你自己的同名命令或技能。由 `tests/test_register_agents.py` 锁定 |
| **无需浏览器的 Mermaid 图** | 用一个约 700 KB 的模块取代 mermaid-cli + Puppeteer + 无头 Chrome | IntelGraph 的 `render_mermaid.py` 现在用 [Pele](https://github.com/obsidianmd/pele)（MIT）在 Node 20+ 或 Bun 上排版每一张 Mermaid 图——标签是真正的 SVG `<text>`，没有 `<foreignObject>`，每张图约 3–70 ms。npm 版本固定在 `IntelGraph/references/pele.json`，经 sha512 校验后由安装器（默认安装，不再需要 `--all`）或首次渲染时下载到已 gitignore 的 `IntelGraph/vendor/pele/`（保存为 `pele.mjs`，任何 Node 20 都按 ESM 加载）。Pele 的 CSS 变量会解析为 house 主题（`theme.PELE_VARS`），因此 SVG 在 librsvg、cairosvg、pandoc 与 Word 中呈现一致；PNG 与矢量 PDF 依次由 `rsvg-convert`（librsvg，现为默认安装）→ 无头 Chrome/Edge → cairosvg 生成。这个顺序保住了节点类型图标（🌐 💬 📧）：cairosvg 用单一字体绘制标签，缺字的字形会被丢弃，所以它排在最后并会发出警告。`references/diagram.css` 与 mmdc 参数兼容层已移除，`render_mermaid.py` 不再接受 `--theme` / `--css` / `--no-css` / `--puppeteer-config` |

</details>

<details>
<summary><b>v2.11 新功能</b></summary>

## v2.11 新功能

> **eCrime 2026 后续批次 —— 先规划，再实现。** v2.10 研究批次中推迟的四个阶段现已作为无密钥、离线、带测试的模块交付（在 `plans/260826-1935-ecrime-2026-followup-analyzers/` 中规划，通过 `/ak:cook` 实现）。契约不变：`audit.sh` 中的零依赖测试、归因安全（RULE 5）。完整映射见 [docs/ecrime-research-integration.md](docs/ecrime-research-integration.md) §6。

| 类别 | 新增内容 | 详情 |
|------|---------|------|
| **APK 权限范围评分** | 从清单推断设备端欺诈能力 | [`scripts/apk_permission_scope.py`](scripts/apk_permission_scope.py) 对危险权限**组合**评分（无障碍+悬浮窗+短信 = 银行木马画像）—— 信号在于组合，而非单个权限，因此银行/杀软类应用不会被盲目标记；结论是**能力，而非罪证**。支持明文清单与二进制 AXML（UTF-8 与 UTF-16 字符串池；零权限解码降级为提示，绝不误报为"干净"）。扩展 BinaryPivot。源自 *"The 'Allow' Reflex"*（Kandagadla Srinivasamurthy、Dupuis —— 华盛顿大学）。参见 [`techniques/apk-permission-scope.md`](techniques/apk-permission-scope.md) |
| **套件模板归因** | 跨轮换主机识别同一套件谱系 | [`scripts/kit_template_fingerprint.py`](scripts/kit_template_fingerprint.py) 对 DOM 结构 + 收割表单字段集 + 资产骨架做指纹并给相似度分级 —— 但**商品化模板**（WordPress/Wix/Shopify）的匹配被判为*噪声*，而非同一运营者链接（§2.5 陷阱），且任何等级都不会自动合并。源自 Vicomtech 的*树状结构归因*论文。参见 [`techniques/kit-template-attribution.md`](techniques/kit-template-attribution.md) |
| **渲染器级确认** | 对静态 ClickFix/可见性判断做动态确认 | [`scripts/render_confirm.py`](scripts/render_confirm.py) 把渲染器捕获的**运行时剪贴板写入**与**计算样式隐藏元素**喂回既有检测器（经新增的加性接缝），并调和静态与渲染结果 —— 提升静态漏过的 JS 拼装载荷，或权衡仅静态命中的 HIGH。渲染器（Camofox）为可选，**降级为提示**。源自 *PasteJacked* + *Visibility-Aware HTML*。参见 [`techniques/renderer-confirmation.md`](techniques/renderer-confirmation.md) |
| **PhishTrace 动态特征** | 从运行时轨迹刻画页面 | [`scripts/phishtrace_features.py`](scripts/phishtrace_features.py) 把运行时轨迹（请求、跳转、表单 POST、cloaking）转化为判断 + **外传端点 IOC** —— 被标记页面上的稀薄/cloaked 轨迹读作**cloaked，而非 benign**，且外传主机是枢轴线索而非归因。源自 *"PhishTrace"*（Islam、Mannan）。参见 [`techniques/phishtrace-dynamic-features.md`](techniques/phishtrace-dynamic-features.md) |
| **AAM 行为体建模叠加层** | 预判下一步，而不仅归因过去 | [`handbook/aam-actor-modeling.md`](handbook/aam-actor-modeling.md) 为 `/threat-model` 增加一个可选叠加层（OODA 面 + Mirror/Twin/Opposite/Lever），与 ACH 并列。源自 ISECOM 的 *"Modeling Adversaries Through Chaos"* 培训。仅文档 |
| **已测试并纳入关卡** | `audit.sh` 中再添四套零依赖测试 | `test_apk_permission_scope`（组合 vs 单项 + 良性对照 + AXML 零权限降级）、`test_kit_template_fingerprint`（商品化陷阱 RULE 5 守卫 + 绝不自动合并）、`test_render_confirm`（提升 + 接缝加性 + 无渲染器降级）、`test_phishtrace_features`（cloaked 非 benign） |

</details>

<details>
<summary><b>v2.10 新功能</b></summary>

## v2.10 新功能

> **这是把 APWG eCrime 2026 研究转化为可用、带测试检测器的版本。** 三个无密钥、离线、确定性测试的分析器落在 Enrich→Assess 边界，各自对应一篇具名的 eCrime 2026 论文 —— 堵上两个经审计的缺口：页面内容威胁分类，以及明确的"恶意注册 vs 被入侵"判定。完整映射与仓库审计见 [docs/ecrime-research-integration.md](docs/ecrime-research-integration.md)。

| 类别 | 新增内容 | 详情 |
|------|---------|------|
| **钓鱼域名存活画像** | 注册/DNS 策略 → 恶意注册 vs **被入侵**，及被下架的韧性 | [`scripts/phish_domain_survival.py`](scripts/phish_domain_survival.py) 把采集到的 WHOIS/DNS 转化为一个双轴、完全可审计的判断（每个信号带权重+理由；种子清单可用 `--refs` 调整）。被入侵/恶意的划分事关归因安全：一个老域名、老牌注册商、承载无关正当内容者是**受害者**，绝不点名为运营者（RULE 5）。源自 *"Built to Last?"*（Lim 等，eCrime 2026）。参见 [`techniques/phishing-domain-survival.md`](techniques/phishing-domain-survival.md) |
| **ClickFix / PasteJacking 检测** | 剪贴板劫持诱饵 + `-EncodedCommand` 解码 → C2 IOC | [`scripts/clickfix_detect.py`](scripts/clickfix_detect.py) 对三个共现族（剪贴板写入 · 社工诱饵 · 操作系统命令载荷）评分，因此优惠码"复制"按钮或正文里的 *powershell* 一词绝不会读作 HIGH；它解码 PowerShell `-enc` 的 UTF-16LE base64 以暴露隐藏的 C2 URL，并映射到 ATT&CK T1204.004/T1059。源自 *"PasteJacked"*（Nabeel、Melicher、Starov —— Palo Alto，eCrime 2026）。参见 [`techniques/clickfix-clipboard-hijack.md`](techniques/clickfix-clipboard-hijack.md) |
| **可见性感知的 HTML 分析** | 揭出隐藏的凭据表单 / 跨源链接 / 屏外品牌文本 | [`scripts/html_visibility_analysis.py`](scripts/html_visibility_analysis.py) 捕获朴素解析器漏掉的内联+类隐藏，按隐藏意图+来源分级（隐藏的跨源凭据表单为 HIGH；良性的 `type=hidden` CSRF 字段**不**标记）。为静态近似，渲染器级路径（Camofox，经 `render_confirm.py`）为升级方向。源自 *"Visibility-Aware HTML Analysis through Renderer-Level Extraction"*（Betts 等，奥克兰大学，eCrime 2026）。参见 [`techniques/visibility-aware-html.md`](techniques/visibility-aware-html.md) |
| **已测试并纳入关卡** | 三套零依赖测试纳入 `audit.sh` | `tests/test_phish_domain_survival.py`、`tests/test_clickfix_detect.py`、`tests/test_html_visibility_analysis.py` —— 带显式误报守卫（优惠码复制、正文提及、CSRF 字段）与 RULE 5 被入侵/恶意划分 —— 在 [`scripts/audit.sh`](scripts/audit.sh) §6 运行 |

</details>

<details>
<summary><b>v2.9 新功能</b></summary>

## v2.9 新功能

> **这是"装一次"与"装全部"合并成同一条命令的版本 —— 而枢轴循环也终于不再把标识符落在地上。** v2.8 把安全护栏挪到了 harness 真正看得见的地方。v2.9 修的是采集器*底下*那一层：内置安装器现在会配置整套双层堆栈，而不只是那个轻量采集器 —— 而最后四个自动枢轴的死胡同（一个被采集到的标识符被识别却从未被追查）也已经堵上。

| 类别 | 新增内容 | 详情 |
|------|---------|------|
| **安装器现在配置深度层** | "装一次"现在装的是整条流水线，而不只是采集器 | `scripts/install.{sh,ps1}` 此前**只**安装 `scripts/requirements.txt`（轻量采集器），从未安装**根目录**的 `requirements.txt` —— 于是 IntelHarness 的 Agent-SDK 流水线（`claude-agent-sdk`、`pydantic`、`rich`）、带类型的 MCP server，以及 IntelGraph 的 `graphviz` 渲染路径都被声明、被导入，却在一台全新机器上**悄无声息地缺失**。安装器现在无条件运行根目录清单（体量小、纯 Python），因此 `/harness`、MCP 接口面与关系图渲染开箱即用 |
| **`--all` = 全部，包括重型渲染器** | pandoc/IntelGraph 会外调的引擎现在都能装了 | `dot`（Graphviz 二进制文件 —— IntelGraph 的关系图）与 `gh`（整条 `/github-osint` 工作流都要调用的 GitHub CLI）现在**每个平台**都能安装 —— 此前 `gh` 只在 Windows 上装。浏览器引擎（**Camofox**：JS 渲染后抓取、截图取证、Engage 自动化）默认安装。`--all` 再加上两个重量级选项 —— **mermaid-cli**（`mmdc`，流程/杀伤链图）与 **xelatex**（IntelReport PDF）—— 之所以放在这个开关背后，是因为二者各有几百 MB，而 DOCX/HTML 两者都用不到 |
| **自动枢轴：最后几个死胡同被堵上了** | 一个被识别却从不触发枢轴的标识符，就是蛛网地图上一个悄无声息的洞 | [`scripts/pivot_orchestrator.py`](scripts/pivot_orchestrator.py) 中的四处修复：(1) **山寨币钱包** —— TRON/LTC/XMR 已被 `pivot_extract` 抓取、也能被 `crypto_balance.py` 追踪链上流水，但此前只有 BTC/ETH 被识别归类；现在三者都会分类、重新进入前沿并跑链上流水。(2) **泄露密码不再错误播种** —— 一个被找回的密码此前会落进用户名正则，被拿去在 3000+ 平台上枚举；现在它会从泄露产出中被剔除。(3) **`/email-deep`** 的基础设施（域名/IP）与 (4) **`/gdoc`** 的分享链接现在都带上了边矩阵条目，于是二者都会把发现回灌进循环，而不是止步于一个叶子节点。公司名现在有一条写明的 `type:"org"` 标记规则 —— `classify()` 分不清一个组织和一个人 |
| **46 → 52 个 MCP 工具** | 类型化的情报接口面又长大了；这次 changelog 里记下来了 | `intel_engine/harness/tools.py` 现在注册了 **52** 个 `@tool`（24 个采集 + 28 个研判）—— 比 v2.8 的数字多六个，是随引擎同步一起加进来的，但当时没有记入 changelog。无需任何新增安装步骤；它们通过同一个 `intel` MCP server 暴露出来 |
| **命令数量已更正** | 徽章此前低估了这套工具箱 | §3 现在收录 **120+** 条命令（实测：145 行，约 123 条唯一的基础命令）—— "75+" 那块徽章已经落后了三个发布版本的新增内容 |

</details>

<details>
<summary><b>v2.8 新功能</b></summary>

## v2.8 新功能

> **这是引擎追上上游、并把安全护栏挪到 harness 真正看得见的位置的版本。** v2.7 让深度流水线落了地；v2.8 把 vendor 进来的引擎**向前推进了约 30 个 commit** —— **24 → 46 个 MCP 工具**、一项全新的交互技能，以及一个跑到收敛为止的案件循环 —— 然后修好了它底下那一层：有两项安全属性此前被执行在 Claude Code 根本触及不到的时刻。现在两者都在真正干活的地方生效。

| 类别 | 新增内容 | 详情 |
|------|---------|------|
| **引擎同步 —— 24 → 46 个 MCP 工具** | 这是一次三方合并，不是一次复制 —— 而这个区别就是全部故事 | vendor 进来的 `intel_engine/` 落后了约 30 个 commit。与其相信脑子里记着的一份本地补丁清单，不如把每个 vendor 文件都按**对照上游全部历史的 blob 同一性**做分类：114 个纯拷贝、**15 个刻意打过补丁的**、**6 个只属于 cti-expert 的**。一次直来直去的 `rsync` 会悄悄回退三处真实行为 —— `wp_common` 多出的那一层 `.env` 深度（cti-expert 比上游多嵌套一级，因此上游版本会把**每一个 API key 都解析成空**，而无密钥的一轮采集随后就会把*"没有兄弟域名"*当成关于对象的事实报出来）、`pivot_extract` 默认开启的反向 WHOIS，以及 `collect_core` 的单一来源化 —— 还会顺手删掉 `email_permute`，并把三个 RULE 4 的 shim 变回真实拷贝。CLI op 从 **48 → 69**，全部可解析 |
| **Engage —— 认证面** | 先找到登录入口；然后，只在明确确认之后，**进到里面去** | 探测是被动且免费的：定位登录表单、密码字段和注册页，并按**字段**而不是按标签分类 —— 出现确认密码就意味着*注册*，邀请码是一个**枢轴，而不是 OTP**。再往前一步，`engage_account` 用**合成身份**注册账号，读取公开页面藏起来的会员区（后台面板、充值/提现流程、推广层级、客服账号）。它拒绝非合成身份、拒绝直连出网。经你确认后，它会自动通过简单的 CAPTCHA，需要验证码时使用临时邮箱或公共手机号，失败时再向你询问。注册账号是向外的、可被归因的、无法撤销的 —— **其闸门与向沙箱提交样本完全同级** |
| **案件循环** | 判断的单位是**聚类**而不是案件 —— 而且跑到收敛为止，不是跑到某个随意的深度 | `/clusters` 在做出任何判断*之前*先把一个案件切分成同一运营者的连通分量，并显示每个绑定指标**在全库范围内的普遍度** —— 于是一个在这里连起 3 个域名、却在全库出现在 400 个域名上的指标，一眼就是噪声而不是归属线索。`/frontier` 报告尚未解决的缺口：已经发现的免费下一批种子，加上**被暂缓、等待批准的计费线索**。`/loop` 反复执行采集 → 评估直到案件收敛；`/reopen` 在出现新种子时重开一个已收敛的案件；`/scope` 在开工时就推导出接案信息 —— 禁触类别、受害方归属、出网闸门 —— 而不是跑到一半再去假设 |
| **六个全新采集层** | 每一个都堵上了旧答案出错的一种具体方式 | **`/liveness`** —— 返回 200 的停放页/默认页/停用页/软 404 **不算**活着，而 404/403/机器人墙**不算**死了；只有 NXDOMAIN 才报死亡，而每一个仍被对方控制的名字都会被标上 `reuse_watch`。**`/pssl`** —— 被动 SSL 走的是历史上的**证书 → IP** 方向，用来还原躲在 CDN 后面的源站，并带一道基础率护栏，把共享的 CDN 证书（实测覆盖 915 个地址）挡在聚类之外。**`/paths`** —— 把 URL *路径*当作指标（`path_kit:`），针对那种轮换主机、靠目录来决定给受害者看哪套模板的运营者；通用路径不会产出任何东西。**`/serp`** —— 广告透明度中心指出**谁付了钱**（一个经过验证、真实扣费的广告主），并配有带证伪对照的 cloaking 探测。**`/docmeta`** —— PDF 的 `/Info` 与 XMP、含 GPS 的 EXIF、PNG 数据块。**`/victims`** —— 从受害者集合反推**入侵向量** |
| **RULE 1 现在在写入那一刻生效** | 防泄露关卡此前执行在一个代理 harness 很少走到的时刻 | `leakcheck.sh` 只作为 *git* 的 pre-commit hook 运行。Claude Code 持续写文件、却很少提交，因此一条泄露出去的指标可能整场会话都躺在工作区里 —— 而 `git commit --no-verify` 干脆直接跳过这道关卡。[`hooks/leakguard.py`](hooks/leakguard.py) 把检查挪到了 **`Write`/`Edit` 上的 PreToolUse**，那里根本不存在这个开关。它**没有重新实现那些匹配规则** —— 而是调用 `leakcheck.sh`，因为第二份拷贝一定会漂移，而漂移过的护栏只会报"干净"。作用范围是刻意收窄的：只在 cti-expert 的检出目录内、且 git 不忽略的路径上才拒绝，所以把案件数据写进 `intel_engine/cases/` —— 那本来就是正确做法 —— 永远不会被拦 |
| **向外动作的闸门挪到了 vendor 代码之上** | 一道只隔着"一次糟糕合并"的闸门，不算闸门 | `submit()` 在缺少 `confirm=True` 时会拒绝；Engage 的工具会拒绝非合成身份。这些闸门都是真的 —— 而它们住在 `intel_engine/` 里，也就是 **vendor** 的那部分。重新同步它是一次跨约 150 个文件的三方合并，其中一处刻意的本地行为会被*悄无声息地*回退；就在本次发布里，就有三处这样的回退是靠人工抓出来的。[`hooks/actionguard.py`](hooks/actionguard.py) 位于工具之上、在 cti-expert 自己的代码树里，并按工具**名称**触发。它返回**询问**并附上风险简报，绝不硬性拦截 —— 一道你必须关掉才能干活的护栏，就是一道终将被关掉的护栏。双模式工具按**参数**而不是按工具设闸：常规采集全程静默，只有 `--submit` 才会询问 |
| **MCP 列表过期这个故障终于有了名字** | 一场会话正驱动着四周前的工具面，而任何地方都没有报错 | Claude Code 在 MCP server **连接时**解析它的工具列表，并在整场会话里沿用。我们发现有一场会话握着 **17** 个工具，而磁盘上的引擎提供着 **46** 个 —— 并且没有任何提示；模型只是从头到尾没看见那些新工具，然后绕开它们的缺席去干活。[`hooks/sessionguard.py`](hooks/sessionguard.py) 在 SessionStart 时报告已解析出的 backend 层级，并在 `@tool` 数量**相对上一场会话发生变化**时发出提醒 —— 而那正是缓存下来的注册信息变旧的时刻 |
| **可以作为 Claude Code 插件安装** | 技能 + 命令 + MCP + hook 打成**一个**整体 | `register.sh` 为技能、命令和 MCP server 建立符号链接 —— 但它装不了 **hook**，而上面那两道护栏恰恰住在那里。[`.claude-plugin/plugin.json`](.claude-plugin/plugin.json) 把四者打包在一起：`/plugin marketplace add <clone>`，然后 `/plugin install cti-expert`。hook 路径采用带 `${CLAUDE_PLUGIN_ROOT}` 的 exec 形式，因此没有任何东西被写死到某一台机器上，也没有任何路径会被 shell 解析。两个 PreToolUse hook 都**向开放方向失败** —— 一个 hook 的 bug 绝不能把你的仓库搞瘫；`audit.sh` 与 git 的 pre-commit hook 仍然是兜底 |
| **OPSEC 关卡是被满足的，不是被放宽的** | 上游长出了一条提交样本的通路，所以这项测试必须被诚实地满足 | ANY.RUN 的 API 大半是一套*提交*用的 API，而上游引擎为它加了一条带闸门的通路 —— 这按设计就会让 `tests/test_no_sample_submission.py` 失败。修法不是削弱断言：`REQUIRES_ANALYST_CONFIRMATION` 标记被放在 `submit()` 函数本身上，四个属于提交生命周期的 endpoint 被**逐一列出**（一个未经审阅的新 key 仍然会让测试变红），并且测试现在同时要求这个标记**以及它所声称的那次拒绝** —— 于是标记无法退化成一句咒语式的魔法字符串。已通过逐项植入故障验证：拿掉标记 → 红；拿掉拒绝逻辑 → 红；恢复 → 绿 |
| **真正会把仓库搞坏的，正是那份重新同步流程** | 写下来却会*悄悄*失败的指引，比没有指引更糟 | [STRUCTURE.md](STRUCTURE.md) 曾告诉下一个人"复制进 `intel_engine/`，然后把 5 个 shim 重新贴回去"。这是错的，而且它的失败没有任何报错：采集器照样在跑，只是什么都找不到了。现在它记录的是站得住的流程 —— 按 **blob 同一性**分类、以距离最小的基线做三方合并、检查旧基线会造出的重复 `@tool` 块 —— 外加 `zsh` 的分词陷阱：一份没加引号的 `rsync` 排除列表会变成**什么都不排除**。vendor 引擎自带的 **17 道关卡**现在也随包提供，并与 cti-expert 自己的 6 道一起运行；`audit.sh` 还新增了一项检查：`hooks.json` 注册的每条路径都必须仍然可解析，因为一个被改名的脚本会在沉默中让它的 hook 失效 |

</details>

<details>
<summary><b>v2.7 新功能</b></summary>

## v2.7 新功能

> **这是深度流水线正式落地的版本。** v2.6 打磨的是采集端；v2.7 让 cti-expert 成为一套**双层系统** —— 广度采集器**加上**一条自带持久化知识库、完全自包含的情报流水线 —— 冷启动下一条命令即可触达，并由一道在每次 push 时用仓库自身规则检查仓库的关卡守着。

| 类别 | 新增内容 | 详情 |
|----------|-----------|---------|
| **一个技能，两个层次** | 深度流水线现已**内置** —— 无需另行搭建后端 | `intel_engine/` 完整内置了 **Collect → Correlate → Assess** 流水线：持久化**知识库**、带版本的案件、跨案关联、经校准的研判与渲染（WebPivot · IntelAnalysis · IntelGraph · IntelReport · BinaryPivot）。`/backend` 解析为 **SELF** —— 无需配置，无需托管。深度层依赖只需安装一次：`uv venv && uv pip install -r requirements.txt`。目录树从 **22 个顶层目录收敛到 14 个**，统一收束在单一 `SKILL.md` 之后。参见 [STRUCTURE.md](STRUCTURE.md) |
| **8 条已注册命令** | `/cti` 可**在任意项目中冷启动直接使用** | 以往每条命令都需要先加载技能。[`scripts/register.sh`](scripts/register.sh) 会把技能与 `commands/*.md` 软链接进 `~/.claude/`，并写入本机专属的 `.mcp.json`，因此 `/cti`、`/cti-recall`、`/cti-case`、`/cti-pivot`、`/cti-cluster`、`/cti-check`、`/cti-report` 与 `/cti-status` 立即可用。**现在只需记住一条命令 —— `/cti <目标>`** —— 它按目标类型（域名 · IP · 邮箱 · 用户名 · 电话 · 钱包 · 哈希 · APK）自动路由并跑通对应链路。其余命令仍为约定命令 |
| **`--deep` 是真正的并行** | 采集**与**研判**两端**都做子代理扇出 | `/cti --deep` 会为每个发现的前沿种子派生一个子代理 —— 先经回溯与误报控制剪枝，**并发上限 6，深度上限 2 跳**，`--passive` 向所有子代理传递 —— 随后统一收敛回同一个案件。本版新增：当收敛产生**2 个及以上聚类**时，*Assess* 阶段同样扇出，每个聚类一个代理（ACH、置信度、风险，均限定在该聚类内），而**跨聚类判断仍集中**在编排器手中。广度并行，综合归一 |
| **IntelX + ANY.RUN** | 泄露/暗网选择符检索与沙箱实测 C2 —— 证据**分级，而非合并** | `intelx_search` 覆盖粘贴站、窃取器日志、暗网与历史 WHOIS。关键在于命中会被**分级**：泄露库或窃取器日志中的出现属于**暴露面证据，明确不可用于聚类** —— 同一个 combolist 里的两个地址共享的是*受害者群体*，而不是同一个操作者。过于宽泛的选择符会在本地直接拒绝，以免一个泛泛的名字白白消耗一次查询额度。`anyrun_lookup` 回答的是携带该指标的样本究竟*做了什么* —— 加壳程序真正连往的端点 —— 且为**只读：本技能从不提交样本**，由 `tests/test_no_sample_submission.py` 强制保障 |
| **证据归档此前一直静默失效** | 包装层丢弃了 **22 个参数**，其中包括 `--archive-missing` | 内置引擎此前处于半迁移状态 —— 模块化的 `wp_*` 层已就位，但实际运行的采集器仍是拆分前那份 2,274 行的单体，于是 harness 的 `--help` 探测把采集器不再声明的参数统统过滤掉了。**因此证据归档根本没有运行。** `collect_core` 现在零丢弃，支持面从 **19 提升到 42**。被丢弃的参数仍会有意地在工具结果中显示：静默丢弃正是这类缺陷赖以藏身的失效模式 |
| **无密钥的回答依然诚实** | 能力核算 —— 缺少密钥绝不会被当成结论 | `wp_capabilities` 会明确指出**每个缺失的密钥让你损失了哪一类证据**，因此无密钥运行下未发现同源站点时，报告写的是*"未查询"*，而不是*"不存在同源站点"*。同期上线：**Censys**（无密钥 CenQL 构造器、免费额度查询、月度额度守卫）、**资产发现**（JS 包、source map、SPA 路由、well-known 文件）、**仿冒域名狩猎**、**JARM** TLS 栈指纹，以及多引擎 `search_pivot`。所有拒绝名单、供应商registry与置换表都已从代码移出，变成分析师可自行调整的 `references/*.json` |
| **不再有死胡同** | 六种标识符虽被识别，却没有任何枢轴 | 蛛网地图能识别 `document`、`image`、`youtube_channel`、`coordinates`、`vin` 与 `ipv6` —— 然后就在那里悄然中断。现已接上：**文档** → exiftool + oletools 溯源作者 → 人物/邮箱/组织；**图片** → EXIF GPS → 坐标，反向图搜与人脸检索一律标为**低置信并挂起待旁证，绝不自动合并**；YouTube 频道 → 简介面板链接；**坐标与 VIN 仅做富化，刻意不产生新种子**，因此它们无法凭空造出错误归因；IPv6 → 反向/被动 DNS + ASN，与 IPv4 对齐。并由一条不变式测试守住：*每一种可分类的类型都必须至少有一个枢轴* |
| **仓库自我校验** | `audit.sh` + CI + 提交前泄露扫描 | [`scripts/audit.sh`](scripts/audit.sh) 就是那道关卡：每个 `DISPATCH` op 必须指向真实存在的脚本，五个共享采集器必须是一份正本加一个再导出 shim，`@tool` 数量必须与贡献规则一致，模块可字节编译，测试全绿。它在**每次 push 与 PR 时于 GitHub Actions 运行**，且只扫描 PR *新增*的行，因此精心挑选的示例值不会被反复误报。[`scripts/install-hooks.sh`](scripts/install-hooks.sh) 将标识符泄露扫描挂成 **pre-commit 钩子**。随附五套零依赖测试 —— 采集核心、指标分类、误报账本、不提交样本，以及邮箱候选噪声控制 |
| **每个采集回合都以表格开场** | 一眼看清产出，再看叙述 | 此前采集只在叙述文字和持久化导出文件中呈现结果，没有任何机制保证对话里出现按域名归纳的摘要。新的输出规则要求每个采集回合**先给出** markdown 表格 —— **解析情况 · 首要枢轴 · 风险 · 聚类 · 是否曾见** —— 让你一眼看到收获，而不必逐字去找 |
| **可移植、不绑定框架** | 技能中已不存在任何助手框架耦合 | 移除了强制的语音通知代码块，并把自定义目录从框架专属路径改为中立的 `~/.config/cti-expert/`（仓库/当前目录的 `.env` 仍然优先）。本版还包括：**赞助与支持方**板块 —— Rexxfield · Hudson Rock · ParanoidLab · ANY.RUN · ZETAlytics · IntelX —— 以及以 **SVG** 重建的工作流程图，其中包含一张全新的端到端工具与技能时序图 |

</details>

<details>
<summary><b>v2.6 新功能</b></summary>

## v2.6 新功能

| 类别 | 新增内容 | 详情 |
|----------|-----------|---------|
| **`/case` 无人值守运行** | 枢轴循环默认 **`autonomy=auto`**；新增的侦察命令自动触发 | 蛛网地图现在**无需批准提示即可扩展至闭合** —— 真正约束扩展范围的是置信度门控，而不是人工提示（精确匹配链接自动追踪，弱链接暂挂，去重与深度上限不变）。深度摘要仍会打印，因此整个运行依旧可审计。v2.6 的侦察命令**无需任何参数**即进入流水线：`/icp` 作用于每个域名/URL/组织目标，`/cn-corp` 作用于发现的任何公司名或 USCC，`/iban` 作用于任何支付细节，`/hash-id` 作用于每个哈希（先于 `/hash`）—— 其中三个由发现驱动的命令还会把产出**作为新种子回流进循环**。`/redact` 保持**按需启用**（`--redact`）：脱敏后的报告是更弱的成果物，生成它应当是一个刻意的决定。可用 `--checkpoint`、`--no-cn`、`--reach balanced\|focused`、`--depth N` 收窄范围 |
| **中国／华语圈侦察** | `/icp` + `/cn-corp` —— 西方注册机构触及不到的归因层 | **ICP 备案（工信部备案）**把域名映射到其注册的在华主体，而**备案序列号**可反向枢轴到同一备案下的每一个兄弟站点 —— 这是一条与共用 GA ID 同等强度的同一运营者链接。随后是注册链：**GSXT**（权威源数据）→ 天眼查／企查查／爱企查 → **信用中国**失信名单 → 最终受益人（UBO），并附 USCC 校验与吊销状态标记。新增 **Quake（360）**与 **ZoomEye** 作为独立的网络空间测绘索引，为 `/dork-sweep` 增加 **Baidu 层**（第 1–4 层几乎不收录中国境内内容），以及 **CJK 变体生成** —— 拼音、简↔繁与公司名词干 —— 作为 `/pivot-suggest` 的新维度。参见 [`techniques/china-recon.md`](techniques/china-recon.md) |
| **法币支付通道** | `/iban` —— 银行账号成为选择子，就像钱包早已是那样 | 多数受害者从不接触加密货币 —— 他们做的是银行转账。[`iban_analyze.py`](scripts/iban_analyze.py) 执行 **ISO 7064 mod-97** 校验（可在*不联系任何人*的前提下证明支付页上的"银行账号"是伪造的）、把 BBAN 拆解为银行／分行／账号，并标记**司法辖区不一致** —— 这正是受益人在境外的经典钱骡模式。通过校验的账号导出为 `financial/iban` 类 IOC；未通过的则记录为行为性发现。同时覆盖**越南／东南亚的非 IBAN 通道**：VietQR/NAPAS BIN、卡 BIN、电子钱包、BIC。参见 [`techniques/fiat-payment-osint.md`](techniques/fiat-payment-osint.md) |
| **可分享报告** | `/redact` —— 可逆的 PII 脱敏 | [`redact.py`](scripts/redact.py) 用**稳定的编号占位符**替换 PII（`[EMAIL_1]` 在整个案件中始终指向同一个地址），并写出一份**可逆的 JSON 映射**，因此报告可以流出组织之外，之后仍能还原为证据。支持 `.md`/`.json`/`.csv`；往返逐字节一致。基础设施默认*不*脱敏 —— 在 CTI 报告里，行为体的域名本身就是分析内容，而非附带的 PII |
| **分析严谨性** | 概率锚定的可能性表述 + 5W1H + ACH | 判断现在都附带**带概率区间的可能性表述**（*几乎不可能* → *几乎确定*），并与证据置信度并列呈现，因为单说一句"MODERATE"，写的人和读的人心里差着 30 个百分点。`/coverage` 增加 **5W1H 复核** —— 技术矩阵衡量的是投入，所以一个案件可以拿到 96% 却仍未回答任何**为什么**或**如何做到**。`/threat-model` 现在要求为归因提供 **ACH 矩阵**：按*不一致项*为竞争假设打分、点名次优假设，并写明哪些证据会改变排序。参见 [`handbook/analytic-standards.md`](handbook/analytic-standards.md) |
| **哈希定型** | `/hash-id` —— 在任何哈希查询之前 | 32 位十六进制既可能是 MD5 **也可能是 NTLM** —— 前者是文件哈希，后者是凭据材料，查错服务会返回一句自信的"未知样本"，读起来像是脱罪证据。它把文件哈希路由到 MalwareBazaar/VT，把凭据哈希路由到 `/breach-deep`，绝不送往公开的破解服务 |

</details>

<details>
<summary><b>v2.5 新功能</b></summary>

## v2.5 新功能

| 类别 | 新增内容 | 详情 |
|----------|-----------|---------|
| **递归枢轴** | `/case` 化身**蛛网地图** —— 扩展整张网络 | `/case` 现在运行一个递归 BFS 枢轴引擎（[`pivot_orchestrator.py`](scripts/pivot_orchestrator.py) + [`engine/pivot-orchestration.md`](engine/pivot-orchestration.md)）：每一个发现的标识符（邮箱／域名／IP／用户名／钱包／…）都成为新种子，关系图逐跳扩展**直到前沿耗尽**。带置信度门控（精确匹配链接自动追踪，弱链接／PII 链接暂挂）、防环安全（去重 + 深度上限），并**按深度设检查点**。默认：active · exhaustive · checkpoint-per-depth |
| **归档 IOC 收割** | `/webpivot --harvest` —— 站点曾经暴露过的每一个选择子 | [`wayback_harvest.py`](scripts/webpivot/wayback_harvest.py) 在域名的**整个 Wayback 历史**上运行完整提取器，合并**邮箱、电话、加密钱包、追踪／验证 ID、SaaS 运营者 ID 与社交账号**并附首见／末见时间 —— 找回一个网络后来清除掉的选择子。直接输出 case-schema 的 `indicators[]` 进入 IOC 包；对域名/URL 目标在 `/case` 中自动运行。`/webpivot` 现在还提取**电话号码**（`tel:` + 格式化形式）作为排序后的枢轴线索 |
| **归档访问** | 抓取 Claude Code 的 WebFetch 够不到的归档页面 | WebFetch 被 `web.archive.org` 阻止（抓取层的 robots.txt）。[`wayback_fetch.py`](scripts/webpivot/wayback_fetch.py) 绕过了它 —— CDX 查询 → 解析最近快照 → 拉取原始 `id_`，带重试／退避（`--near`、`--list`、`--url-only`、`--json`） |
| **Web 枢轴** | `/webpivot` —— 测绘页面背后的基础设施 | 从页面 DOM 提取 favicon **mmh3**、GA/GTM/AdSense ID、钱包与 SaaS 运营者令牌 → 排序后的枢轴；通过 `/rank-relations`（加权评分 + 噪声黑名单）、`/cert-pivot`、`/pivot-suggest`、`/crypto-balance`、`/email-hygiene`、`/sensitive-paths` 做同一运营者关联。对域名/URL 目标在 `/case` 中自动运行 |
| **默认无密钥** | 100% 免费 —— 无需密钥，无需注册 | crt.sh（证书透明度）+ 被动 DNS + 匿名 urlscan **始终运行**；零成本完成完整枢轴，无需任何配置 |
| **付费密钥自动检测** | 放入一个密钥 → 它自行升级 | `/webpivot` **自动检测**你设置的任何付费密钥（Shodan、Censys、FOFA、Hunter.how、DNSLytics、SecurityTrails、urlscan-PRO、WhoisXML）并解锁其更高层级 —— 无需参数，无需重跑；缺失／失效的密钥降级为一条提示，绝不中断运行。用 `/apikeys` 管理密钥 |
| **攻击面** | `/appliance-scan` —— 边界／VPN 设备 → KEV 映射 | 以被动优先的方式指纹识别面向互联网的 Citrix/F5/Cisco/Ivanti/Forti/Palo Alto/Exchange 设备（Shodan InternetDB/Censys）→ 匹配出 **CISA KEV/CVE** 清单；为 `/vuln-check` + `/threat-model` 提供输入 |
| **身份织网** | `/saas-map` —— SaaS 租户 + IdP 暴露面 | DNS-TXT 租户令牌（Google/Atlassian/Zscaler/Salesforce/Workday…）、非微软 IdP 指纹（Okta/Auth0/OneLogin/Ping/Keycloak/ADFS）、无需认证的 API/GraphQL/OpenAPI 规范发现 |
| **凭据** | 只读存活验证 | 发现的密钥通过仅查询身份的端点（AWS STS、GitHub scopes、Slack `auth.test`、`…/v1/models`）确认为有效 —— 绝不调用写入型接口 —— 并凭账户／权限证据升级为 CRITICAL |
| **完整性** | 证据门控的分析 | 每一条论断都引用一个可解析的发现；采集到的不可信数据会被标记，绝不执行 |
| **侦察** | 原生 `asn` 命令 | Windows 上无需密钥的 IP/ASN/域名查询（ipwho.is + RDAP）；Linux/macOS/WSL 自动安装完整版 nitefood/asn |
| **系统工具** | Windows 上自动安装 `whois` + `dig` + `asn` | winget `Microsoft.Sysinternals.Whois` + `ISC.Bind`；此前需手动操作 |
| **可靠性** | Windows PowerShell 5.1 加固 | 修复 native-stderr 导致的脚本中止、`OSArchitecture` 探测崩溃，以及 maigret 改用 `uv tool --force`；在 WinPS 5.1 上可干净安装 |
| **打包** | CLI 工具自动加入 PATH | `~/.local/bin`（uv 工具 + `asn`）自动加入 PATH —— 当前会话**及**永久生效 |

</details>

<details>
<summary><b>v2.4 新功能</b></summary>

## v2.4 新功能

| 类别 | 新增内容 | 详情 |
|----------|-----------|---------|
| **平台** | 跨平台操作系统检测（Windows/macOS/Linux） | 按系统自动安装；DOCX 生成自愈（UTF-8 + 自动定位 pandoc） |
| **打包** | uv 优先的工具链 | `uv venv` / `uv pip` / `uv tool`；PEP 723 `uv run` 零配置脚本；pip/pipx/venv 作为回退 |
| **可移植性** | 跨代理支持 | 通过 `AGENTS.md` + 一份可直接复制的 `/cti-expert` Codex 提示词，可在 Claude Code **和** OpenAI Codex 中运行 |
| **CTI** | 信息窃取日志分析器（`/stealer-log`） | 家族识别、受害者与运营者画像、跨日志行为体关联、IOC 与原始数据提取 |
| **侦察** | 管理后台／敏感端点检测 | 子域前缀 + 路径 + CJK 分类器（`admin`、`adm`、`kef`、`ador`、`panel`…） |
| **采集** | 交互式浏览器 | 分析员用 `camofox` CLI 自行浏览：无障碍树快照、点击、填写表单、截图；无需 API 密钥 |
| **采集** | 媒体与视觉分析 | 图像/音视频证据做内容分析：OCR + 招牌/地标/logo/人脸识读与音视频转写，配合 FFmpeg 关键帧/音频预处理；提取出的文本/GPS/实体重新进入枢轴循环。**默认无需密钥** —— 智能体自身的视觉 + `tesseract` OCR + 本地 Whisper；`GEMINI_API_KEY` 提升质量/场景识读。独立运行（`npx` multix + `ffmpeg`）。参见 [`techniques/media-vision-analysis.md`](techniques/media-vision-analysis.md) |
| **可靠性** | 全新 VPS 安装加固 + CI | root/sudo + 前置依赖引导；在最小化 root Ubuntu 容器上做冒烟测试 + GitHub Actions |

<details>
<summary><b>v2.3 新功能</b></summary>

## v2.3 新功能

| 类别 | 新增内容 | 详情 |
|----------|-----------|---------|
| **WHOIS** | 面向所有 TLD 的通用 WHOIS | whoisdomain + CLI + Whoxy API；.vn、.th、.sg、.kr，27+ 个 ccTLD 服务器 |
| **WHOIS** | 反向与历史 WHOIS（免费） | Whoxy 反向 API、历史查询、ViewDNS |
| **网页采集** | 自适应网页采集 | 三层：静态 → 反爬 → JS 渲染；浏览器自动开启 |
| **网页采集** | 默认自动开启浏览器 | 自动识别 JS 密集型站点并在浏览器中渲染 |
| **编排** | AgentFlow 并行富化 | 面向 3 个以上主体的 DAG 并行枢轴扩展 |
| **平台** | 最低 Python 3.10+（依赖刷新后 venv 需 3.12+） | AgentFlow 的要求 |

<details>
<summary><b>v2.2 新功能</b></summary>

## v2.2 新功能

| 类别 | 新增内容 | 详情 |
|----------|-----------|---------|
| **图像取证** | 人脸检索、反向图搜、篡改检测、AI 地理定位 | FaceCheck.id、TinEye、FotoForensics、Forensically、picarta.ai、GeoSpy、Pic2Map |
| **区块链** | 加密钱包追踪、交易图谱、诈骗识别 | Blockchair、Etherscan、WalletExplorer、OXT.me、Chainabuse、Breadcrumbs |
| **交通** | 航空器追踪（未过滤）、船舶 AIS、车辆 VIN 查询 | ADS-B Exchange、Flightradar24、Marine Traffic、VesselFinder、NICB VINCheck |
| **暗网** | Tor 检索、勒索软件监控、onion 服务发现 | Ahmia.fi、onionsearch、DarknetLive、ransomwatch |
| **社交媒体** | Reddit、Instagram、TikTok、Telegram 调查 | Osintgram、instaloader、toutatis、RedditMetis、TGStat、TelegramDB、Bellingcat TikTok Timestamp |
| **人员搜索** | 美国人员搜索引擎、免费反向查询 | TruePeopleSearch、FastPeopleSearch、IDCrawl、That's Them |
| **超级 Dork** | 11 套跨平台 Google dork 模板，覆盖 73 个独立域名 | 社交、Telegram 生态、开发平台、论坛、粘贴站、暗网、泄露库、商业、图像、即时通讯、招聘 |
| **IoT** | 摄像头目录、IoT 设备检索 | Insecam、Thingful |

<details>
<summary><b>v2.1 新功能</b></summary>

| 类别 | 新增命令 | 作用 |
|----------|-------------|--------------|
| **情报** | `/render threat-path`、`/render attack-surface` | 攻击路径流程 + 基础设施暴露面可视化 |
| **情报** | `/snapshots`、`/diff` | Wayback Machine 快照与版本差异对比 |
| **情报** | `/drift`、`/report ioc` | 时间维度风险追踪 + IOC 导出（STIX 2.1） |
| **UX** | `/onboard`、`/clarify`、`/quality` | 新手教程、发现解释、质量评分 |
| **UX** | `/blind-spots`、`/source-check` | 盲点分析 + 批量 URL 验证 |
| **UX** | `/workspace diff` | 比较两次已保存的调查会话 |
| **数据模型** | 来源可靠性 A-F | 在信任分之外补充来源级评级 |
| **数据模型** | 4 种新实体类型 | 设备、图像、加密地址、自定义 |
| **数据模型** | HIGH 冲突严重级 | 4 级严重度：CRITICAL/HIGH/NOTABLE/MINOR |

</details>

</details>

</details>

</details>

<br>

---

<br>

## 安装

> **推荐：** 使用 **Claude Code CLI** —— 它提供完整的终端工作流、持久会话与直接的技能调用。[点此下载](https://docs.anthropic.com/en/docs/claude-code/overview) 或运行 `npm install -g @anthropic-ai/claude-code`。

### 方案 A &mdash; 作为 Claude Code 插件安装

仓库本身就是它的插件市场（`.claude-plugin/marketplace.json`）：

```bash
claude plugin marketplace add 7onez/cti-expert
claude plugin install cti-expert@7onez
# 会话内：/plugin marketplace add 7onez/cti-expert，然后 /plugin install cti-expert@7onez
```

这会把技能、九条 `/cti*` 命令、安全钩子和 `intel` MCP 服务器作为一个整体安装。`claude plugin marketplace update 7onez` 获取新版本。引擎的 Python 依赖不属于插件，所以请从克隆中运行一次 `bash scripts/install.sh`（见下方方案 B）。它会构建插件 MCP 服务器使用的 `~/.claude/skills/.venv`；此后由自动更新负责其余部分。插件运行和联系的一切见[插件披露](#插件披露运行发送与获取的内容)。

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

克隆（方案 B）永远不会被重新链接：它的数据留在检出目录中，`git pull` 不会动它们。

### 方案 B &mdash; 克隆并运行安装脚本（完整工作流）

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

---

### 第一步 &mdash; 安装 Claude Code CLI

```bash
npm install -g @anthropic-ai/claude-code
```

> 需要 Node.js 22+。完整文档：[docs.anthropic.com/en/docs/claude-code/overview](https://docs.anthropic.com/en/docs/claude-code/overview)

---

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

---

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
| *(无)* | Python 包、whois、dig、asn、jq、exiftool、maigret、sherlock、holehe、h8mail、theHarvester、waymore、xeuledoc、agentflow、Camofox 浏览器（npm 包 `camofox-browser` 及其下载的 Camoufox 引擎；用 `NO_CAMOFOX=1` 跳过） | 约 50 MB + 约 2.6 GB 浏览器 |
| `--go` | subfinder、amass、gau、gitleaks、httpx、trufflehog、phoneinfoga | +150 MB |
| `--telegram` | telethon、opentele2、qrcode[pil]、python-socks[asyncio] 装入 venv（之后由分析员用专用研究账号在终端运行：`python3 scripts/backend/intel.py telegram login --qr --profile desktop`；使用 opentele2 时 TELEGRAM_API_ID/HASH 可选；违反 Telegram API 条款） | +10 MB |
| `--ghunt` | GHunt 独立 CLI（之后用研究用 Google 账号运行 `ghunt login`） | +30 MB |
| `--all` | 全部（可逐项关闭：`NO_CAMOFOX=1`、`NO_TELEGRAM=1`、`NO_GHUNT=1`） | 约 2.9 GB |

> **例行更新会自动运行。** 首次安装之后，每天一次（失败后 6 小时），会话启动、调度器或 MCP 服务器会在后台以本机已用的组重新运行安装脚本，并在 `scripts/smoke-test.sh` 与 Bash 都存在时运行冒烟测试。失败或被跳过的运行会在下次会话启动时报告；请手动运行安装脚本修复其指出的问题。`python3 scripts/autoupdate.py status` 显示上次和下次运行，`python3 scripts/autoupdate.py now` 在前台运行一次，`CTI_AUTOUPDATE=0` 关闭。

---

### 第三步 &mdash; 把命令注册到 Claude Code 及其他所有代理

`install.sh` 安装的是 OSINT **工具**。这一步只需做一次，它把**技能、9 条 `/cti*` 斜杠命令以及 MCP 工具**接入 Claude Code，使它们在任意项目的冷启动提示符下都能用 —— 它会把 `commands/*.md` 软链接进 `~/.claude/commands/`，并写出这台机器专属的 `.mcp.json`。随后它会把 `/cti` 注册到本机检测到的其他所有编码代理（见[在其他代理中使用](#在其他代理中使用codex--chatgpt--cursor--gemini--omp--pi-)）。该步骤是幂等的，`git pull` 之后重跑也安全。

```bash
# 注册技能 + 9 条命令 + 写出本机专属的 .mcp.json + 检测到的其他代理
bash ~/.claude/skills/cti-expert/scripts/register.sh

# 推荐：把内置深度流水线（intel_engine）的依赖安装一次
cd ~/.claude/skills/cti-expert && uv venv && uv pip install -r requirements.txt
```

> **Windows（原生 PowerShell）：** 请从 **Git Bash** 运行 `register.sh` —— Git Bash 的 `~` 就是 `%USERPROFILE%`，即 Windows 原生代理（Claude Code、Codex、Cursor、Gemini …）读取配置的位置。**不要用 WSL：** 在 WSL 中 `~` 是 Linux 家目录，因此在 WSL 里运行只会为同样运行在 WSL 内的代理注册。Git Bash 的 `ln -s` 默认会悄悄复制文件，因此 `register.sh` 会请求真正的 Windows 符号链接（需要**开发者模式**或管理员 shell），若 Windows 拒绝，则改写指针存根 —— 两种方式下命令都会随 `git pull` 更新；开启开发者模式后重跑即可把存根升级为链接。存根与其他代理需要 Python 3.10+ —— 依次尝试仓库 `.venv`（`.venv\Scripts\python.exe`）、`python3`、`python` 与 `py` 启动器；若都无法运行，`register.sh` 会打印 **Registration INCOMPLETE** 并以退出码 1 结束，而不是报告成功。单独注册其他代理这一步也可直接用 `py scripts\register_agents.py` 原生运行。之后，在所有平台上都要**重启每个代理**，让技能与命令在启动时加载。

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

---

### 验证安装

```bash
claude              # 打开 Claude Code CLI，然后输入：
/cti-status         # 健康检查 —— 后端层级、MCP 工具、API 额度余额
/cti example.com    # ……或者直接开始调查
```

> `/cti-status` 一次性确认后端、MCP 工具与 API 额度余额。如果 `/cti*` 命令没有被识别，请重跑**第三步**（`register.sh`）并重启对应代理；`python3 scripts/register_agents.py --list` 会列出检测到的代理以及每个代理的命令存放位置。在 Codex 中命令是 `$cti`。你也可以输入 `/cti-expert`（Claude Code）直接加载技能，然后用自然语言描述你的目标。

---

### 在其他代理中使用（Codex · ChatGPT · Cursor · Gemini · omp · pi …）

CTI Expert 是可移植的：分析逻辑是纯 Markdown，脚本是自带操作系统检测的 Python/shell，因此它能在任何支持 [`AGENTS.md`](AGENTS.md) 的编码代理中运行，而不只是 Claude Code。[`scripts/register_agents.py`](scripts/register_agents.py)（由 `register.sh` 调用）会把 `/cti` 注册到它检测到的每个代理：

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
- **[`AGENTS.md`](AGENTS.md)** 是跨代理的运行时契约（操作系统检测、uv、路径）。Codex 会从仓库根目录自动拼接它；你也可以从 `~/.codex/AGENTS.md` 引用它。
- Codex 与 omp 的 **MCP 工具**：`python3 scripts/backend/intel.py mcp --host codex|omp|all --write`。没有它们时，所有命令仍通过 CLI 调度器（Tier 2）运行。
- **网页版 ChatGPT（无代码执行）：** 没有斜杠命令注册机制；推理、查询生成与报告起草都能工作（把 `SKILL.md`/`AGENTS.md` 作为指令或 Custom-GPT 知识加载）；只有本地步骤（DOCX 构建、CLI 工具运行）需要具备代码能力的运行环境。

> 路径都相对技能目录（包含 `SKILL.md` 的那个文件夹）解析，因此没有任何地方假定 Claude 专属的 `~/.claude/skills/` 位置。

---

### 备选方案 &mdash; Claude Code 桌面版（macOS / Windows）

> 下载：[claude.ai/download](https://claude.ai/download) &mdash; 支持 **macOS** 与 **Windows**

**分步操作（无需终端）：**

1. **安装 Claude Code 桌面版** &mdash; 从 [claude.ai/download](https://claude.ai/download) 下载并安装应用
2. **下载 CTI Expert** &mdash; 打开 [GitHub 仓库](https://github.com/7onez/cti-expert)，点击绿色的 **"Code"** 按钮，然后选择 **"Download ZIP"**
3. **解压到你的 skills 文件夹** &mdash; 解压下载的文件，把解压出的文件夹移动到 skills 目录并重命名为 `cti-expert`：

   | 平台 | 如何定位 |
   |----------|----------------|
   | **macOS** | 打开 **访达** &rarr; 按 **Shift + Cmd + G** &rarr; 输入 `~/.claude/skills/` &rarr; 按 **前往** &rarr; 把文件夹移到这里 |
   | **Windows** | 打开 **文件资源管理器** &rarr; 在地址栏输入 `%USERPROFILE%\.claude\skills\` &rarr; 按 **回车** &rarr; 把文件夹移到这里 |

   > **注意：** 如果 `skills` 文件夹不存在，先在 `.claude` 文件夹内创建它。

4. **运行安装脚本 + 注册** &mdash; 打开 Claude Code 桌面版终端并运行：

   ```bash
   bash ~/.claude/skills/cti-expert/scripts/install.sh      # OSINT 工具
   bash ~/.claude/skills/cti-expert/scripts/register.sh     # 技能 + 9 条命令 + MCP + 其他代理
   ```

   或在 Windows PowerShell 上（Python 依赖 + 其他代理；Claude Code 链接请从 Git Bash（而非 WSL）运行 `register.sh`）：

   ```powershell
   pip3 install -r "$env:USERPROFILE\.claude\skills\cti-expert\scripts\requirements.txt"
   py "$env:USERPROFILE\.claude\skills\cti-expert\scripts\register_agents.py"   # 为其他代理注册 /cti
   ```

5. **重启 Claude Code 桌面版** &mdash; 关闭并重新打开应用
6. **验证** &mdash; 在对话中输入 `/cti-status`，确认技能与命令均已加载（或输入 `/cti-expert` 直接加载技能）

<details>
<summary><b>系统要求</b></summary>
<br>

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
| git | 任意版本 | 克隆仓库 |

</details>

<br>

---

<br>

## 快速入门

> [!TIP]
> **新手，或在一台全新 VPS 上？** 下面几步带你从一台空机器到一个完成的案件，只需几分钟。核心功能无需 API 密钥。

```bash
# 1 — 安装工具（Linux/macOS）：Python + ffmpeg + Node + 全部 OSINT 工具
git clone https://github.com/7onez/cti-expert.git ~/.claude/skills/cti-expert
bash ~/.claude/skills/cti-expert/scripts/install.sh
# 2 — 向 Claude Code 及找到的其他所有代理注册技能 + 9 个 /cti* 命令 + MCP，然后重启它们
bash ~/.claude/skills/cti-expert/scripts/register.sh
#     （Windows：在 Git Bash 而非 WSL 中运行 register.sh —— WSL 的 ~ 是 Linux 家目录。Codex 中命令是 $cti。）
# 3 — 调查任何东西（无密钥，运行至闭合）：
/cti example.com
# 4 — 可选：解锁反向枢轴 + 图像视觉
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

<br>

---

<br>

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

<br>

---

<br>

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

<br>

---

<br>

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

<br>

### 工作流程图

**端到端工具与技能流** —— 一次 `/cti` 调用即跨越两层依次完成回忆（recall）、接案、可选的 Quarry 复用、采集、跨类型富化循环（默认自动批准计费枢轴；`--review` 改为逐轮批准）、研判与交付：第 1 层的 9 条已注册命令与 60 项技术，以及运行在内置 `intel_engine` 之上的 117 个 harness `@tool`（后端可为 claude、codex、omp 或任何兼容 OpenAI 的后端）：

<div align="center">
<img src="assets/workflow-skills.svg" alt="cti-expert 端到端工具与技能流 —— 跨双层时序图" width="900">
</div>

**完整 `/cti` · `/case` 流水线（AEAD）** —— 一个递归的 Acquire → Enrich → Assess → Deliver 循环：每个采集器都记录逐层结果（失败的层可重跑，绝不记为"空"），命中不超过 25 条的免费枢轴自动运行，计费或超量的枢轴经由 `proposal.json`——默认 AUTO 模式下自动批准，`--review` 下等待批准——只有与所有者关联的结果才会成为新种子：

<div align="center">
<img src="assets/workflow-case.svg" alt="cti-expert /case 流水线（AEAD）" width="820">
</div>

**`/webpivot` + 关联 + 付费 API 密钥流程** —— 无密钥基线始终运行，外加使用免费密钥的 ChongLuaDao、Validin 与 Webamon；计费引擎只有在设置了对应密钥且 `--free-only` / `no_spend` 关闭时才会加入；用量阈值只告警、绝不拦截，因此厂商返回的 HTTP 402/429 是唯一的限制：

<div align="center">
<img src="assets/workflow-apikeys.svg" alt="cti-expert /webpivot + 关联 + API 密钥工作流" width="820">
</div>

<sub>来源：<a href="workflow-skills.puml"><code>workflow-skills.puml</code></a> · <a href="workflow-case.puml"><code>workflow-case.puml</code></a> · <a href="workflow-apikeys.puml"><code>workflow-apikeys.puml</code></a> —— 由 <a href="https://plantuml.com">PlantUML</a> 渲染为 <b>SVG</b> 存放于 <a href="assets/"><code>assets/</code></a>（矢量图，任意缩放都清晰，且无需 Git-LFS）。修改源文件后重新渲染：</sub>

```bash
plantuml -tsvg -o assets workflow-case.puml workflow-apikeys.puml workflow-skills.puml
# 需要用于幻灯片的位图时追加 -tpng
```

<sub>参见 <a href="handbook/api-keys.md">API 密钥与 webpivot 指南</a>。</sub>

<br>

---

<br>

## 命令参考

> 下面的表格都是**约定命令** —— 技能加载之后（通过 `/cti` 或 `/cti-expert`）可用的完整技术词汇表。那 9 条已注册的入口命令（`/cti`、`/cti-recall`、`/cti-case`…）在上面的 [快速入门](#快速入门) 中。权威参考请见 **[SKILL.md](SKILL.md)**。

<details>
<summary><b>Acquire 采集</b> —— 数据收集类命令</summary>
<br>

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
<br>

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
<br>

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
<br>

| 命令 | 用途 |
|---------|---------|
| `/report` | 技术 INTSUM 报告 |
| `/report brief` | 高管摘要 |
| `/brief` | 通俗语言摘要 |
| `/workspace save` | 持久化案件工作区状态（稍后恢复） |

</details>

<details>
<summary><b>Web 基础设施枢轴与关联</b> —— 基础设施与同一运营者分析</summary>
<br>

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
<br>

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
<br>

| 命令 | 用途 |
|---------|---------|
| `/redact [file]` | 可分享的报告变体 —— 稳定的 `[EMAIL_1]` 占位符 + 可逆 JSON 映射（`.md`/`.json`/`.csv`）。按需启用；基础数据包保持未脱敏 |
| `/hash-id [hash]` | 在查询前先识别哈希的算法 —— 文件哈希还是凭据材料 |

</details>

<details>
<summary><b>深度流水线与知识库</b> —— 内置（vendored <code>intel_engine</code>）</summary>
<br>

内置于技能的 `intel_engine/` 之下（`intel_engine/harness/`、`tools/`、`knowledge/`、`cases/`）。`/backend` 解析为 SELF —— 无需配置。深度层依赖只需安装一次：`uv venv && uv pip install -r requirements.txt`。参见 [connectors/intel-backend.md](connectors/intel-backend.md)。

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

<br>

---

<br>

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

<br>

---

<br>

## 技术目录

<details>
<summary><b>60 种技术</b> —— 点击展开完整目录</summary>
<br>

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

<br>

---

<br>

## 报告格式

你从不需要专门索要输出。每一次 `/report`、`/brief` 与 `/case` 都会自动写出完整一套 —— 一个用于探索案件的交互式网页，外加供工具链与取证使用的机器可读文件。需要把报告分享到团队之外？加上 `--redact`，PII 就会被替换成稳定的占位符（之后还能还原）。

<table>
<tr>
<td width="50%" valign="top">

### 🌐 交互式 HTML 报告 —— *你真正会去读的那一份*

单个自包含文件 —— 不联网、不需服务器，任何浏览器都能打开。

- **仪表盘** —— KPI、暴露面仪表，以及饼图／柱状图／环形图
- **实体图** —— 可拖拽、可缩放，点击任意节点即可查看详情
- **基础设施与时间线** —— 拓扑图加上可交互的事件历史
- **指标与选择子** —— 每一个 IOC、联系方式、账号与钱包，并标注行为体 ↔ 受害者归属
- **导航** —— 全局搜索、分类菜单、深色／浅色主题、打印成 PDF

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

<br>

---

<br>

## 架构

<details>
<summary><b>项目结构</b> —— 点击展开</summary>
<br>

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
│   ├── autoupdate.py           到期时在后台重装并跑冒烟测试（每日；CTI_AUTOUPDATE=0 关闭）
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

<br>

---

<br>

## 专业工作流

| 工作流 | 适用人群 | 文件 |
|----------|----------|------|
| **记者信源核实** | 记者、事实核查员 | `workflows/wf-journalist.md` |
| **HR 背景筛查** | HR 从业者、招聘人员 | `workflows/wf-hr-screening.md` |
| **网络威胁情报** | 安全分析师、IR 团队 | `workflows/wf-threat-analyst.md` |
| **新兴威胁响应** | 回应 CVE、公告、攻击活动或行为体触发事件的 CTI 分析师 | `workflows/wf-emerging-threat.md` |
| **私家侦探** | 持照 PI、法务团队 | `workflows/wf-private-investigator.md` |

> 用 `/flow [type]` 启动交互式引导提示。

<br>

---

<br>

## 插件披露：运行、发送与获取的内容

把 CTI Expert 作为插件安装（或克隆）会给 Claude Code 带来以下内容。在你调用命令、开始会话或批准一次工具调用之前，这里的东西都不会运行——自动更新除外：会话启动、某条命令或 MCP 服务器每天在后台启动它一次（见下文；`CTI_AUTOUPDATE=0` 关闭）。

**它启动的本地进程**

- **钩子**（`hooks/hooks.json`，均为 `python3`）：
  - `leakguard.py` —— 在 `Write` / `Edit` / `NotebookEdit` 之前，阻止会把案件数据（运营者邮箱、案件域名、案件 ID）写入受跟踪文件的写入。
  - `actionguard.py` —— 在 `Bash` 和 MCP 工具调用之前，对外发动作（沙箱引爆、创建账户、发布到 MISP）请求确认。
  - `sessionguard.py` —— 会话开始时，报告可用的后端层级、MCP 工具数量是否变化、上次自动更新的结果，并在到期时启动一次更新。它写入 `intel_engine/MEMORY/hook_state.json`。
- **MCP 服务器** `intel` —— `intel_engine/harness/mcp-server`，一个在技能 venv 下运行 `mcp_server.py`（stdio JSON-RPC）的 bash 垫片。它只在本地运行。
- **脚本**：技能让 Claude 运行的 `scripts/` 和 `intel_engine/` 下的脚本（采集、知识库、报告渲染）。`scripts/install.sh` 用 uv 和 pip 安装 Python 包，从 npm 安装 Camofox 浏览器，并可添加可选二进制文件（pandoc、Graphviz、Node.js）。它在你运行它时运行，也通过自动更新运行。
- **自动更新** —— `scripts/autoupdate.py`，由 SessionStart 钩子、`scripts/backend/intel.py` 调度器和 MCP 服务器检查。到期时（上次成功运行 24 小时后，失败运行 6 小时后），它以本机已用的可选组重新运行安装脚本，再在 `scripts/smoke-test.sh` 与 Bash 都存在时运行该冒烟测试，在后台低优先级执行，上限 3 小时。它从不更新技能自身的代码。日志在 `intel_engine/MEMORY/autoupdate/`，状态在 `intel_engine/MEMORY/autoupdate.json`；`CTI_AUTOUPDATE=0` 关闭。

**网络目的地——只针对你给出的目标**

- **目标本身** —— 被调查的域名、URL 或 IP 的页面、DNS 记录和 TLS 证书。敌对目标只以被动方式或经你配置的代理获取。
- **无需密钥的公开来源** —— 证书透明度（crt.sh）、RDAP/WHOIS（`.vn` 使用 ChongLuaDao 的 WHOIS 端点）、Internet Archive Wayback Machine、被动 DNS（CIRCL、HackerTarget）、AlienVault OTX、urlscan.io 搜索、CIRCL cve-search 与 NVD、Shodan InternetDB、GLEIF、Tranco、ScanMalware 页面源码搜索（`CTI_SCANMALWARE=0` 可关闭）、PullPush Reddit 存档（`CTI_PULLPUSH=0` 可关闭）、abuse.ch Feodo Tracker、Tor Metrics（ExoneraTor、Onionoo）、PGP 密钥服务器、公开区块链浏览器、公开容器镜像仓库，以及 `search_pivot` 查询的搜索引擎。配置代理后，DNS 查询经代理发往 Google 与 Cloudflare 的 DNS-over-HTTPS。仅在你要求时查询：XposedOrNot（`/breach-names`）、NetAPI Top 1M（`/traffic --netapi`）和 OpenPhish（`CTI_OPENPHISH_OPT_IN=1`）。
- **需要密钥的供应商——仅当你把密钥加入 `.env`**。每家只收到你正在拓展的那个选择器。[`scripts/apikeys/registry.json`](scripts/apikeys/registry.json) 列出每个密钥解锁的内容。包括 ANY.RUN、Censys、Cert Spotter、ChongLuaDao、UK Companies House、DNSlytics、Filmot、FOFA、GrayHatWarfare、Hudson Rock、Hunter.how、Intelligence X、IPinfo、Monid（会把搜索内容转给各端点背后的供应商）、Netlas、OpenCorporates、OSINT Industries、CIRCL Passive DNS、PublicWWW、Quake、Quarry、SecurityTrails、SerpApi、Shodan、SocialListeningAPI、Spamhaus（HTTPS 黑名单与 Intelligence API）、Telegram（你自己的研究账号）、THINKPOL、urlscan.io、Validin、VirusTotal、AbuseIPDB、Webamon、WhoisXML、WiGLE 和 ZoomEye。`--free-only`（或案件范围中的 `no_spend`）会关闭所有计费调用。
- **更新来源——只经由安装脚本**（你运行的或自动更新运行的）：PyPI、npm、nodejs.org、go.dev 与 Go 模块代理、GitHub releases 以及 public-suffix 列表；每个下载的归档都会对照上游公布的校验和检查。
- **受门控的外发动作** —— 在 ANY.RUN 或 Webamon 中引爆样本、在目标上创建账户（`engage_account`，可能使用公共临时邮箱或短信服务）、推送或发布到 MISP。每个工具在没有明确确认时都会拒绝，`actionguard.py` 还会再问一次。

**它从不做的事**：没有遥测、没有分析统计，也不向作者发送任何内容。API 密钥从你的环境变量或被 gitignore 的 `.env` 读取，只发给所属的供应商。案件数据留在磁盘上：克隆中位于 `intel_engine/cases/`、`intel_engine/knowledge/` 和 `intel_engine/MEMORY/`，均被 gitignore；插件安装中位于数据根目录 `~/.config/cti-expert/`（或 `$CTI_DATA_HOME`），并从这些路径链接过去。

<br>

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

<br>

---

<br>

## 参与贡献

我们欢迎研究贡献、新技术与工作流改进。

<details>
<summary><b>贡献指南</b></summary>
<br>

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

<br>

---

<br>

## 许可证

**MIT 许可证** + 道德使用附加条款

你可以在 MIT 许可证下自由使用、修改与分发本技能，前提是保留原始署名、遵守上述道德使用准则，并对任何衍生作品做出清晰标注。

完整条文见 [LICENSE](LICENSE)。
第三方材料及其许可证与所需声明见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。

<br>

---

<br>

## 🙏 致谢与鸣谢

CTI Expert 站在开源社区与免费公益数据提供方的肩膀上。在此向下面每一个项目、厂商与免费 API 致以诚挚的感谢 —— 没有你们的工作，就没有这个技能。*（列出并不代表关联或背书；请始终遵守各提供方的服务条款。）*

| 类别 | 我们致谢的项目与免费服务 |
|----------|---------------------------------------------|
| **代理与运行时** | [Anthropic — Claude Code](https://claude.com/claude-code) · [Claude Agent SDK](https://github.com/anthropics/claude-agent-sdk-python) · [OpenAI — Codex](https://developers.openai.com/codex) · [Astral — uv](https://docs.astral.sh/uv/) · [Python](https://www.python.org) · [Node.js](https://nodejs.org) · [Bun](https://bun.sh) · [Rust](https://www.rust-lang.org) · [Pydantic](https://docs.pydantic.dev) · [Rich](https://github.com/Textualize/rich) · [python-socks](https://github.com/romis2012/python-socks) · [ipify](https://www.ipify.org)（`/cti-proxy` 背后的出口 IP 检查） · local model backends [Ollama](https://ollama.com) · [vLLM](https://github.com/vllm-project/vllm) · [LM Studio](https://lmstudio.ai) · OpenAI 兼容服务商，如 [DeepSeek](https://www.deepseek.com) · [Moonshot AI](https://www.moonshot.cn) · `/cti` 同时注册进的代理：[OpenCode](https://opencode.ai) · [Gemini CLI](https://github.com/google-gemini/gemini-cli) · [Qwen Code](https://github.com/QwenLM/qwen-code) · [Cursor](https://cursor.com) · [GitHub Copilot CLI](https://github.com/features/copilot/cli) · [Windsurf](https://windsurf.com) · [Factory Droid](https://factory.ai) · omp · pi · [Go](https://go.dev) · [Homebrew](https://brew.sh) |
| **浏览器与网页采集** | [Camofox — redf0x1](https://github.com/redf0x1/camofox-browser) · [Camoufox — daijro](https://github.com/daijro/camoufox) · [Requests](https://requests.readthedocs.io) · [FlareSolverr](https://github.com/FlareSolverr/FlareSolverr) · [cloudscraper](https://github.com/venomous/cloudscraper) · [Brotli](https://github.com/google/brotli) · [camofox-browser — jo-inc](https://github.com/jo-inc/camofox-browser)（可选的 MCP 浏览器） |
| **用户名、人物与社交** | [Maigret](https://github.com/soxoj/maigret) · [Sherlock](https://github.com/sherlock-project/sherlock) · [Blackbird](https://github.com/antoniaci/blackbird) · [instaloader](https://github.com/instaloader/instaloader) · [Osintgram](https://github.com/Datalux/Osintgram) · [toutatis](https://github.com/megadose/toutatis) · [ShareTrace](https://github.com/7onez/sharetrace) · [Telethon](https://github.com/LonamiWebs/Telethon) · [opentele2 — DedInc](https://github.com/DedInc/opentele2) · [GHunt — mxrch](https://github.com/mxrch/GHunt) · [Telegram API](https://core.telegram.org/api) · [TGStat](https://tgstat.com) · [Telemetr.io](https://telemetr.io) · [Keybase](https://keybase.io) · [Gravatar](https://gravatar.com) · [Disdex](https://disdex.io) · [CordCat](https://cord.cat) · [DisDog](https://dis.dog) · [Disboard](https://disboard.org) · [JAPI](https://docs.japi.rest/) · [Lanyard](https://github.com/Phineas/lanyard) · [FamilySearch](https://www.familysearch.org) · [FreeBMD](https://www.freebmd.org.uk) · [Filmot](https://filmot.com)（YouTube 字幕与频道历史） · [Monid](https://github.com/monid-ai/monid) · [SocialListeningAPI](https://sociallisteningapi.com) · [PullPush](https://pullpush.io) · [THINKPOL](https://think-pol.com) · [reverse-api-engineer — kalil0321](https://github.com/kalil0321/reverse-api-engineer)（`/api-map` 的思路来源；未复制代码） · [WhatsMyName — WebBreacher](https://github.com/WebBreacher/WhatsMyName) · [CreationDate — WizardLoop](https://github.com/WizardLoop/CreationDate)（MIT，Telegram 账号注册时间数据） · [TelegramDB](https://telegramdb.org) · [Lyzem](https://lyzem.com) · [Tokcount](https://tokcount.com) · [InstaHunt](https://instahunt.co) · [RedditMetis](https://redditmetis.com) · [Reddit Comment Search](https://www.redditcommentsearch.com) · [Reddit User Analyser](https://reddit-user-analyser.netlify.app) · [IDCrawl](https://www.idcrawl.com) · [Epieos](https://epieos.com) · [BillionGraves](https://billiongraves.com) · [Find a Grave](https://www.findagrave.com) |
| **邮箱与泄露数据** | [Holehe](https://github.com/megadose/holehe) · [h8mail](https://github.com/khast3x/h8mail) · [theHarvester](https://github.com/laramies/theHarvester) · [Have I Been Pwned](https://haveibeenpwned.com) · [Hudson Rock](https://www.hudsonrock.com) · [Intelligence X](https://intelx.io) · [OSINT Industries](https://www.osint.industries) · [LeakCheck](https://leakcheck.io) · [Lunar Domain Exposure](https://lunarcyber.com) · [keys.openpgp.org](https://keys.openpgp.org) · [Ubuntu keyserver](https://keyserver.ubuntu.com) · [Proton OpenPGP keyserver](https://proton.me) · [XposedOrNot](https://xposedornot.com)（`/breach-names` 背后的泄露事件名称） · [Guerrilla Mail](https://www.guerrillamail.com) · [Maildrop](https://maildrop.cc)（供已确认的 `/engage` 使用的临时邮箱） · [EmailRep](https://emailrep.io) · [Hunter.io](https://hunter.io) · [MXToolbox](https://mxtoolbox.com) · [Kickbox](https://kickbox.com) · [IntelBase](https://intelbase.is) · [Reverse Contact](https://www.reversecontact.com) |
| **域名、DNS、证书与基础设施** | [Subfinder](https://github.com/projectdiscovery/subfinder) · [Amass](https://github.com/owasp-amass/amass) · [assetfinder](https://github.com/tomnomnom/assetfinder) · [findomain](https://github.com/Findomain/Findomain) · [httpx](https://github.com/projectdiscovery/httpx) · [GAU](https://github.com/lc/gau) · [crt.sh](https://crt.sh) · [Shodan](https://www.shodan.io) (search · [InternetDB](https://internetdb.shodan.io) · [CTL](https://ctl.shodan.io)) · [Censys](https://censys.io) · [Netlas](https://netlas.io) · [Validin](https://validin.com) · [SecurityTrails](https://securitytrails.com) · [DNSlytics](https://dnslytics.com) · [ZETAlytics / ZoneCruncher](https://zetalytics.com) · [SSLMate CertSpotter](https://sslmate.com/certspotter/) · [crt.name](https://crt.name) · [agniops](https://app.agniops.in) · [CIRCL Passive DNS / Passive SSL](https://www.circl.lu/services/) · [WhoisXML API](https://whoisxmlapi.com) · [Whoxy](https://www.whoxy.com) · [whoisdomain](https://github.com/mboot-github/WhoisDomain) · [IPinfo](https://ipinfo.io) · [ipwho.is](https://ipwho.is) · [ViewDNS](https://viewdns.info) · [HackerTarget](https://hackertarget.com) · [Tranco](https://tranco-list.eu) · [Mozilla Public Suffix List](https://publicsuffix.org) · [CertKit](https://certkit.io) · [CertIndex](https://ctindex.io) · [IANA RDAP bootstrap](https://data.iana.org/rdap/) · [Hurricane Electric BGP Toolkit](https://bgp.he.net) · [ip-api](https://ip-api.com) · [JARM — Salesforce](https://github.com/salesforce/jarm) · [mmh3](https://github.com/hajimes/mmh3) · [BIND `dig` — ISC](https://www.isc.org/bind/) · [Sysinternals Whois](https://learn.microsoft.com/sysinternals/downloads/whois) · [psycopg](https://www.psycopg.org)（crt.sh PostgreSQL 备用通道） · [Cloudflare DNS over HTTPS](https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/)（用于邮件与 CNAME 检查的 1.1.1.1 解析器） · [NetAPI Top 1M](https://netapi.com)（`/traffic --netapi`） · [Majestic Million](https://majestic.com) · [Google Public DNS](https://dns.google) · [Cloudflare 1.1.1.1](https://one.one.one.one)（使用代理时的 DNS-over-HTTPS） · [RDAP.org](https://rdap.org) · [ARIN](https://www.arin.net) · [RIPE NCC](https://www.ripe.net) · [VNNIC](https://vnnic.vn) · [bgp.tools](https://bgp.tools) · [who.is](https://who.is) · [mnemonic Passive DNS](https://www.mnemonic.no) · [Netcraft](https://www.netcraft.com) · [BuiltWith](https://builtwith.com) · [HypeStat](https://hypestat.com) · [StatsCrop](https://www.statscrop.com) · [web-check — Lissy93](https://github.com/Lissy93/web-check) · [SynapsInt](https://synapsint.com) |
| **威胁情报与沙箱** | [ChongLuaDao](https://chongluadao.vn)（自有 feed、Shield 与 WHOIS） · [VirusTotal](https://www.virustotal.com) · [urlscan.io](https://urlscan.io) · [ScanMalware](https://scanmalware.com) · [Webamon](https://webamon.com) · [ANY.RUN](https://any.run) · [GreyNoise](https://www.greynoise.io) · [AbuseIPDB](https://www.abuseipdb.com) · [AlienVault OTX](https://otx.alienvault.com) · [abuse.ch](https://abuse.ch) (URLhaus · ThreatFox · MalwareBazaar · Feodo Tracker) · [CIRCL cve-search](https://www.circl.lu) · [NVD](https://nvd.nist.gov) · [ransomware.live](https://www.ransomware.live) · [MISP](https://www.misp-project.org) · [PublicWWW](https://publicwww.com) · [Spamhaus](https://www.spamhaus.org) · [OpenPhish](https://openphish.com)（需手动启用） · [Tor Metrics — The Tor Project](https://metrics.torproject.org)（`/tor-history` 背后的 ExoneraTor 与 Onionoo） · [PhishTank](https://phishtank.org) · [ScamAdviser](https://www.scamadviser.com) · [destroy.tools](https://destroy.tools) · [Fox-IT](https://www.fox-it.com)（NetScaler 版本哈希研究） · Cisco、Citrix、F5、Fortinet 与 Palo Alto Networks 的安全公告 |
| **搜索引擎与广告** | [SerpApi](https://serpapi.com) · [Bright Data SERP API](https://brightdata.com) · [Brave Search](https://search.brave.com) · [DuckDuckGo](https://duckduckgo.com) · [grep.app](https://grep.app) · [Google Ads Transparency Center](https://adstransparency.google.com) · [Common Crawl](https://commoncrawl.org) · [Google sellers.json](https://iabtechlab.com/sellers-json/)（IAB Tech Lab） · [DorkSearch](https://dorksearch.com) · [Sogou](https://www.sogou.com) |
| **密钥、代码与暴露面** | [TruffleHog](https://github.com/trufflesecurity/trufflehog) · [Gitleaks](https://github.com/gitleaks/gitleaks) · [GitHub CLI](https://cli.github.com) · [GrayHatWarfare](https://grayhatwarfare.com) · [Docker Hub](https://hub.docker.com) · [GitHub Container Registry](https://ghcr.io) · [Quay.io](https://quay.io) · [Sourcegraph](https://sourcegraph.com) · [GitDorker — obheda12](https://github.com/obheda12/GitDorker) |
| **电话** | [PhoneInfoga](https://github.com/sundowndev/phoneinfoga) · FreeCNAM · WhoCalld · [NumVerify](https://numverify.com) · [Twilio Lookup](https://www.twilio.com) · [Moriarty Project — AzizKpln](https://github.com/AzizKpln/Moriarty-Project) · [receive-sms-free.cc](https://receive-sms-free.cc) · [receive-sms.cc](https://receive-sms.cc)（供已确认的 `/engage` 使用的公共号码） |
| **地理定位与 WiFi** | [OpenStreetMap](https://www.openstreetmap.org) · [what3words](https://what3words.com) · [Overpass Turbo](https://overpass-turbo.eu) · [WiGLE](https://wigle.net) · [MAC Vendors](https://macvendors.com) · [GeoSpy](https://geospy.web.app) · [EarthCam](https://www.earthcam.com) |
| **图像、媒体与视觉** | [ExifTool](https://exiftool.org) · [TinEye](https://tineye.com) · [FaceCheck.id](https://facecheck.id) · [FotoForensics](https://fotoforensics.com) · [picarta.ai](https://picarta.ai) · [Tesseract OCR](https://github.com/tesseract-ocr/tesseract) · [FFmpeg](https://ffmpeg.org) · [ImageMagick](https://imagemagick.org) · [RMBG](https://huggingface.co/briaai/RMBG-1.4) · [rmbg-cli — mrgoonie](https://github.com/mrgoonie/rmbg) · [multix CLI — mrgoonie](https://github.com/mrgoonie/multix-cli) · [Google Gemini](https://ai.google.dev) · [pyzbar](https://github.com/NaturalHistoryMuseum/pyzbar) / [ZBar](https://github.com/mchehab/zbar) · [whisper-ctranslate2](https://github.com/Softcatala/whisper-ctranslate2) · [Yandex Images](https://yandex.com/images) · [Bing Visual Search](https://www.bing.com/visualsearch) · [Google Lens](https://lens.google) · [PimEyes](https://pimeyes.com) · [python-qrcode](https://github.com/lincolnloop/python-qrcode) · [Face2social](https://face2social.com) · [Forensically — 29a.ch](https://29a.ch/photo-forensics/) · [Pic2Map](https://www.pic2map.com) · [Metadata Remover](https://metadataremover.ai) · [c2pa-rs / c2patool — Content Authenticity Initiative](https://github.com/contentauth/c2pa-rs)（`/c2pa` 背后的可选签名校验） |
| **区块链** | [Blockchair](https://blockchair.com) · [Etherscan](https://etherscan.io) · [Blockscout](https://www.blockscout.com) · [litecoinspace.org](https://litecoinspace.org) · [Koios (Cardano)](https://www.koios.rest) · [Subscan](https://subscan.io) · [WalletExplorer](https://www.walletexplorer.com) · [Chainabuse](https://www.chainabuse.com) · [Blockstream Esplora](https://blockstream.info) · [Tronscan](https://tronscan.org) · [CoinGecko](https://www.coingecko.com)（价格换算） · [SomeNano](https://somenano.com)（公共 Nano 节点） · [Nanexplorer](https://nanexplorer.com/nano) · [Breadcrumbs](https://www.breadcrumbs.app) · [Blockchain.com](https://www.blockchain.com/explorer) · [BscScan](https://bscscan.com) · [Polygonscan](https://polygonscan.com) · [Snowtrace](https://snowtrace.io) · [Solscan](https://solscan.io) · [Ransomwhere](https://ransomwhe.re) |
| **中国／中文圈侦察** | [ENScan_GO](https://github.com/wgpsec/ENScan_GO) · [Kunyu](https://github.com/knownsec/Kunyu) · [fofax](https://github.com/xiecat/fofax) · [PyDork](https://github.com/blacknon/pydork) · [MediaCrawler](https://github.com/NanmiCoder/MediaCrawler) · [pypinyin](https://github.com/mozillazg/python-pinyin) · [OpenCC](https://github.com/BYVoid/OpenCC) · [jieba](https://github.com/fxsjy/jieba) · [FOFA](https://fofa.info) · [Quake (360)](https://quake.360.net) · [ZoomEye](https://www.zoomeye.ai) · [Hunter.how](https://hunter.how) · [GSXT](https://www.gsxt.gov.cn) · [信用中国](https://www.creditchina.gov.cn) · [Cninfo](http://www.cninfo.com.cn) · [MIIT ICP register](https://beian.miit.gov.cn) · vvhan ICP mirror（`api.vvhan.com`，2026-11 起离线） · [Tianyancha](https://www.tianyancha.com) · [Qichacha](https://www.qcc.com) · [Baidu](https://www.baidu.com) |
| **支付通道与哈希** | [ISO 13616 / ISO 7064](https://www.iso.org) (IBAN + mod-97 standards) · [NAPAS / VietQR](https://vietqr.vn) · [name-that-hash](https://github.com/HashPals/Name-That-Hash) |
| **企业与应用注册信息** | [masothue.com](https://masothue.com) · [hsctvn.com](https://hsctvn.com) · [doanhnghiep.biz](https://doanhnghiep.biz) · [thuvienphapluat.vn](https://thuvienphapluat.vn) · [infocom.vn](https://infocom.vn) · [tratencongty.com](https://www.tratencongty.com)（越南税号／企业注册库）· [GLEIF](https://www.gleif.org) · [UK Companies House](https://find-and-update.company-information.service.gov.uk) · [OpenCorporates](https://opencorporates.com) · [recherche-entreprises (France)](https://recherche-entreprises.api.gouv.fr) · [Brønnøysund Register Centre (Norway)](https://data.brreg.no) · [PRH (Finland)](https://avoindata.prh.fi) · [SEC EDGAR](https://www.sec.gov/edgar) · [Google Play](https://play.google.com)（应用开发者法定名称） · [Bundesanzeiger (Germany)](https://www.bundesanzeiger.de) · [BODACC (France)](https://www.bodacc.fr) · [FINRA BrokerCheck](https://brokercheck.finra.org) · [Apple App Store](https://apps.apple.com) |
| **技艺与方法论** | [Rexxfield](https://rexxfield.com) · [ParanoidLab](https://paranoidlab.com) · [Social Links](https://sociallinks.io) · [SOsintOps — Speculator Project](https://github.com/SOsintOps/Speculator-Project) · [Wukong](https://github.com/SOsintOps/Wukong) (China-layer tool survey & access-reality matrix) · [Exploratores](https://github.com/SOsintOps/Exploratores) (reversible-redaction and IBAN-analysis *techniques* — independently reimplemented from its published documentation; that project is AGPL-3.0 and **no code was copied**) · [APWG eCrime 研究](https://ecrimeresearch.org)（八项技术背后的 2026 年论文）· [ISECOM](https://www.isecom.org)（Pete Herzog 的对手建模框架，AAM 叠加层即以此为基础） · [Bellingcat](https://www.bellingcat.com)（历史分析 ID 枢轴方法与 TikTok Timestamp） · [OSINT-BIBLE — AlexandreVandamme59](https://github.com/AlexandreVandamme59/OSINT-BIBLE) · [OPSEC — 0xbitx](https://github.com/0xbitx/OPSEC) · [OPSEC-OSINT-Tools — airborne-commando](https://github.com/airborne-commando/OPSEC-OSINT-Tools)（最后三项仅借鉴思路；**未复制任何文字或代码**） |
| **二进制分析** | [REA — morluto](https://github.com/morluto/rea)（npm `rea-agents`，MIT；固定 7.2.0，仅静态命令——`/binary` 背后的深度静态分析层） · [Koodous](https://koodous.com)（APK 信誉查询） |
| **检测内容与狩猎（只链接、绝不复制）** | [Yamato Security](https://github.com/Yamato-Security)：[Hayabusa](https://github.com/Yamato-Security/hayabusa) · [Takajō](https://github.com/Yamato-Security/takajo) · [Suzaku](https://github.com/Yamato-Security/suzaku) · [Senrigan](https://github.com/Yamato-Security/senrigan)（AGPL-3.0——仅署名与链接，从不打包或运行） · [hayabusa-rules](https://github.com/Yamato-Security/hayabusa-rules) · [suzaku-rules](https://github.com/Yamato-Security/suzaku-rules)（Detection Rule License 1.1——每条规则的作者保留在 `hunt_rules_yamato.json` 中，任何报告的命中都必须保留） · [EventLog-Baseline-Guide](https://github.com/Yamato-Security/EventLog-Baseline-Guide)（MIT——改编为 `telemetry_baselines.json`） · [SigmaHQ](https://github.com/SigmaHQ/sigma)（Sigma 规则格式及 hayabusa-rules 中的上游规则） · [Packt — *Advanced Cyber Threat Intelligence and Hunting* companion repo](https://github.com/PacktPublishing/Advanced-Cyber-Threat-Intelligence-and-Hunting)（MIT，© 2026 Packt——改编了行为体评分、严重度分级、新兴威胁响应与行为体画像方法；链接 67 条狩猎查询） · [MITRE Cyber Analytics Repository](https://car.mitre.org) · [PEAK threat hunting — Splunk SURGe](https://www.splunk.com/en_us/blog/security/peak-threat-hunting-framework.html) · [IOK rules — phish.report](https://github.com/phish-report/IOK)（ODbL-1.0，仅在你要求时下载，从不打包） |
| **研究与分析技艺** | Richards J. Heuer Jr.，[*Psychology of Intelligence Analysis*](https://www.cia.gov/resources/csi/books-monographs/psychology-of-intelligence-analysis-2/)（CIA CSI——ACH 与偏差检查） · Caltagirone, Pendergast & Betz，[*The Diamond Model of Intrusion Analysis*](https://www.activeresponse.org/wp-content/uploads/2013/07/diamond.pdf) · Strom et al.，[*MITRE ATT&CK: Design and Philosophy*](https://attack.mitre.org/docs/ATTACK_Design_and_Philosophy_March_2020.pdf) · Daszczyszak et al.，[*TTP-Based Hunting*](https://www.mitre.org/news-insights/publication/ttp-based-hunting)（MITRE） · David J. Bianco，[*The Pyramid of Pain*](https://detect-respond.blogspot.com/2013/03/the-pyramid-of-pain.html) · OHCHR & UC Berkeley Human Rights Center，[*Berkeley Protocol on Digital Open Source Investigations*](https://www.ohchr.org/sites/default/files/2024-01/OHCHR_BerkeleyProtocol.pdf) · 论文：[EXPOSURE](https://www.ndss-symposium.org/ndss2011/exposure-finding-malicious-domains-using-passive-dns-analysis/)（Bilge et al.） · [Notos](https://www.usenix.org/conference/usenixsecurity10/building-dynamic-reputation-system-dns) 与 [Understanding the Mirai Botnet](https://www.usenix.org/conference/usenixsecurity17/technical-sessions/presentation/antonakakis)（Antonakakis et al.） · [FANCI](https://www.usenix.org/conference/usenixsecurity18/presentation/schuppen)（Schüppen et al.） · [匿名市场测量](https://www.usenix.org/conference/usenixsecurity15/technical-sessions/presentation/soska)（Soska & Christin） · [暗网／深网挖掘](https://arxiv.org/abs/1607.08583)（Nunes et al.） · [地下市场评价体系](https://www.ndss-symposium.org/ndss-paper/understanding-and-analyzing-appraisal-systems-in-the-underground-marketplaces/)（Li & Liao） · [欺诈账号交易](https://www.usenix.org/conference/usenixsecurity13/technical-sessions/paper/thomas)（Thomas et al.） · [互联网规模的作者识别](https://intelli-sec.cs.berkeley.edu/papers/sp12.pdf)（Narayanan et al.） · [社交网络去匿名化](https://www.cs.utexas.edu/~shmat/shmat_oak09.pdf)（Narayanan & Shmatikov） · *How Unique and Traceable Are Usernames?*（Perito et al., PETS 2011） · [*A Fistful of Bitcoins*](https://cseweb.ucsd.edu/~smeiklejohn/files/imc13.pdf)（Meiklejohn et al.） · [勒索软件追踪](https://research.google/pubs/tracking-ransomware-end-to-end/)（Huang et al.） · [Zcash 的匿名性](https://www.usenix.org/conference/usenixsecurity18/presentation/kappos)（Kappos et al.） · [*Dos and Don'ts of ML in Computer Security*](https://www.usenix.org/conference/usenixsecurity22/presentation/arp)（Arp et al.） · [CTIBench](https://proceedings.neurips.cc/paper_files/paper/2024/file/5acd3c628aa1819fbf07c39ef73e7285-Paper-Datasets_and_Benchmarks_Track.pdf)（Alam et al.） · [CTI2TTP](https://arxiv.org/abs/2605.25836v2)（Cheng et al.，预印本）——完整引用及各自的影响见 [`docs/research-sources.md`](docs/research-sources.md) · 使用 [book-to-skill — virgiliojr94](https://github.com/virgiliojr94/book-to-skill)（MIT）提取 |
| **交通追踪** | [ADS-B Exchange](https://www.adsbexchange.com) · [Flightradar24](https://www.flightradar24.com) · [MarineTraffic](https://www.marinetraffic.com) · [VesselFinder](https://www.vesselfinder.com) · [FlightAware](https://www.flightaware.com) · [Icarus Flights](https://icarus.flights) · [LiveATC](https://www.liveatc.net) · [NICB VINCheck](https://www.nicb.org/vincheck) · [FAXVIN](https://www.faxvin.com) · [Plate Recognizer](https://platerecognizer.com) |
| **暗网** | [Ahmia](https://ahmia.fi) · [OnionSearch](https://github.com/megadose/OnionSearch) · [ransomwatch](https://github.com/joshhighet/ransomwatch) · [OnionScan — s-rah](https://github.com/s-rah/onionscan) · [darknetlive](https://darknetlive.com) · [DDoSecrets](https://ddosecrets.org) |
| **云与文档** | [MSFTRecon](https://github.com/Arcanum-Sec/msftrecon) · [Xeuledoc](https://github.com/Malfrats/xeuledoc) · [oletools](https://github.com/decalage2/oletools) · [poppler](https://poppler.freedesktop.org) · [qpdf](https://github.com/qpdf/qpdf) · [mat2](https://0xacab.org/jvoisin/mat2) · [The Sleuth Kit](https://www.sleuthkit.org) · [LiME](https://github.com/504ensicsLabs/LiME)（Linux 内存采集） |
| **网页存档** | [Internet Archive — Wayback](https://web.archive.org) · [archive.today](https://archive.today) · [Common Crawl](https://commoncrawl.org) · [Waymore](https://github.com/xnl-h4ck3r/waymore) · [wayback-google-analytics — Bellingcat](https://github.com/bellingcat/wayback-google-analytics) |
| **报告、图表与渲染** | [pandoc](https://pandoc.org) · [TeX Live / XeLaTeX](https://tug.org/texlive/) · [MiKTeX](https://miktex.org) · [LibreOffice](https://www.libreoffice.org) · [python-docx](https://github.com/python-openxml/python-docx) · [openpyxl](https://openpyxl.readthedocs.io) · [Matplotlib](https://matplotlib.org) · [NumPy](https://numpy.org) · [NetworkX](https://networkx.org) · [Graphviz](https://graphviz.org) · [Mermaid](https://mermaid.js.org) · [Pele — Obsidian](https://github.com/obsidianmd/pele)（Mermaid → SVG 渲染器） · [librsvg](https://gitlab.gnome.org/GNOME/librsvg) · [Cytoscape.js](https://js.cytoscape.org) + [fCoSE · cose-base · layout-base — iVis@Bilkent](https://github.com/iVis-at-Bilkent/cytoscape.js-fcose)（交互式网络图） · [PlantUML](https://plantuml.com) · [diagrams](https://diagrams.mingrammer.com) · [CairoSVG](https://cairosvg.org) · [Pillow](https://python-pillow.org) · [Noto fonts](https://fonts.google.com/noto) · [DejaVu fonts](https://dejavu-fonts.github.io) · [jq](https://jqlang.github.io/jq/) · [ASN](https://github.com/nitefood/asn) · [bao-cao-tieng-viet — tadyuh76](https://github.com/tadyuh76/bao-cao-tieng-viet)（越南语报告写作配套技能） |
| **内置与改编的第三方代码（MIT / Apache-2.0）** | [Archify — tt-a1i](https://github.com/tt-a1i/archify) v3.3.4（Apache-2.0，精简后的渲染器，用于 HTML 报告的 Blueprint 图；保留 NOTICE 与早期 MIT 授权） · [Diagram Design — Cathryn Lavery](https://github.com/cathrynlavery/diagram-design)（MIT，保留风格指南与检查器；改编了编辑式实体／拓扑 SVG 规则） · [Diagram AI Generator — carlosmgv02](https://github.com/carlosmgv02/diagram-ai-generator)（MIT，改编云架构图思路；仅署名，未打包上游代码） —— 版本锁定、许可证与精简说明见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) · [DeadRecon — getdeadrecon](https://github.com/getdeadrecon/deadrecon)（MIT，重定向防护、经代理的 DNS 与 `/egress-report` 改编自该项目） |
| **标准与框架** | [OWASP](https://owasp.org) · [MITRE ATT&CK](https://attack.mitre.org) · [STIX 2.1 (OASIS)](https://oasis-open.github.io/cti-documentation/) · [ICD 203 — Analytic Standards (ODNI)](https://www.dni.gov/files/documents/ICD/ICD-203.pdf) · Admiralty / NATO source-reliability code · [FIRST TLP 2.0](https://www.first.org/tlp/) · [FIRST CVSS v3.1](https://www.first.org/cvss/v3.1/specification-document) · [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) · [NIST SP 800-61](https://csrc.nist.gov/pubs/sp/800/61/r2/final) · [CWE](https://cwe.mitre.org) · [Sigma specification](https://sigmahq.io) · [Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License) · [AWS Threat Technique Catalog](https://aws-samples.github.io/threat-technique-catalog-for-aws/) · [C2PA Content Credentials](https://c2pa.org) · [IPTC digital source types](https://iptc.org) |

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

<br>

---

<br>

<div align="center">

### 由 [Hieu Ngo](https://www.linkedin.com/in/hieu-minh-ngo-hieupc/) 用心打造

<p>
  <a href="https://www.linkedin.com/in/hieu-minh-ngo-hieupc/"><img src="https://img.shields.io/badge/LinkedIn-Hieu_Ngo-0A66C2?style=for-the-badge&logo=linkedin&logoColor=white" alt="LinkedIn"></a>&nbsp;
  <a href="mailto:hieu.ngo@chongluadao.vn"><img src="https://img.shields.io/badge/Email-hieu.ngo%40chongluadao.vn-0080ff?style=for-the-badge&logo=gmail&logoColor=white" alt="Email"></a>&nbsp;
  <a href="https://chongluadao.vn"><img src="https://img.shields.io/badge/Web-chongluadao.vn-00c853?style=for-the-badge&logo=googlechrome&logoColor=white" alt="Website"></a>&nbsp;
  <a href="https://github.com/7onez"><img src="https://img.shields.io/badge/GitHub-7onez-181717?style=for-the-badge&logo=github&logoColor=white" alt="GitHub"></a>&nbsp;
  <a href="https://github.com/Zeroska"><img src="https://img.shields.io/badge/Contributor-Zeroska-6f42c1?style=for-the-badge&logo=github&logoColor=white" alt="Contributor: Zeroska"></a>
</p>

<sub>如果这个工具对你的工作有帮助，欢迎点个 star。它能帮更多人发现它。</sub>

</div>
