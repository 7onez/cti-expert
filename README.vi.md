<div align="center">

<img src="https://github.com/7onez/cti-expert/releases/download/demo-media/hero-vi.webp" width="100%" alt="CTI Expert: một đường link, một báo cáo hoàn chỉnh">

<p><b>Skill miễn phí, mã nguồn mở cho Claude Code, dùng cho tình báo mối đe dọa và điều tra OSINT</b></p>

<p>
<a href="CHANGELOG.md"><img src="https://img.shields.io/badge/version-2.12-1d8bff?labelColor=0b1b33" alt="Version 2.12"></a>&nbsp;
<a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-1d8bff?labelColor=0b1b33" alt="MIT license"></a>&nbsp;
<a href="handbook/api-keys.md"><img src="https://img.shields.io/badge/API_keys-optional-1d8bff?labelColor=0b1b33" alt="API keys: optional"></a>&nbsp;
<a href="https://github.com/7onez/cti-expert/stargazers"><img src="https://img.shields.io/github/stars/7onez/cti-expert?style=flat&label=stars&color=ff8a1f&labelColor=0b1b33" alt="GitHub stars"></a>
</p>

<p><a href="README.md">English</a> &nbsp;|&nbsp; <b>Tiếng Việt</b> &nbsp;|&nbsp; <a href="README.zh-CN.md">中文</a></p>

<sub>Xây dựng bởi <a href="https://www.linkedin.com/in/hieu-minh-ngo-hieupc/"><b>Hieu Ngo</b></a> &bull; <a href="mailto:hieu.ngo@chongluadao.vn">hieu.ngo@chongluadao.vn</a> &bull; <a href="https://chongluadao.vn">chongluadao.vn</a></sub><br>
<sub>Người đóng góp chính &bull; <a href="https://github.com/Zeroska"><b>Zeroska</b></a> &bull; <a href="mailto:khuong.nguyen@chongluadao.vn">khuong.nguyen@chongluadao.vn</a></sub>

</div>

<br>

Chỉ cần đưa cho CTI Expert một đường link, địa chỉ email, tên người dùng, số điện thoại, ví tiền mã hóa hoặc một tệp. CTI Expert thu thập dữ liệu công khai, tìm các trang web và tài khoản liên quan, rồi loại bỏ những kết quả trùng hợp. Sau đó, công cụ viết báo cáo, ghi rõ nguồn và xếp hạng của từng phát hiện. Bạn có thể bắt đầu mà không cần API key.

<p align="center">
<a href="#cài-đặt"><b>Cài đặt</b></a> &nbsp;|&nbsp;
<a href="#một-vụ-thật-bắt-đầu-từ-một-đường-link"><b>Báo cáo mẫu</b></a> &nbsp;|&nbsp;
<a href="#các-lệnh"><b>Các lệnh</b></a> &nbsp;|&nbsp;
<a href="docs/guide.vi.md"><b>Hướng dẫn đầy đủ</b></a> &nbsp;|&nbsp;
<a href="docs/changelog.vi.md"><b>Lịch sử cập nhật</b></a>
</p>

https://github.com/user-attachments/assets/1a50784a-990b-4bb6-b7ab-48d5ad4a9956

## Một vụ thật, bắt đầu từ một đường link

Đường link dẫn đến một trang đăng nhập WhatsApp Web giả mạo. Nếu quét mã QR trên trang này, nạn nhân sẽ liên kết tài khoản của mình với thiết bị của kẻ gian.

<table>
<tr>
<td width="50%" valign="top"><a href="https://github.com/7onez/cti-expert/releases/download/demo-media/graph-network-vi.webp"><img src="https://github.com/7onez/cti-expert/releases/download/demo-media/graph-network-vi.webp" width="100%" alt="48 tên miền cùng nối về 1 người mua"></a><br>Một người mua đã đăng ký 48 tên miền trong 6 tuần, tất cả dưới cùng một mã khách hàng.</td>
<td width="50%" valign="top"><a href="https://github.com/7onez/cti-expert/releases/download/demo-media/graph-calendar-vi.webp"><img src="https://github.com/7onez/cti-expert/releases/download/demo-media/graph-calendar-vi.webp" width="100%" alt="Lịch mua 48 tên miền: 34 tên miền được mua sau lần khóa đầu tiên"></a><br>Khóa từng tên miền không ngăn được chiến dịch lừa đảo này.</td>
</tr>
</table>

**6 tên miền liên quan vẫn chưa bị khóa** tính đến ngày 29/12/2026. Báo cáo khuyến nghị báo các tên miền này cho nhà đăng ký trong vòng một tuần.

<p align="center">
<a href="https://github.com/7onez/cti-expert/releases/download/demo-media/sample-report.pdf"><img src="https://github.com/7onez/cti-expert/releases/download/demo-media/sample-pages.webp" width="100%" alt="Các trang của báo cáo mẫu, phía sau là mạng lưới tên miền trong báo cáo"></a>
</p>

**Mở báo cáo mẫu (tiếng Anh):** [PDF, 44 trang](https://github.com/7onez/cti-expert/releases/download/demo-media/sample-report.pdf) | [Word](https://github.com/7onez/cti-expert/releases/download/demo-media/sample-report.docx) | [Bản tóm tắt 4 trang](https://github.com/7onez/cti-expert/releases/download/demo-media/sample-brief.pdf) | [Bản web](https://github.com/7onez/cti-expert/releases/download/demo-media/sample-report.html)

<table>
<tr>
<td width="50%" valign="top"><a href="https://github.com/7onez/cti-expert/releases/download/demo-media/sample-key-judgments.webp"><img src="https://github.com/7onez/cti-expert/releases/download/demo-media/sample-key-judgments.webp" width="100%" alt="Nhận định chính"></a><br><b>Nhận định chính</b><br><sub>Kết luận nằm ở đầu, mỗi điểm có mức độ tin cậy và xếp hạng</sub></td>
<td width="50%" valign="top"><a href="https://github.com/7onez/cti-expert/releases/download/demo-media/sample-linked-domains.webp"><img src="https://github.com/7onez/cti-expert/releases/download/demo-media/sample-linked-domains.webp" width="100%" alt="Các tên miền liên quan"></a><br><b>Các tên miền liên quan</b><br><sub>Nhóm theo mã khách hàng hoặc chứng chỉ dùng chung</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><a href="https://github.com/7onez/cti-expert/releases/download/demo-media/sample-same-page.webp"><img src="https://github.com/7onez/cti-expert/releases/download/demo-media/sample-same-page.webp" width="100%" alt="Cùng một trang giả"></a><br><b>Cùng một trang giả</b><br><sub>30 ảnh chụp đặt cạnh nhau, mã QR đã che</sub></td>
<td width="50%" valign="top"><a href="https://github.com/7onez/cti-expert/releases/download/demo-media/sample-attribution.webp"><img src="https://github.com/7onez/cti-expert/releases/download/demo-media/sample-attribution.webp" width="100%" alt="Cơ sở của kết luận"></a><br><b>Cơ sở của kết luận</b><br><sub>Bằng chứng nào ủng hộ, giả thuyết nào bị loại và điều gì còn bỏ ngỏ</sub></td>
</tr>
</table>

<p align="center">
<img src="https://github.com/7onez/cti-expert/releases/download/demo-media/sample-web.webp" width="100%" alt="Bản web của cùng báo cáo: tìm kiếm, xem sơ đồ liên kết, dòng thời gian và bằng chứng.">
<br><sub>Bản web của cùng báo cáo: tìm kiếm, xem sơ đồ liên kết, dòng thời gian và bằng chứng.</sub>
</p>

## Cài đặt

Chỉ cần một lệnh để cài CTI Expert, các công cụ đi kèm và các lệnh `/cti`. Quá trình cài mất khoảng 15 phút và cần tối đa 12 GB dung lượng trống, phần lớn dành cho trình duyệt mà CTI Expert dùng để mở trang web và phần mềm tạo file PDF.

**macOS, Linux và WSL**

```bash
curl -fsSL https://raw.githubusercontent.com/7onez/cti-expert/main/get.sh | bash
```

**Windows PowerShell**

```powershell
irm https://raw.githubusercontent.com/7onez/cti-expert/main/get.ps1 | iex
```

Khởi động lại [Claude Code](https://code.claude.com/docs/en/overview) rồi gõ:

```text
/cti example.com
```

Nếu máy chưa có Claude Code, trình cài đặt sẽ hỏi bạn có muốn cài luôn không. Lệnh `/cti` cũng được thêm vào Codex, Cursor, Gemini CLI, GitHub Copilot CLI và các trợ lý lập trình AI khác có trên máy. Trong Codex, bạn gõ `$cti`.

Khi cần cập nhật, chạy lại đúng lệnh trên.

<details>
<summary><b>Cài từng bước</b></summary>
<br>

macOS, Linux và WSL:

```bash
git clone https://github.com/7onez/cti-expert.git ~/.claude/skills/cti-expert
bash ~/.claude/skills/cti-expert/scripts/install.sh     # công cụ và thư viện Python
bash ~/.claude/skills/cti-expert/scripts/register.sh    # thêm các lệnh /cti
```

Windows PowerShell:

```powershell
git clone https://github.com/7onez/cti-expert.git "$env:USERPROFILE\.claude\skills\cti-expert"
powershell -ExecutionPolicy Bypass -File "$env:USERPROFILE\.claude\skills\cti-expert\scripts\install.ps1"
```

Sau đó mở Git Bash (không dùng WSL) và chạy `bash ~/.claude/skills/cti-expert/scripts/register.sh`.

</details>

<details>
<summary><b>Plugin của Claude Code</b></summary>
<br>

```bash
claude plugin marketplace add 7onez/cti-expert
claude plugin install cti-expert@7onez
```

Plugin gồm skill, các lệnh, máy chủ MCP và các hook kiểm tra an toàn. Các gói Python phải cài riêng: clone kho mã nguồn này rồi chạy `bash scripts/install.sh` một lần.

</details>

Xem [hướng dẫn cài đặt](docs/guide.vi.md#cài-đặt) để biết các tùy chọn cài đặt, cách dùng với ứng dụng desktop và các trợ lý lập trình khác.

## Điều tra được những gì

<table>
<tr>
<td width="50%" valign="top"><img src="assets/targets/domain.svg" width="44" alt=""><br><b>Tên miền hoặc đường link</b><br><code>/cti example.com</code><br>Thông tin đăng ký, máy chủ lưu trữ, chứng chỉ, các trang web liên quan</td>
<td width="50%" valign="top"><img src="assets/targets/ip.svg" width="44" alt=""><br><b>Địa chỉ IP</b><br><code>/cti 203.0.113.10</code><br>Đơn vị quản lý mạng, dịch vụ đang mở, các trang web khác trên cùng máy chủ</td>
</tr>
<tr>
<td width="50%" valign="top"><img src="assets/targets/email.svg" width="44" alt=""><br><b>Địa chỉ email</b><br><code>/cti user@example.com</code><br>Tài khoản, các vụ lộ dữ liệu và tên miền liên quan đến địa chỉ này</td>
<td width="50%" valign="top"><img src="assets/targets/username.svg" width="44" alt=""><br><b>Tên người dùng</b><br><code>/cti @username</code><br>Hồ sơ trên hơn 3.000 nền tảng và mối liên hệ giữa chúng</td>
</tr>
<tr>
<td width="50%" valign="top"><img src="assets/targets/phone.svg" width="44" alt=""><br><b>Số điện thoại</b><br><code>/cti +12025550123</code><br>Nhà mạng, mức độ uy tín, thông tin công khai có số này</td>
<td width="50%" valign="top"><img src="assets/targets/discord.svg" width="44" alt=""><br><b>Tài khoản hoặc lời mời Discord</b><br><code>/cti discord.gg/example</code><br>Ngày tạo, hồ sơ, dữ liệu rò rỉ và máy chủ đứng sau lời mời</td>
</tr>
<tr>
<td width="50%" valign="top"><img src="assets/targets/wallet.svg" width="44" alt=""><br><b>Ví tiền mã hóa</b><br><code>/cti &lt;address&gt;</code><br>Số dư, tiền vào và tiền ra, nơi có thể đã dùng để rút tiền</td>
<td width="50%" valign="top"><img src="assets/targets/app.svg" width="44" alt=""><br><b>Ứng dụng hoặc chương trình</b><br><code>/cti ./app.apk</code><br>Máy chủ, quyền truy cập và chứng chỉ ký, không cần chạy tệp</td>
</tr>
</table>

Dùng `--quick` để chạy một vòng hoặc `--deep` để chạy nhiều vòng hơn. Với `--passive`, CTI Expert chỉ dùng các bản lưu công khai và không kết nối đến mục tiêu.

## Cách hoạt động

<table>
<tr>
<td width="50%" valign="top"><img src="https://github.com/7onez/cti-expert/releases/download/demo-media/loop-recall.webp" width="100%" alt=""><br><b>1. Tra lại</b><br><sub>Kiểm tra xem mục tiêu đã có trong các vụ trước đây của bạn chưa</sub></td>
<td width="50%" valign="top"><img src="https://github.com/7onez/cti-expert/releases/download/demo-media/loop-collect.webp" width="100%" alt=""><br><b>2. Thu thập</b><br><sub>Tra cứu hồ sơ công khai, kết quả quét trang web, kho lưu trữ web và tài khoản</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><img src="https://github.com/7onez/cti-expert/releases/download/demo-media/loop-connect.webp" width="100%" alt=""><br><b>3. Kết nối</b><br><sub>Tìm mã, chứng chỉ và tài khoản dùng chung, rồi loại bỏ những kết quả trùng hợp</sub></td>
<td width="50%" valign="top"><img src="https://github.com/7onez/cti-expert/releases/download/demo-media/loop-report.webp" width="100%" alt=""><br><b>4. Báo cáo</b><br><sub>Ghi từng phát hiện kèm nguồn, xếp hạng và mức độ tin cậy</sub></td>
</tr>
</table>

## Các lệnh

CTI Expert đăng ký 9 lệnh (9 registered slash commands). Bạn chỉ cần nhớ `/cti`.

| Lệnh | Dùng để |
|---|---|
| [`/cti <mục tiêu>`](commands/cti.md) | Điều tra mọi loại mục tiêu, CTI Expert tự chọn các bước |
| [`/cti-recall <mục tiêu>`](commands/cti-recall.md) | Kiểm tra xem mục tiêu đã có trong các vụ trước đây của bạn chưa |
| [`/cti-case <mã vụ> <mục tiêu>`](commands/cti-case.md) | Điều tra đầy đủ một hoặc nhiều mục tiêu |
| [`/cti-pivot <link hoặc IP>`](commands/cti-pivot.md) | Thu thập manh mối từ một trang web |
| [`/cti-cluster <tên miền>`](commands/cti-cluster.md) | Tìm các trang web khác do cùng một bên vận hành |
| [`/cti-check <chỉ báo>`](commands/cti-check.md) | Phân biệt mối liên hệ thật với sự trùng hợp |
| [`/cti-report <mã vụ>`](commands/cti-report.md) | Tạo báo cáo PDF và Word |
| [`/cti-status`](commands/cti-status.md) | Kiểm tra xem CTI Expert có hoạt động bình thường không |
| [`/cti-proxy`](commands/cti-proxy.md) | Cho mọi kết nối đi qua proxy |

Sau khi nạp skill, bạn có thể dùng hơn 120 lệnh ngắn khác, chẳng hạn `/breach-deep` và `/report brief`. Xem [danh sách lệnh](handbook/command-reference.md).

## Định dạng báo cáo

| Định dạng | Phù hợp để |
|---|---|
| PDF và Word | Gửi cho lãnh đạo, đối tác hoặc cơ quan công an |
| Trang web | Xem sơ đồ liên kết, dòng thời gian và bằng chứng trong một tệp duy nhất, kể cả khi không có mạng |
| Markdown, JSON và CSV | Nhập dữ liệu vào công cụ và bảng tính của bạn |
| STIX 2.1 và danh sách chỉ báo | Nhập chỉ báo vào SIEM và nền tảng tình báo mối đe dọa |

Trước khi chia sẻ tệp Markdown, JSON hoặc CSV, hãy dùng `/redact` để thay địa chỉ email, số điện thoại và dữ liệu cá nhân khác bằng ký hiệu thay thế.

## Quyền riêng tư và an toàn

- **Không bắt buộc phải có API key.** Bạn có thể thêm key của mình, miễn phí hoặc trả phí, để tra cứu chi tiết hơn. CTI Expert chỉ gửi mỗi key đến đúng dịch vụ đã cấp key đó. [Cách thêm API key](handbook/api-keys.md)
- **Hồ sơ vụ việc được lưu trên máy của bạn.** CTI Expert không thu thập dữ liệu sử dụng. Trợ lý AI của bạn đọc hồ sơ trong quá trình điều tra, nên chính sách quyền riêng tư của nhà cung cấp AI đó cũng được áp dụng.
- **Key trả phí sẽ tự động trừ credit.** Dùng `--review` để duyệt các lượt tra cứu trả phí tiếp theo trong từng vòng, hoặc `--free-only` để không tốn credit.
- **Tệp gửi lên ANY.RUN mặc định là công khai.** Nếu bạn thêm key ANY.RUN, `/cti` sẽ gửi các tệp ứng dụng và chương trình tìm được lên sandbox này và ai cũng xem được. Dùng `--review` để gửi ở chế độ riêng tư, hoặc `--free-only` để không gửi tệp nào.
- **Các công cụ đi kèm tự cập nhật trong nền mỗi ngày một lần.** Mã nguồn của skill không tự cập nhật. Đặt `CTI_AUTOUPDATE=0` để tắt.

[Mọi thứ plugin chạy, gửi và tải về](docs/guide.vi.md#công-bố-plugin--nó-chạy-gửi-và-tải-những-gì)

> [!IMPORTANT]
> Chỉ dùng CTI Expert cho nghiên cứu hợp pháp và các cuộc điều tra được cho phép. Không dùng công cụ này để quấy rối, đeo bám, bí mật theo dõi người khác hoặc công khai thông tin cá nhân của họ. Bạn chịu trách nhiệm tuân thủ pháp luật và điều khoản của từng dịch vụ. [Được phép và không được phép](docs/guide.vi.md#đạo-đức--sử-dụng-có-trách-nhiệm)

## Nhà tài trợ & Đơn vị hỗ trợ

CTI Expert được xây dựng công khai. Các tổ chức dưới đây hậu thuẫn dự án — bằng dữ liệu, công cụ và kinh nghiệm điều tra thực chiến.

| Đơn vị hỗ trợ | Họ đóng góp gì | Trong bộ công cụ |
|---------------|----------------|------------------|
| [**Rexxfield**](https://rexxfield.com) | Điều tra tội phạm mạng và hỗ trợ nạn nhân từ năm 2008 — nghiệp vụ thực chiến mà quy trình điều tra và chuẩn quy kết của skill này mô phỏng theo | Nghiệp vụ &amp; phương pháp luận |
| [**APWG**](https://apwg.org) | Anti-Phishing Working Group — liên minh liên ngành toàn cầu chống lừa đảo trực tuyến (phishing) và tội phạm điện tử, đồng thời là đơn vị tổ chức [hội nghị nghiên cứu eCrime](https://ecrimeresearch.org) mà các bài báo năm 2026 của hội nghị là nền tảng cho tám kỹ thuật của bộ công cụ này | Bộ phát hiện phishing (ClickFix, khả năng sống sót của tên miền, dấu vân tay kit, HTML nhận-biết-khả-kiến, PhishTrace, phạm vi quyền APK), lớp phủ AAM của `/threat-model` |
| [**Hudson Rock**](https://www.hudsonrock.com) | Tình báo về máy nhiễm infostealer — máy nào rò rỉ thông tin đăng nhập nào, và vào lúc nào | `/breach-deep`, `/stealer-log` |
| [**ParanoidLab**](https://paranoidlab.com) | Giám sát dark web, Initial Access Broker và log infostealer trên diễn đàn, chợ đen và Telegram kín | Thu thập &amp; rà soát dark web |
| [**ANY.RUN**](https://any.run) | Sandbox mã độc tương tác + **TI Lookup** — C2 và endpoint thật quan sát được từ mẫu đã đóng gói | `/binary`, `/hash-id` |
| [**ZETAlytics**](https://zetalytics.com) | Passive DNS toàn cầu với độ đa dạng địa lý hiếm có — pivot theo lịch sử phân giải và đồng trú | `/webpivot`, `/cti-pivot` |
| [**IntelX**](https://intelx.io) | Intelligence X — tìm kiếm selector trên paste site, dữ liệu rò rỉ, darknet và phonebook | `/webpivot`, `/email-deep` |
| [**Shodan**](https://www.shodan.io) | Tình báo host &amp; dịch vụ kết nối Internet — cổng mở, banner, tag và CVE đã biết, ưu tiên bị động qua InternetDB | `/webpivot`, `/appliance-scan`, `/cert-pivot` |
| [**Censys**](https://censys.com) | Quét host &amp; chứng chỉ trên toàn Internet — góc nhìn phía máy chủ; mọi host trên đúng một leaf cert (dùng được ở gói miễn phí) | `/censys`, `/cert-pivot` |
| [**URLScan.io**](https://urlscan.io) | Quét website bị động — trang phục vụ gì và nói chuyện với ai, ghi lại mà không chạm vào mục tiêu | `/webpivot`, `/impersonate` |
| [**SerpApi**](https://serpapi.com) | API kết quả công cụ tìm kiếm + Google Ads Transparency — ai **trả tiền** để kéo traffic, cùng kết quả dork đa công cụ | `/serp`, `/search-pivot` |
| [**GrayHatWarfare**](https://grayhatwarfare.com) | Tìm kiếm bucket lưu trữ mở &amp; tệp bị phơi nhiễm (S3/Azure/GCS/Spaces), kho link rút gọn (URL dài lịch sử sau link goo.gl/bit.ly) và kho git công khai (người commit, token trong mã, tệp lộ bí mật) — xếp loại **phơi nhiễm**, không phải pivot cùng-người-vận-hành | `/grayhatwarfare`, `/secrets`, `/docleak`, tự chạy theo apex trong `pipeline open` |
| [**Social Links**](https://sociallinks.io) | Nền tảng điều tra OSINT — hơn 1000 phương pháp trên mạng xã hội, blockchain và dark web (SL Professional / Crimewall, Maltego transforms) | Phương pháp luận &amp; dữ liệu OSINT |
| [**Validin**](https://validin.com) | DNS + chứng chỉ + favicon + hash nội dung phản hồi gộp trong một đồ thị — passive DNS, liệt kê subdomain, reverse-IP và pivot hash host-response trên key Community miễn phí | Tích hợp gốc trong `/webpivot` (tra cứu domain, uy tín, host theo chứng chỉ &amp; favicon), nguồn MO-neighbour, `/cti-pivot` |
| [**Netlas**](https://netlas.io) | Chỉ mục tài sản Internet độc lập — các bộ sưu tập DNS, phản hồi quét, WHOIS và chứng chỉ sau một key; `domains a:<origin-ip>` đảo ngược một origin không qua CDN ra mọi apex kèm ngày tháng | Nguồn MO-neighbour của `/webpivot`, `intel.py netlas`, thăm dò quyền hạn gói |

<sub>Việc liệt kê ở đây thể hiện sự hỗ trợ dành cho dự án và <b>không</b> hàm ý liên kết, chứng thực hay bất kỳ sự kiểm định nào của các tổ chức được nêu đối với công cụ này. Các tích hợp đánh dấu ở trên đều là tùy chọn và cần API key — <b>mọi kỹ thuật cốt lõi vẫn chạy được mà không cần key nào</b>. Luôn tôn trọng điều khoản dịch vụ của từng nhà cung cấp. Danh sách đầy đủ các dự án mã nguồn mở và dịch vụ công cộng miễn phí mà skill này dựa vào nằm ở phần <a href="#lời-cảm-ơn--ghi-nhận">Lời cảm ơn &amp; Ghi nhận</a>.</sub>

## Lời cảm ơn & Ghi nhận

CTI Expert đứng trên vai của cộng đồng mã nguồn mở và các nhà cung cấp dữ liệu miễn phí vì lợi ích cộng đồng. Xin gửi lời cảm ơn to lớn đến mọi dự án, nhà cung cấp và API miễn phí dưới đây — skill này đơn giản là sẽ không tồn tại nếu thiếu công sức của các bạn. *(Việc liệt kê ở đây không hàm ý liên kết hay chứng thực; hãy luôn tôn trọng điều khoản dịch vụ của từng nhà cung cấp.)*

<details>
<summary><b>Xem tất cả dự án và dịch vụ</b></summary>
<br>

| Hạng mục | Dự án & dịch vụ miễn phí chúng tôi tri ân |
|----------|---------------------------------------------|
| **Tác nhân & runtime** | [Anthropic — Claude Code](https://claude.com/claude-code), [Claude Agent SDK](https://github.com/anthropics/claude-agent-sdk-python), [OpenAI — Codex](https://developers.openai.com/codex), [Astral — uv](https://docs.astral.sh/uv/), [Python](https://www.python.org), [Node.js](https://nodejs.org), [Bun](https://bun.sh), [Rust](https://www.rust-lang.org), [Pydantic](https://docs.pydantic.dev), [Rich](https://github.com/Textualize/rich), [python-socks](https://github.com/romis2012/python-socks), [ipify](https://www.ipify.org) (kiểm tra IP egress phía sau `/cti-proxy`), local model backends [Ollama](https://ollama.com), [vLLM](https://github.com/vllm-project/vllm), [LM Studio](https://lmstudio.ai), các host tương thích OpenAI như [DeepSeek](https://www.deepseek.com), [Moonshot AI](https://www.moonshot.cn), các tác nhân mà `/cti` cũng đăng ký vào: [OpenCode](https://opencode.ai), [Gemini CLI](https://github.com/google-gemini/gemini-cli), [Qwen Code](https://github.com/QwenLM/qwen-code), [Cursor](https://cursor.com), [GitHub Copilot CLI](https://github.com/features/copilot/cli), [Windsurf](https://windsurf.com), [Factory Droid](https://factory.ai), omp, pi, [Go](https://go.dev), [Homebrew](https://brew.sh) |
| **Trình duyệt & thu thập web** | [Camofox — redf0x1](https://github.com/redf0x1/camofox-browser), [Camoufox — daijro](https://github.com/daijro/camoufox), [Requests](https://requests.readthedocs.io), [FlareSolverr](https://github.com/FlareSolverr/FlareSolverr), [cloudscraper](https://github.com/venomous/cloudscraper), [Brotli](https://github.com/google/brotli), [camofox-browser — jo-inc](https://github.com/jo-inc/camofox-browser) (trình duyệt MCP tùy chọn) |
| **Tên người dùng, con người & mạng xã hội** | [Maigret](https://github.com/soxoj/maigret), [Sherlock](https://github.com/sherlock-project/sherlock), [Blackbird](https://github.com/antoniaci/blackbird), [instaloader](https://github.com/instaloader/instaloader), [Osintgram](https://github.com/Datalux/Osintgram), [toutatis](https://github.com/megadose/toutatis), [ShareTrace](https://github.com/7onez/sharetrace), [Telethon](https://github.com/LonamiWebs/Telethon), [opentele2 — DedInc](https://github.com/DedInc/opentele2), [GHunt — mxrch](https://github.com/mxrch/GHunt), [Telegram API](https://core.telegram.org/api), [TGStat](https://tgstat.com), [Telemetr.io](https://telemetr.io), [Keybase](https://keybase.io), [Gravatar](https://gravatar.com), [Disdex](https://disdex.io), [CordCat](https://cord.cat), [DisDog](https://dis.dog), [Disboard](https://disboard.org), [JAPI](https://docs.japi.rest/), [Lanyard](https://github.com/Phineas/lanyard), [FamilySearch](https://www.familysearch.org), [FreeBMD](https://www.freebmd.org.uk), [Filmot](https://filmot.com) (phụ đề & lịch sử kênh YouTube), [Monid](https://github.com/monid-ai/monid), [SocialListeningAPI](https://sociallisteningapi.com), [PullPush](https://pullpush.io), [THINKPOL](https://think-pol.com), [reverse-api-engineer — kalil0321](https://github.com/kalil0321/reverse-api-engineer) (ý tưởng của `/api-map`; không sao chép mã), [WhatsMyName — WebBreacher](https://github.com/WebBreacher/WhatsMyName), [CreationDate — WizardLoop](https://github.com/WizardLoop/CreationDate) (MIT, dữ liệu tuổi tài khoản Telegram), [TelegramDB](https://telegramdb.org), [Lyzem](https://lyzem.com), [Tokcount](https://tokcount.com), [InstaHunt](https://instahunt.co), [RedditMetis](https://redditmetis.com), [Reddit Comment Search](https://www.redditcommentsearch.com), [Reddit User Analyser](https://reddit-user-analyser.netlify.app), [IDCrawl](https://www.idcrawl.com), [Epieos](https://epieos.com), [BillionGraves](https://billiongraves.com), [Find a Grave](https://www.findagrave.com) |
| **Email & dữ liệu rò rỉ** | [Holehe](https://github.com/megadose/holehe), [h8mail](https://github.com/khast3x/h8mail), [theHarvester](https://github.com/laramies/theHarvester), [Have I Been Pwned](https://haveibeenpwned.com), [Hudson Rock](https://www.hudsonrock.com), [Intelligence X](https://intelx.io), [OSINT Industries](https://www.osint.industries), [LeakCheck](https://leakcheck.io), [Lunar Domain Exposure](https://lunarcyber.com), [keys.openpgp.org](https://keys.openpgp.org), [Ubuntu keyserver](https://keyserver.ubuntu.com), [Proton OpenPGP keyserver](https://proton.me), [XposedOrNot](https://xposedornot.com) (tên các vụ rò rỉ phía sau `/breach-names`), [Guerrilla Mail](https://www.guerrillamail.com), [Maildrop](https://maildrop.cc) (hộp thư tạm cho `/engage` đã xác nhận), [EmailRep](https://emailrep.io), [Hunter.io](https://hunter.io), [MXToolbox](https://mxtoolbox.com), [Kickbox](https://kickbox.com), [IntelBase](https://intelbase.is), [Reverse Contact](https://www.reversecontact.com) |
| **Tên miền, DNS, chứng chỉ & hạ tầng** | [Subfinder](https://github.com/projectdiscovery/subfinder), [Amass](https://github.com/owasp-amass/amass), [assetfinder](https://github.com/tomnomnom/assetfinder), [findomain](https://github.com/Findomain/Findomain), [httpx](https://github.com/projectdiscovery/httpx), [GAU](https://github.com/lc/gau), [crt.sh](https://crt.sh), [Shodan](https://www.shodan.io) (search, [InternetDB](https://internetdb.shodan.io), [CTL](https://ctl.shodan.io)), [Censys](https://censys.io), [Netlas](https://netlas.io), [Validin](https://validin.com), [SecurityTrails](https://securitytrails.com), [DNSlytics](https://dnslytics.com), [ZETAlytics / ZoneCruncher](https://zetalytics.com), [SSLMate CertSpotter](https://sslmate.com/certspotter/), [crt.name](https://crt.name), [agniops](https://app.agniops.in), [CIRCL Passive DNS / Passive SSL](https://www.circl.lu/services/), [WhoisXML API](https://whoisxmlapi.com), [Whoxy](https://www.whoxy.com), [whoisdomain](https://github.com/mboot-github/WhoisDomain), [IPinfo](https://ipinfo.io), [ipwho.is](https://ipwho.is), [ViewDNS](https://viewdns.info), [HackerTarget](https://hackertarget.com), [Tranco](https://tranco-list.eu), [Mozilla Public Suffix List](https://publicsuffix.org), [CertKit](https://certkit.io), [CertIndex](https://ctindex.io), [IANA RDAP bootstrap](https://data.iana.org/rdap/), [Hurricane Electric BGP Toolkit](https://bgp.he.net), [ip-api](https://ip-api.com), [JARM — Salesforce](https://github.com/salesforce/jarm), [mmh3](https://github.com/hajimes/mmh3), [BIND `dig` — ISC](https://www.isc.org/bind/), [Sysinternals Whois](https://learn.microsoft.com/sysinternals/downloads/whois), [psycopg](https://www.psycopg.org) (dự phòng PostgreSQL của crt.sh), [Cloudflare DNS over HTTPS](https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/) (resolver 1.1.1.1 cho kiểm tra mail và CNAME), [NetAPI Top 1M](https://netapi.com) (`/traffic --netapi`), [Majestic Million](https://majestic.com), [Google Public DNS](https://dns.google), [Cloudflare 1.1.1.1](https://one.one.one.one) (DNS-over-HTTPS khi dùng proxy), [RDAP.org](https://rdap.org), [ARIN](https://www.arin.net), [RIPE NCC](https://www.ripe.net), [VNNIC](https://vnnic.vn), [bgp.tools](https://bgp.tools), [who.is](https://who.is), [mnemonic Passive DNS](https://www.mnemonic.no), [Netcraft](https://www.netcraft.com), [BuiltWith](https://builtwith.com), [HypeStat](https://hypestat.com), [StatsCrop](https://www.statscrop.com), [web-check — Lissy93](https://github.com/Lissy93/web-check), [SynapsInt](https://synapsint.com) |
| **Tình báo mối đe dọa & sandbox** | [ChongLuaDao](https://chongluadao.vn) (feed first-party, Shield & WHOIS); [VirusTotal](https://www.virustotal.com); [urlscan.io](https://urlscan.io); [ScanMalware](https://scanmalware.com); [Webamon](https://webamon.com); [ANY.RUN](https://any.run); [GreyNoise](https://www.greynoise.io); [AbuseIPDB](https://www.abuseipdb.com); [AlienVault OTX](https://otx.alienvault.com); [abuse.ch](https://abuse.ch) (URLhaus; ThreatFox; MalwareBazaar; Feodo Tracker); [CIRCL cve-search](https://www.circl.lu); [NVD](https://nvd.nist.gov); [ransomware.live](https://www.ransomware.live); [MISP](https://www.misp-project.org); [PublicWWW](https://publicwww.com); [Spamhaus](https://www.spamhaus.org); [OpenPhish](https://openphish.com) (tùy chọn); [Tor Metrics — The Tor Project](https://metrics.torproject.org) (ExoneraTor & Onionoo phía sau `/tor-history`); [PhishTank](https://phishtank.org); [ScamAdviser](https://www.scamadviser.com); [destroy.tools](https://destroy.tools); [Fox-IT](https://www.fox-it.com) (nghiên cứu hash phiên bản NetScaler); khuyến cáo bảo mật từ Cisco, Citrix, F5, Fortinet và Palo Alto Networks |
| **Máy tìm kiếm & quảng cáo** | [SerpApi](https://serpapi.com), [Bright Data SERP API](https://brightdata.com), [Brave Search](https://search.brave.com), [DuckDuckGo](https://duckduckgo.com), [grep.app](https://grep.app), [Google Ads Transparency Center](https://adstransparency.google.com), [Common Crawl](https://commoncrawl.org), [Google sellers.json](https://iabtechlab.com/sellers-json/) (IAB Tech Lab), [DorkSearch](https://dorksearch.com), [Sogou](https://www.sogou.com) |
| **Bí mật, mã nguồn & lộ lọt** | [TruffleHog](https://github.com/trufflesecurity/trufflehog), [Gitleaks](https://github.com/gitleaks/gitleaks), [GitHub CLI](https://cli.github.com), [GrayHatWarfare](https://grayhatwarfare.com), [Docker Hub](https://hub.docker.com), [GitHub Container Registry](https://ghcr.io), [Quay.io](https://quay.io), [Sourcegraph](https://sourcegraph.com), [GitDorker — obheda12](https://github.com/obheda12/GitDorker) |
| **Điện thoại** | [PhoneInfoga](https://github.com/sundowndev/phoneinfoga), FreeCNAM, WhoCalld, [NumVerify](https://numverify.com), [Twilio Lookup](https://www.twilio.com), [Moriarty Project — AzizKpln](https://github.com/AzizKpln/Moriarty-Project), [receive-sms-free.cc](https://receive-sms-free.cc), [receive-sms.cc](https://receive-sms.cc) (số công khai cho `/engage` đã xác nhận) |
| **Định vị & WiFi** | [OpenStreetMap](https://www.openstreetmap.org), [what3words](https://what3words.com), [Overpass Turbo](https://overpass-turbo.eu), [WiGLE](https://wigle.net), [MAC Vendors](https://macvendors.com), [GeoSpy](https://geospy.web.app), [EarthCam](https://www.earthcam.com) |
| **Hình ảnh, media & thị giác máy** | [ExifTool](https://exiftool.org), [TinEye](https://tineye.com), [FaceCheck.id](https://facecheck.id), [FotoForensics](https://fotoforensics.com), [picarta.ai](https://picarta.ai), [Tesseract OCR](https://github.com/tesseract-ocr/tesseract), [FFmpeg](https://ffmpeg.org), [ImageMagick](https://imagemagick.org), [RMBG](https://huggingface.co/briaai/RMBG-1.4), [rmbg-cli — mrgoonie](https://github.com/mrgoonie/rmbg), [multix CLI — mrgoonie](https://github.com/mrgoonie/multix-cli), [Google Gemini](https://ai.google.dev), [pyzbar](https://github.com/NaturalHistoryMuseum/pyzbar) / [ZBar](https://github.com/mchehab/zbar), [whisper-ctranslate2](https://github.com/Softcatala/whisper-ctranslate2), [Yandex Images](https://yandex.com/images), [Bing Visual Search](https://www.bing.com/visualsearch), [Google Lens](https://lens.google), [PimEyes](https://pimeyes.com), [python-qrcode](https://github.com/lincolnloop/python-qrcode), [Face2social](https://face2social.com), [Forensically — 29a.ch](https://29a.ch/photo-forensics/), [Pic2Map](https://www.pic2map.com), [Metadata Remover](https://metadataremover.ai), [c2pa-rs / c2patool — Content Authenticity Initiative](https://github.com/contentauth/c2pa-rs) (kiểm tra chữ ký tùy chọn phía sau `/c2pa`) |
| **Blockchain** | [Blockchair](https://blockchair.com), [Etherscan](https://etherscan.io), [Blockscout](https://www.blockscout.com), [litecoinspace.org](https://litecoinspace.org), [Koios (Cardano)](https://www.koios.rest), [Subscan](https://subscan.io), [WalletExplorer](https://www.walletexplorer.com), [Chainabuse](https://www.chainabuse.com), [Blockstream Esplora](https://blockstream.info), [Tronscan](https://tronscan.org), [CoinGecko](https://www.coingecko.com) (quy đổi giá), [SomeNano](https://somenano.com) (node Nano công khai), [Nanexplorer](https://nanexplorer.com/nano), [Breadcrumbs](https://www.breadcrumbs.app), [Blockchain.com](https://www.blockchain.com/explorer), [BscScan](https://bscscan.com), [Polygonscan](https://polygonscan.com), [Snowtrace](https://snowtrace.io), [Solscan](https://solscan.io), [Ransomwhere](https://ransomwhe.re) |
| **Trinh sát Trung Quốc / Hoa ngữ** | [ENScan_GO](https://github.com/wgpsec/ENScan_GO), [Kunyu](https://github.com/knownsec/Kunyu), [fofax](https://github.com/xiecat/fofax), [PyDork](https://github.com/blacknon/pydork), [MediaCrawler](https://github.com/NanmiCoder/MediaCrawler), [pypinyin](https://github.com/mozillazg/python-pinyin), [OpenCC](https://github.com/BYVoid/OpenCC), [jieba](https://github.com/fxsjy/jieba), [FOFA](https://fofa.info), [Quake (360)](https://quake.360.net), [ZoomEye](https://www.zoomeye.ai), [Hunter.how](https://hunter.how), [GSXT](https://www.gsxt.gov.cn), [信用中国](https://www.creditchina.gov.cn), [Cninfo](http://www.cninfo.com.cn), [MIIT ICP register](https://beian.miit.gov.cn), vvhan ICP mirror (`api.vvhan.com`, ngừng hoạt động từ 2026-11), [Tianyancha](https://www.tianyancha.com), [Qichacha](https://www.qcc.com), [Baidu](https://www.baidu.com) |
| **Kênh thanh toán & hash** | [ISO 13616 / ISO 7064](https://www.iso.org) (IBAN + mod-97 standards), [NAPAS / VietQR](https://vietqr.vn), [name-that-hash](https://github.com/HashPals/Name-That-Hash) |
| **Đăng ký doanh nghiệp & ứng dụng** | [masothue.com](https://masothue.com), [hsctvn.com](https://hsctvn.com), [doanhnghiep.biz](https://doanhnghiep.biz), [thuvienphapluat.vn](https://thuvienphapluat.vn), [infocom.vn](https://infocom.vn), [tratencongty.com](https://www.tratencongty.com) (tra cứu mã số thuế / đăng ký doanh nghiệp Việt Nam), [GLEIF](https://www.gleif.org), [UK Companies House](https://find-and-update.company-information.service.gov.uk), [OpenCorporates](https://opencorporates.com), [recherche-entreprises (France)](https://recherche-entreprises.api.gouv.fr), [Brønnøysund Register Centre (Norway)](https://data.brreg.no), [PRH (Finland)](https://avoindata.prh.fi), [SEC EDGAR](https://www.sec.gov/edgar), [Google Play](https://play.google.com) (tên pháp lý của nhà phát triển ứng dụng), [Bundesanzeiger (Germany)](https://www.bundesanzeiger.de), [BODACC (France)](https://www.bodacc.fr), [FINRA BrokerCheck](https://brokercheck.finra.org), [Apple App Store](https://apps.apple.com) |
| **Nghiệp vụ & phương pháp luận** | [Rexxfield](https://rexxfield.com), [ParanoidLab](https://paranoidlab.com), [Social Links](https://sociallinks.io), [SOsintOps — Speculator Project](https://github.com/SOsintOps/Speculator-Project), [Wukong](https://github.com/SOsintOps/Wukong) (China-layer tool survey & access-reality matrix), [Exploratores](https://github.com/SOsintOps/Exploratores) (reversible-redaction and IBAN-analysis *techniques* — independently reimplemented from its published documentation; that project is AGPL-3.0 and **no code was copied**), [APWG eCrime research](https://ecrimeresearch.org) (các bài báo năm 2026 đứng sau tám kỹ thuật), [ISECOM](https://www.isecom.org) (khung mô hình hóa đối thủ của Pete Herzog, nền tảng của lớp phủ AAM), [Bellingcat](https://www.bellingcat.com) (pivot theo ID analytics lịch sử và TikTok Timestamp), [OSINT-BIBLE — AlexandreVandamme59](https://github.com/AlexandreVandamme59/OSINT-BIBLE), [OPSEC — 0xbitx](https://github.com/0xbitx/OPSEC), [OPSEC-OSINT-Tools — airborne-commando](https://github.com/airborne-commando/OPSEC-OSINT-Tools) (ba mục cuối chỉ lấy ý tưởng; **không sao chép văn bản hay mã**) |
| **Phân tích tệp nhị phân** | [REA — morluto](https://github.com/morluto/rea) (npm `rea-agents`, MIT; ghim 7.2.0, chỉ lệnh tĩnh — lớp phân tích tĩnh sâu phía sau `/binary`), [Koodous](https://koodous.com) (tra cứu danh tiếng APK) |
| **Nội dung phát hiện & hunt (chỉ liên kết, không bao giờ sao chép)** | [Yamato Security](https://github.com/Yamato-Security): [Hayabusa](https://github.com/Yamato-Security/hayabusa), [Takajō](https://github.com/Yamato-Security/takajo), [Suzaku](https://github.com/Yamato-Security/suzaku), [Senrigan](https://github.com/Yamato-Security/senrigan) (AGPL-3.0 — chỉ nêu tên và liên kết, không bao giờ đóng gói hay chạy), [hayabusa-rules](https://github.com/Yamato-Security/hayabusa-rules), [suzaku-rules](https://github.com/Yamato-Security/suzaku-rules) (Detection Rule License 1.1 — tác giả của từng rule được giữ trong `hunt_rules_yamato.json` và phải đi kèm mọi kết quả khớp được báo cáo), [EventLog-Baseline-Guide](https://github.com/Yamato-Security/EventLog-Baseline-Guide) (MIT — được phỏng theo vào `telemetry_baselines.json`), [SigmaHQ](https://github.com/SigmaHQ/sigma) (định dạng rule Sigma và các rule gốc trong hayabusa-rules), [Packt — *Advanced Cyber Threat Intelligence and Hunting* companion repo](https://github.com/PacktPublishing/Advanced-Cyber-Threat-Intelligence-and-Hunting) (MIT, © 2026 Packt — phỏng theo các phương pháp chấm điểm actor, tier mức nghiêm trọng, ứng phó mối đe dọa mới nổi và hồ sơ actor; liên kết 67 truy vấn hunt), [MITRE Cyber Analytics Repository](https://car.mitre.org), [PEAK threat hunting — Splunk SURGe](https://www.splunk.com/en_us/blog/security/peak-threat-hunting-framework.html), [IOK rules — phish.report](https://github.com/phish-report/IOK) (ODbL-1.0, chỉ tải khi bạn yêu cầu, không bao giờ đóng gói) |
| **Nghiên cứu & nghiệp vụ phân tích** | Richards J. Heuer Jr., [*Psychology of Intelligence Analysis*](https://www.cia.gov/resources/csi/books-monographs/psychology-of-intelligence-analysis-2/) (CIA CSI — ACH và kiểm tra thiên kiến); Caltagirone, Pendergast & Betz, [*The Diamond Model of Intrusion Analysis*](https://www.activeresponse.org/wp-content/uploads/2013/07/diamond.pdf); Strom et al., [*MITRE ATT&CK: Design and Philosophy*](https://attack.mitre.org/docs/ATTACK_Design_and_Philosophy_March_2020.pdf); Daszczyszak et al., [*TTP-Based Hunting*](https://www.mitre.org/news-insights/publication/ttp-based-hunting) (MITRE); David J. Bianco, [*The Pyramid of Pain*](https://detect-respond.blogspot.com/2013/03/the-pyramid-of-pain.html); OHCHR & UC Berkeley Human Rights Center, [*Berkeley Protocol on Digital Open Source Investigations*](https://www.ohchr.org/sites/default/files/2024-01/OHCHR_BerkeleyProtocol.pdf); bài báo: [EXPOSURE](https://www.ndss-symposium.org/ndss2011/exposure-finding-malicious-domains-using-passive-dns-analysis/) (Bilge et al.); [Notos](https://www.usenix.org/conference/usenixsecurity10/building-dynamic-reputation-system-dns) và [Understanding the Mirai Botnet](https://www.usenix.org/conference/usenixsecurity17/technical-sessions/presentation/antonakakis) (Antonakakis et al.); [FANCI](https://www.usenix.org/conference/usenixsecurity18/presentation/schuppen) (Schüppen et al.); [đo lường chợ ẩn danh](https://www.usenix.org/conference/usenixsecurity15/technical-sessions/presentation/soska) (Soska & Christin); [khai thác darknet/deepnet](https://arxiv.org/abs/1607.08583) (Nunes et al.); [hệ thống đánh giá ở chợ ngầm](https://www.ndss-symposium.org/ndss-paper/understanding-and-analyzing-appraisal-systems-in-the-underground-marketplaces/) (Li & Liao); [buôn bán tài khoản gian lận](https://www.usenix.org/conference/usenixsecurity13/technical-sessions/paper/thomas) (Thomas et al.); [nhận dạng tác giả quy mô Internet](https://intelli-sec.cs.berkeley.edu/papers/sp12.pdf) (Narayanan et al.); [phi ẩn danh hóa mạng xã hội](https://www.cs.utexas.edu/~shmat/shmat_oak09.pdf) (Narayanan & Shmatikov); *How Unique and Traceable Are Usernames?* (Perito et al., PETS 2011); [*A Fistful of Bitcoins*](https://cseweb.ucsd.edu/~smeiklejohn/files/imc13.pdf) (Meiklejohn et al.); [theo dõi ransomware](https://research.google/pubs/tracking-ransomware-end-to-end/) (Huang et al.); [tính ẩn danh trong Zcash](https://www.usenix.org/conference/usenixsecurity18/presentation/kappos) (Kappos et al.); [*Dos and Don'ts of ML in Computer Security*](https://www.usenix.org/conference/usenixsecurity22/presentation/arp) (Arp et al.); [CTIBench](https://proceedings.neurips.cc/paper_files/paper/2024/file/5acd3c628aa1819fbf07c39ef73e7285-Paper-Datasets_and_Benchmarks_Track.pdf) (Alam et al.); [CTI2TTP](https://arxiv.org/abs/2605.25836v2) (Cheng et al., bản preprint) — trích dẫn đầy đủ và phần mỗi nguồn định hình: [`docs/research-sources.md`](docs/research-sources.md); trích xuất bằng [book-to-skill — virgiliojr94](https://github.com/virgiliojr94/book-to-skill) (MIT) |
| **Theo dõi phương tiện** | [ADS-B Exchange](https://www.adsbexchange.com), [Flightradar24](https://www.flightradar24.com), [MarineTraffic](https://www.marinetraffic.com), [VesselFinder](https://www.vesselfinder.com), [FlightAware](https://www.flightaware.com), [Icarus Flights](https://icarus.flights), [LiveATC](https://www.liveatc.net), [NICB VINCheck](https://www.nicb.org/vincheck), [FAXVIN](https://www.faxvin.com), [Plate Recognizer](https://platerecognizer.com) |
| **Darknet** | [Ahmia](https://ahmia.fi), [OnionSearch](https://github.com/megadose/OnionSearch), [ransomwatch](https://github.com/joshhighet/ransomwatch), [OnionScan — s-rah](https://github.com/s-rah/onionscan), [darknetlive](https://darknetlive.com), [DDoSecrets](https://ddosecrets.org) |
| **Đám mây & tài liệu** | [MSFTRecon](https://github.com/Arcanum-Sec/msftrecon), [Xeuledoc](https://github.com/Malfrats/xeuledoc), [oletools](https://github.com/decalage2/oletools), [poppler](https://poppler.freedesktop.org), [qpdf](https://github.com/qpdf/qpdf), [mat2](https://0xacab.org/jvoisin/mat2), [The Sleuth Kit](https://www.sleuthkit.org), [LiME](https://github.com/504ensicsLabs/LiME) (thu thập bộ nhớ Linux) |
| **Kho lưu trữ web** | [Internet Archive — Wayback](https://web.archive.org), [archive.today](https://archive.today), [Common Crawl](https://commoncrawl.org), [Waymore](https://github.com/xnl-h4ck3r/waymore), [wayback-google-analytics — Bellingcat](https://github.com/bellingcat/wayback-google-analytics) |
| **Báo cáo, sơ đồ & kết xuất** | [pandoc](https://pandoc.org), [TeX Live / XeLaTeX](https://tug.org/texlive/), [MiKTeX](https://miktex.org), [LibreOffice](https://www.libreoffice.org), [python-docx](https://github.com/python-openxml/python-docx), [openpyxl](https://openpyxl.readthedocs.io), [Matplotlib](https://matplotlib.org), [NumPy](https://numpy.org), [NetworkX](https://networkx.org), [Graphviz](https://graphviz.org), [Mermaid](https://mermaid.js.org), [Pele — Obsidian](https://github.com/obsidianmd/pele) (trình kết xuất Mermaid → SVG), [librsvg](https://gitlab.gnome.org/GNOME/librsvg), [Lucide](https://lucide.dev) (biểu tượng trong báo cáo HTML), [Cytoscape.js](https://js.cytoscape.org) + [fCoSE, cose-base, layout-base — iVis@Bilkent](https://github.com/iVis-at-Bilkent/cytoscape.js-fcose) (đồ thị mạng tương tác), [PlantUML](https://plantuml.com), [diagrams](https://diagrams.mingrammer.com), [CairoSVG](https://cairosvg.org), [Pillow](https://python-pillow.org), [Noto fonts](https://fonts.google.com/noto), [DejaVu fonts](https://dejavu-fonts.github.io), [jq](https://jqlang.github.io/jq/), [ASN](https://github.com/nitefood/asn), [bao-cao-tieng-viet — tadyuh76](https://github.com/tadyuh76/bao-cao-tieng-viet) (skill đồng hành viết báo cáo tiếng Việt) |
| **Mã vendored & điều chỉnh (MIT / Apache-2.0)** | [Archify — tt-a1i](https://github.com/tt-a1i/archify) v3.3.4 (Apache-2.0, bộ kết xuất rút gọn cho sơ đồ Blueprint của báo cáo HTML; giữ NOTICE và giấy phép MIT trước đây); [Diagram Design — Cathryn Lavery](https://github.com/cathrynlavery/diagram-design) (MIT, giữ lại hướng dẫn phong cách và công cụ kiểm tra; điều chỉnh quy tắc SVG thực thể / topology biên tập); [Diagram AI Generator — carlosmgv02](https://github.com/carlosmgv02/diagram-ai-generator) (MIT, điều chỉnh cách tiếp cận sơ đồ kiến trúc cloud; chỉ ghi nhận, không đóng gói mã upstream) — phiên bản ghim, giấy phép và ghi chú rút gọn: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md); [DeadRecon — getdeadrecon](https://github.com/getdeadrecon/deadrecon) (MIT, bộ chặn chuyển hướng, DNS qua proxy và `/egress-report` được điều chỉnh từ dự án này) |
| **Tiêu chuẩn & khuôn khổ** | [OWASP](https://owasp.org), [MITRE ATT&CK](https://attack.mitre.org), [STIX 2.1 (OASIS)](https://oasis-open.github.io/cti-documentation/), [ICD 203 — Analytic Standards (ODNI)](https://www.dni.gov/files/documents/ICD/ICD-203.pdf), Admiralty / NATO source-reliability code, [FIRST TLP 2.0](https://www.first.org/tlp/), [FIRST CVSS v3.1](https://www.first.org/cvss/v3.1/specification-document), [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), [NIST SP 800-61](https://csrc.nist.gov/pubs/sp/800/61/r2/final), [CWE](https://cwe.mitre.org), [Sigma specification](https://sigmahq.io), [Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License), [AWS Threat Technique Catalog](https://aws-samples.github.io/threat-technique-catalog-for-aws/), [C2PA Content Credentials](https://c2pa.org), [IPTC digital source types](https://iptc.org) |

</details>

### Người đóng góp

Cảm ơn tất cả những ai đã gửi mã, bản sửa lỗi và ý tưởng:

| Ai | Đóng góp |
|-----|------|
| [Zeroska](https://github.com/Zeroska) | bộ công cụ WebPivot, engine tình báo và bộ lệnh `/cti` đầu tiên ([#6](https://github.com/7onez/cti-expert/pull/6), [#7](https://github.com/7onez/cti-expert/pull/7)) |
| [Slava Olesik](https://github.com/slavaolesik) | NetAPI Top 1M và kiểm tra xếp hạng chặt hơn trong `/traffic` ([#15](https://github.com/7onez/cti-expert/pull/15)) |
| [dhyabi2](https://github.com/dhyabi2) | số dư ví Nano (XNO) ([#17](https://github.com/7onez/cti-expert/pull/17)) |
| [songwenlei](https://github.com/songwenlei) | trình xem metadata chạy ngay trong trình duyệt ([#10](https://github.com/7onez/cti-expert/pull/10)) |
| [hung-vietnix](https://github.com/hung-vietnix) | sửa trình cài đặt trên macOS ([#8](https://github.com/7onez/cti-expert/pull/8)) |
| [jkirk-ctr](https://github.com/jkirk-ctr) | sửa README ([#3](https://github.com/7onez/cti-expert/pull/3)) |
| [davidanderson-f2s](https://github.com/davidanderson-f2s) | mục Face2social ([#12](https://github.com/7onez/cti-expert/pull/12)) |
| [jonaslejon](https://github.com/jonaslejon) | đề xuất tìm kiếm mã nguồn trang của ScanMalware ([#19](https://github.com/7onez/cti-expert/issues/19)) |
| [rangeva](https://github.com/rangeva) | đề xuất Lunar Domain Exposure ([#4](https://github.com/7onez/cti-expert/issues/4)) |

> Chúng tôi nên ghi nhận thêm dự án nào, hay bạn muốn thay đổi/gỡ tên dự án của mình khỏi danh sách? Hãy mở issue hoặc PR — chúng tôi sẽ sửa ngay. 💙

## Đóng góp và giấy phép

Chúng tôi hoan nghênh mọi ý tưởng, bản sửa lỗi và kỹ thuật mới. Bạn có thể mở [issue](https://github.com/7onez/cti-expert/issues) hoặc đọc [hướng dẫn đóng góp](docs/guide.vi.md#đóng-góp).

CTI Expert được phát hành theo [giấy phép MIT kèm phụ lục sử dụng có đạo đức](LICENSE). Giấy phép của bên thứ ba có trong [danh sách này](THIRD_PARTY_NOTICES.md).

<div align="center">
<br>
<sub>Nếu thấy CTI Expert hữu ích, hãy gắn sao cho dự án để người khác dễ tìm thấy hơn.</sub>
</div>
