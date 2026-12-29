<div align="center">

# CTI Expert

### Bộ công cụ Tình báo Mối đe dọa Mạng & Phân tích OSINT

**Biến Claude thành một nhà phân tích tình báo lành nghề — 120+ lệnh, 60 kỹ thuật, không cần API key cho chức năng cốt lõi.**

<br>

<p>
  <a href="#cài-đặt">Cài đặt</a>&nbsp;&nbsp;|&nbsp;&nbsp;<a href="#bắt-đầu-nhanh">Bắt đầu nhanh</a>&nbsp;&nbsp;|&nbsp;&nbsp;<a href="#tham-chiếu-lệnh">Lệnh</a>&nbsp;&nbsp;|&nbsp;&nbsp;<a href="#đóng-góp">Đóng góp</a>
</p>

<br>

<!-- Feature Badges -->
<p>
  <a href="https://github.com/7onez/cti-expert"><img src="https://img.shields.io/badge/version-2.12-0080ff?style=for-the-badge&logo=semver&logoColor=white" alt="Version 2.12"></a>&nbsp;
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-00c853?style=for-the-badge&logo=opensourceinitiative&logoColor=white" alt="License: MIT"></a>&nbsp;
  <a href="#tham-chiếu-lệnh"><img src="https://img.shields.io/badge/commands-120+-ff6d00?style=for-the-badge&logo=windowsterminal&logoColor=white" alt="120+ Commands"></a>&nbsp;
  <a href="#danh-mục-kỹ-thuật"><img src="https://img.shields.io/badge/techniques-60-aa00ff?style=for-the-badge&logo=hackthebox&logoColor=white" alt="59 Techniques"></a>&nbsp;
  <a href="#cài-đặt"><img src="https://img.shields.io/badge/API_keys-none_for_core-00bfa5?style=for-the-badge&logo=shield&logoColor=white" alt="No API Keys for Core"></a>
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
  🇬🇧 <a href="README.md">English</a>&nbsp;&nbsp;·&nbsp;&nbsp;🇻🇳 <a href="README.vi.md"><b>Tiếng Việt</b></a>&nbsp;&nbsp;·&nbsp;&nbsp;🇨🇳 <a href="README.zh-CN.md">中文</a>
</p>

<br>

<sub>Xây dựng bởi <a href="https://www.linkedin.com/in/hieu-minh-ngo-hieupc/"><b>Hieu Ngo</b></a> &bull; <a href="mailto:hieu.ngo@chongluadao.vn">hieu.ngo@chongluadao.vn</a> &bull; <a href="https://chongluadao.vn">chongluadao.vn</a></sub>
<br>
<sub>Người đóng góp chính &bull; <a href="https://github.com/Zeroska"><b>Zeroska</b></a> &bull; <a href="mailto:khuong.nguyen@chongluadao.vn">khuong.nguyen@chongluadao.vn</a></sub>

</div>

<br>

---

<br>

## 🤝 Nhà tài trợ &amp; Đơn vị hỗ trợ

<div align="center">

**CTI Expert được xây dựng công khai. Các tổ chức dưới đây hậu thuẫn dự án — bằng dữ liệu, công cụ và kinh nghiệm điều tra thực chiến.**

</div>

| Đơn vị hỗ trợ | Họ đóng góp gì | Trong bộ công cụ |
|---------------|----------------|------------------|
| [**Rexxfield**](https://rexxfield.com) | Điều tra tội phạm mạng và hỗ trợ nạn nhân từ năm 2008 — nghiệp vụ thực chiến mà quy trình điều tra và chuẩn quy kết của skill này mô phỏng theo | Nghiệp vụ &amp; phương pháp luận |
| [**APWG**](https://apwg.org) | Anti-Phishing Working Group — liên minh liên ngành toàn cầu chống lừa đảo trực tuyến (phishing) và tội phạm điện tử, đồng thời là đơn vị tổ chức [hội nghị nghiên cứu eCrime](https://ecrimeresearch.org) mà các bài báo năm 2026 của hội nghị là nền tảng cho tám kỹ thuật của bộ công cụ này | Bộ phát hiện phishing (ClickFix, khả năng sống sót của tên miền, dấu vân tay kit, HTML nhận-biết-khả-kiến, PhishTrace, phạm vi quyền APK) · lớp phủ AAM của `/threat-model` |
| [**Hudson Rock**](https://www.hudsonrock.com) | Tình báo về máy nhiễm infostealer — máy nào rò rỉ thông tin đăng nhập nào, và vào lúc nào | `/breach-deep` · `/stealer-log` |
| [**ParanoidLab**](https://paranoidlab.com) | Giám sát dark web, Initial Access Broker và log infostealer trên diễn đàn, chợ đen và Telegram kín | Thu thập &amp; rà soát dark web |
| [**ANY.RUN**](https://any.run) | Sandbox mã độc tương tác + **TI Lookup** — C2 và endpoint thật quan sát được từ mẫu đã đóng gói | `/binary` · `/hash-id` |
| [**ZETAlytics**](https://zetalytics.com) | Passive DNS toàn cầu với độ đa dạng địa lý hiếm có — pivot theo lịch sử phân giải và đồng trú | `/webpivot` · `/cti-pivot` |
| [**IntelX**](https://intelx.io) | Intelligence X — tìm kiếm selector trên paste site, dữ liệu rò rỉ, darknet và phonebook | `/webpivot` · `/email-deep` |
| [**Shodan**](https://www.shodan.io) | Tình báo host &amp; dịch vụ kết nối Internet — cổng mở, banner, tag và CVE đã biết, ưu tiên bị động qua InternetDB | `/webpivot` · `/appliance-scan` · `/cert-pivot` |
| [**Censys**](https://censys.com) | Quét host &amp; chứng chỉ trên toàn Internet — góc nhìn phía máy chủ; mọi host trên đúng một leaf cert (dùng được ở gói miễn phí) | `/censys` · `/cert-pivot` |
| [**URLScan.io**](https://urlscan.io) | Quét website bị động — trang phục vụ gì và nói chuyện với ai, ghi lại mà không chạm vào mục tiêu | `/webpivot` · `/impersonate` |
| [**SerpApi**](https://serpapi.com) | API kết quả công cụ tìm kiếm + Google Ads Transparency — ai **trả tiền** để kéo traffic, cùng kết quả dork đa công cụ | `/serp` · `/search-pivot` |
| [**GrayHatWarfare**](https://grayhatwarfare.com) | Tìm kiếm bucket lưu trữ mở &amp; tệp bị phơi nhiễm (S3/Azure/GCS/Spaces), kho link rút gọn (URL dài lịch sử sau link goo.gl/bit.ly) và kho git công khai (người commit, token trong mã, tệp lộ bí mật) — xếp loại **phơi nhiễm**, không phải pivot cùng-người-vận-hành | `/grayhatwarfare` · `/secrets` · `/docleak` · tự chạy theo apex trong `pipeline open` |
| [**Social Links**](https://sociallinks.io) | Nền tảng điều tra OSINT — hơn 1000 phương pháp trên mạng xã hội, blockchain và dark web (SL Professional / Crimewall, Maltego transforms) | Phương pháp luận &amp; dữ liệu OSINT |
| [**Validin**](https://validin.com) | DNS + chứng chỉ + favicon + hash nội dung phản hồi gộp trong một đồ thị — passive DNS, liệt kê subdomain, reverse-IP và pivot hash host-response trên key Community miễn phí | Tích hợp gốc trong `/webpivot` (tra cứu domain, uy tín, host theo chứng chỉ &amp; favicon) · nguồn MO-neighbour · `/cti-pivot` |
| [**Netlas**](https://netlas.io) | Chỉ mục tài sản Internet độc lập — các bộ sưu tập DNS, phản hồi quét, WHOIS và chứng chỉ sau một key; `domains a:<origin-ip>` đảo ngược một origin không qua CDN ra mọi apex kèm ngày tháng | Nguồn MO-neighbour của `/webpivot` · `intel.py netlas` · thăm dò quyền hạn gói |

> [!IMPORTANT]
> **ANY.RUN: tra cứu chỉ-đọc; tự động nộp file khi chạy case có key.** `/cti` tải APK/installer tìm được vào `cases/<case>/bin/` và phân tích tĩnh; khi có `ANYRUN_API_KEY` và lượt chạy cho phép chi phí, file hoàn chỉnh được nộp lên sandbox (mặc định riêng tư). `--free-only`, `no_spend`, `loop` mặc định (trừ `--full`) và chế độ không liên hệ trực tiếp đều chặn việc nộp. Nếu gói không cho phép task riêng tư, hệ thống từ chối trừ khi `ANYRUN_ALLOW_PUBLIC=1`; task công khai có thể bị mọi người xem và không thể thu hồi. Lệnh `anyrun_submit` gọi trực tiếp vẫn cần xác nhận từng lần và `HARNESS_ALLOW_SUBMIT=1`. Xem [`SKILL.md`](SKILL.md).

<sub>Việc liệt kê ở đây thể hiện sự hỗ trợ dành cho dự án và <b>không</b> hàm ý liên kết, chứng thực hay bất kỳ sự kiểm định nào của các tổ chức được nêu đối với công cụ này. Các tích hợp đánh dấu ở trên đều là tùy chọn và cần API key — <b>mọi kỹ thuật cốt lõi vẫn chạy được mà không cần key nào</b>. Luôn tôn trọng điều khoản dịch vụ của từng nhà cung cấp. Danh sách đầy đủ các dự án mã nguồn mở và dịch vụ công cộng miễn phí mà skill này dựa vào nằm ở phần <a href="#-lời-cảm-ơn--ghi-nhận">Lời cảm ơn &amp; Ghi nhận</a>.</sub>

<br>

---

<br>

## CTI Expert là gì?

Một **kỹ năng (skill) của Claude Code** biến Claude thành một nhà phân tích tình báo mối đe dọa mạng và tình báo nguồn mở lành nghề. Nó chạy thu thập tình báo có cấu trúc với **120+ lệnh** trải trên **60 kỹ thuật** — không cần API key cho chức năng cốt lõi. Để khai thác tối đa, hãy thêm API key **miễn phí *hoặc* trả phí** của riêng bạn vào tệp `.env` của skill — mỗi key được **tự động phát hiện** và mở khóa quyền truy cập cấp cao hơn (ví dụ Wigle, VirusTotal, URLScan.io, Shodan, Censys, SecurityTrails, WhoisXML).

> [!TIP]
> **Không cần key theo mặc định, mạnh hơn khi có key của bạn.** Mọi kỹ thuật cốt lõi đều chạy được với zero API key. Thêm bất kỳ key miễn phí hay trả phí nào vào `.env` (hoặc chạy `/apikeys set <service> <KEY>`) và skill tự phát hiện, mở khóa các pivot cấp cao hơn: reverse favicon→host, passive DNS, tra cứu chứng chỉ, phát hiện tên miền anh em. Key thiếu hoặc sai không bao giờ làm hỏng một lượt chạy — nó chỉ hạ xuống thành một ghi chú. Hướng dẫn thiết lập: [handbook/api-keys.md](handbook/api-keys.md).

> [!TIP]
> **Một skill, hai lớp.** cti-expert là *bộ thu thập diện rộng* — tấm lưới lớn (`/sweep`, `/webpivot`, `/subdomain`, `/username`, `/email-deep`…). Tích hợp sẵn trong repo là một *pipeline chuyên sâu* (`intel_engine/`) biến dữ liệu thô thành một vụ việc thực thụ: cơ sở tri thức bền vững, case có phiên bản, tương quan chéo giữa các case, và đánh giá được hiệu chuẩn. Luồng đọc như một câu văn — **thu thập diện rộng → "đã gặp nhà vận hành này chưa?" → phân cụm → lọc dương tính giả → đánh giá.** Không cần thiết lập bên ngoài: backend tự phân giải về `SELF`, và **kể từ v2.9 trình cài đặt đóng gói sẵn (`scripts/install.{sh,ps1}`) tự động cấp phát tầng chuyên sâu** (hoặc cài bằng tay: `uv venv && uv pip install -r requirements.txt`). Kiến trúc: [connectors/intel-backend.md](connectors/intel-backend.md).

<table>
<tr>
<td width="50%">

**Khả năng cốt lõi**

Trinh sát đa vector trên mọi loại mục tiêu — cá nhân, tên miền, tổ chức, tên người dùng, email, IP, WiFi — với xác thực phát hiện tự động, chấm điểm mức phơi bày, và bàn giao tình báo có cấu trúc.

</td>
<td width="50%">

**Quy trình AEAD**

**A**cquire thu thập dữ liệu thô &rarr; **E**nrich làm giàu bằng mở rộng pivot &rarr; **A**ssess đánh giá phát hiện &rarr; **D**eliver bàn giao báo cáo có cấu trúc — gói cơ bản (Markdown + JSON + CSV + gói IOC) luôn được lưu, sau đó bạn chọn một báo cáo trình bày: PDF, DOCX, HTML, hoặc tất cả.

</td>
</tr>
</table>

<br>

---

<br>

## Có gì mới — chưa phát hành (phiên bản kế tiếp)

> **Bản phát hành giúp phán định của nhà phân tích có thể kiểm chứng được.** Nghiên cứu và nghiệp vụ đã công bố trở thành quy trình vận hành có ghi rõ giới hạn, một khẳng định danh tính nay phải leo thang từng bậc, mọi bản chụp mà một phát hiện dựa vào đều mang bản ghi lưu giữ, và báo cáo có thêm các mục mà một hợp đồng đánh giá rủi ro tổ chức cần — rủi ro theo lĩnh vực, mức phơi bày của nhà cung cấp và đối tác, sự kiện đe dọa, và một danh sách trung thực những gì đã kiểm tra mà không thấy gì. Các bộ thu thập mới vẫn thụ động: `/suppliers` đọc dữ liệu thô đã lưu của vụ việc và `/appliance-scan` không bao giờ chạm vào mục tiêu.

| Hạng mục | Có gì mới | Chi tiết |
|----------|-----------|---------|
| **Nghiệp vụ dựa trên nghiên cứu** | 19 bài báo cùng *Psychology of Intelligence Analysis* của Heuer được viết lại thành quy trình trong đúng module phụ trách chủ đề | Mỗi ý tưởng thành dạng trigger → các bước → yếu tố gây nhiễu → điều kiện từ chối kết luận; đoạn `[Pxx …]` thuật lại nguồn, *(adaptation)* đánh dấu cách cti-expert áp dụng, và một con số trích từ bài báo mô tả bộ dữ liệu của bài đó — không bao giờ là ngưỡng cho một vụ việc. Nơi đặt: ACH (8 bước) + kiểm tra thiên kiến B1–B10 trong `handbook/analytic-standards.md`; sự kiện Diamond, chuỗi/nhóm hoạt động, ưu tiên pivot theo Pyramid of Pain và giới hạn ánh xạ ATT&CK trong [`handbook/intrusion-modeling.md`](handbook/intrusion-modeling.md) mới; kiểm tra tính độc hại passive DNS kèm yếu tố gây nhiễu và **quy tắc pivot theo thời gian** (liên kết đồng phân giải chỉ khi các cửa sổ chồng lấn) trong `fx-dns-cert-history.md` §2.6–2.7; phân loại NXDOMAIN/DGA như bộ sinh manh mối và tái dựng estate botnet/C2 từ các điểm quan sát độc lập trong `domain-advanced.md`; giới hạn về đo lường, đánh giá và liên kết bí danh trên darknet; thang bằng chứng on-chain. Lời khuyên cũ mâu thuẫn với nguồn đã được sửa trong cùng đợt — ví dụ: một username dùng chung không còn được hiểu là cùng một người (thang khẳng định), "IDENTITY CONFIRMED (87%)" trở thành một thuật ngữ khả năng duy nhất, Jaccard > 0,35 không còn là "liên kết tác giả mạnh", một ví chỉ được tính ở cấp nhà vận hành sau khi nó chi tiêu ra ngoài một cụm dịch vụ, hai tên miền trên cùng một IP nghĩa là hạ tầng dùng chung chứ không phải đồng sở hữu, và `maliciously_registered` là một giả thuyết dẫn đầu cần được chứng thực, không phải "an toàn để gom cụm". Mọi nguồn, trạng thái đọc và nơi đặt: [`docs/research-sources.md`](docs/research-sources.md). Không triển khai bộ phân loại của bài báo nào |
| **Thang khẳng định danh tính** | Cùng handle ≠ cùng người — bốn bậc, mỗi bậc có ngưỡng bằng chứng riêng | `username-osint.md` §7: **L1 chuỗi → L2 người kiểm soát → L3 cá nhân → L4 danh tính có tên**. Một mức độ hiếm của handle (GENERIC / MODERATE / RARE — không bao giờ là xác suất cho từng handle) nay giới hạn mức ưu tiên pivot username trong `pivot_suggest` (phổ biến → thấp, hiếm → cao; `scripts/references/handle_rarity.json`). Giới hạn được ghi rõ: stylometry chỉ xếp hạng một tập ứng viên đã nêu, liên kết theo cấu trúc đồ thị dễ khớp nhầm hàng xóm, và lịch sử của một tài khoản nuôi sẵn hoặc mua lại không phải là người kiểm soát hiện tại |
| **Chuỗi lưu giữ bằng chứng** | Bản chụp mà một phát hiện dựa vào được băm, niêm phong và ghi sổ | `cases/<case>/evidence/custody.jsonl` chỉ ghi nối, xâu chuỗi băm (`utc`, `action`, `actor`, `item`, `sha256`, `note`, `prev`). `/screenshot --verify` / `capture_evidence verify=true` băm lại một bản chụp so với **digest đầu tiên được ghi sổ cho nó** và **niêm phong** chỉ đọc (không khớp là TAMPERED và không bao giờ được niêm phong); `working_copy=true` sao vào `evidence/work/`; `fixity_sample=N [seed=S]` băm lại một mẫu ngẫu nhiên; bàn giao thủ công qua `wp_capture.py --custody transfer\|export\|cite`, chỉ trong phạm vi vụ việc. Kết quả mang một `custody_head` (`SHA256:COUNT`): lưu nó ở nơi khác và kiểm tra bằng `--check-log --expected-head` để phát hiện phần cuối sổ bị cắt hoặc sửa. Mỗi ảnh chụp ghi collector (bí danh gắn muối theo vụ việc trừ khi đặt `CTI_COLLECTOR`), persona, egress_ip, clock_sync và phiên bản trình duyệt/công cụ. [`handbook/collection-preservation.md`](handbook/collection-preservation.md) mới, dựa trên **Berkeley Protocol** (OHCHR 2022): kiểm tra rủi ro trước khi thu thập, các trường ghi theo từng mục, xác minh ba phần. Bản chụp `--outdir` tùy ý nằm ngoài kho vụ việc không có sổ lưu giữ và không được niêm phong |
| **Tuân thủ STIX 2.1 · TLP 2.0** | Gói IOC theo đúng đặc tả OASIS; mọi nhãn đều là FIRST TLP 2.0 | Bộ xuất STIX (`generate-cti-iocs.py`) tạo id SCO UUIDv5, dấu thời gian `Z` đến mili giây, các trường bắt buộc của indicator, tham chiếu phân giải được và id marking TLP 2.0 chính thức (kiểm bởi một bài kiểm thử tuân thủ cục bộ). TLP 2.0 ở mọi nơi — IntelReport, `/report`, `/misp-export`, marking STIX: `clear` · `green` · `amber` · `amber+strict` (chỉ tổ chức nhận) · `red`; CLEAR thay cho WHITE. Marking STIX và MISP là mức hạn chế nhất trong các trường của vụ việc, dạng trần hoặc có tiền tố `TLP:`; marking không đọc được sẽ dừng việc xuất trừ khi `--tlp` đặt nó, vụ việc RED cần `--allow-red`, và một `--tlp` tường minh lỏng hơn marking của vụ việc cần `--allow-downgrade` (vẫn in cảnh báo) |
| **Bản đồ thẻ quan hệ** | Đối tượng kết nối với ai, dưới dạng hình trục-và-bảng | Đối tượng ở trên cùng, các bảng thẻ theo nhóm — tên, vai trò, ngày, chip mã quốc gia, chip quan hệ, huy hiệu Admiralty; **nét đứt = khẳng định chưa xác nhận**. Báo cáo house vẽ bản đồ **cá nhân** (dòng `subject_profile` + `relationships`), bản đồ **toàn cảnh mối đe dọa** (`actors`, nhóm theo loại) và bản đồ **nhà cung cấp** (`cases/<id>/suppliers.json`) — chỉ khi có dữ liệu đó — và các bản đồ cũng có trong REPORT.json / HTML / DOCX. Chữ trên thẻ đi qua bước làm sạch/che của báo cáo, và các mẫu e-mail, điện thoại và ngày sinh bị loại khỏi thẻ (dựa trên mẫu, không bảo đảm ẩn danh hoàn toàn); `--mask` rút tên người về chữ cái đầu. Chạy độc lập: `card_map.py spec.json -o map.svg --png map.png [--mask]` |
| **Rủi ro tổ chức theo lĩnh vực** | `/exposure --model organisation` — mười lĩnh vực, mỗi lĩnh vực do nhà phân tích chấm | affiliates · impersonation · edge · insider · personnel · actors · credentials · suppliers · mail_dns · code_docs, mỗi lĩnh vực **khả năng khai thác 0–3 × tác hại 0–3** (bắt buộc có lý do khi tác hại 3) → điểm lĩnh vực 0–10; tổng = trung bình các lĩnh vực đã chấm, Critical ≥8 · High ≥6 · Medium ≥4 · Low, P1 7 ngày / P2 30 ngày / P3 90 ngày. Lĩnh vực chưa chấm được liệt kê là khoảng trống phủ (cảnh báo khi dưới một nửa) và không bao giờ so sánh giữa các mức phủ khác nhau. `--case` ghi `cases/<id>/exposure_organisation.json`, tức `risk_assessment` của báo cáo (rủi ro tổng trong Tóm tắt điều hành, thang chấm trong Phương pháp, biểu đồ phơi bày trong Phát hiện). Là phán định của nhà phân tích, không phải xác suất |
| **Các mục báo cáo mới** | `/report-sections` mang các khối tổ chức, mối đe dọa và cá nhân | Mỗi mục chỉ hiển thị khi có: `key_findings` {n, finding, severity, priority} trong Tóm tắt điều hành; mức phơi bày đối tác — `affiliate_exposure` {org, country, infected_hosts, latest_infection, stealer_family, portal} và `leak_claims` với bộ đếm **"K trên N đã chứng minh"**; `threat_events` {event, start, end, location, why_it_raises_risk, local_legal_notes, grade}; `email_services` {email, service, evidence, date} trong Phát hiện; `usernames_to_reserve` {platform, handle, available\|taken_by_other\|reserved} trong Khuyến nghị; `negative_checks` thành **"Đã kiểm tra — không thấy gì"** trong Nguồn đã kiểm tra |
| **Mức phơi bày nhà cung cấp** | `/suppliers` — bản đồ nhà cung cấp của đối tượng từ những gì vụ việc đã thu thập | Token xác minh TXT, include SPF, MX, NS, **chuỗi CNAME** (`artifacts.cnames` từ `wp_recon.detect_cnames` trên host đã thu thập, cộng các nhãn đoán `www`/`sso`/`mail`/`status` dưới một apex chỉ với vụ việc tổ chức — các truy vấn này hiện ra với DNS có thẩm quyền của mục tiêu), bên cấp chứng chỉ và metadata tài liệu cùng site → `cases/<id>/suppliers.json` (high/medium/low). Sau đó kiểm tra rò rỉ / KEV / stealer theo từng nhà cung cấp và vẽ bản đồ thẻ nhà cung cấp. Nhà cung cấp là một quan hệ của đối tượng, không bao giờ là liên kết nhà vận hành; `--kb` chỉ ghi fact. Kỹ thuật: [`techniques/fx-supplier-exposure.md`](techniques/fx-supplier-exposure.md) |
| **`/appliance-scan`** | Quét thiết bị biên/VPN thụ động — không bao giờ chạm vào mục tiêu | Shodan InternetDB không cần key và chạy trước; Shodan host / Censys khi có key, chỉ cho các IP mà InternetDB thấy sản phẩm trong danh mục, cổng hoặc tag, tối đa 4 IP, in số credit dự kiến trước khi chi (bỏ qua dưới `--free-only` hoặc scope `no_spend`, lệnh gọi tính phí được ghi sổ). Citrix/F5/Cisco ASA+Expressway/Ivanti/FortiGate/PAN-OS/Exchange và các loại tương tự từ CPE và banner đã lưu → khớp họ CISA KEV → độ trễ vá tính bằng ngày sau một advisory **đã xác minh** (dòng không có URL nguồn bị bỏ qua; `--advisory` để tự cung cấp), cùng uptime trong chỉ mục → "không khởi động lại từ" kèm lưu ý vòng tràn 497,1 ngày. **CRITICAL** chỉ khi nhà phân tích xác nhận phiên bản (`--version-confirmed`) và một advisory đã xác minh cho thấy nó dưới bản sửa của một CVE KEV; phiên bản đọc từ CPE hoặc chỉ mục vẫn là **TENTATIVE**, và phiên bản chỉ có nhánh (`13.1` so với bản sửa `13.1.49.15`) là `branch_only`, không bao giờ là pre-fix. Không bao giờ nói "có lỗ hổng"; `/case` không tự chạy; `--case` ghi `cases/<id>/appliances.json` |
| **Vệ sinh đánh giá · fixture phán định** | Mọi khẳng định rằng thứ gì đó hoạt động đều cần một thẻ đánh giá | [`docs/evaluation-hygiene.md`](docs/evaluation-hygiene.md): mười cạm bẫy ML trong bảo mật (Arp và cộng sự) thành quy tắc — chia theo thời gian, nêu tỉ lệ nền, có baseline; không có thẻ → khẳng định chỉ là heuristic chưa kiểm thử, và "chưa đánh giá" tốt hơn một con số. Từ CTIBench: điểm benchmark ≠ độ chính xác trên vụ việc, trích dẫn đoạn bằng chứng, từ chối kết luận là một kết quả được chấm điểm. Năm fixture phán định tổng hợp (TTP bắt buộc có đoạn trích, từ chối khi actor bị che, hạ tầng chung ≠ nhà vận hành, holdout theo thời gian, CVSS do mã tính từ vector) chấm bởi `claim_scorer.py` — **chỉ cục bộ**, không phát hành trong kho mã |
| **Actor Threat Score** | `/exposure --model actor` — một actor đối với một tổ chức, thang 0–1 | intent / capability / sectoral_reach / org_exposure theo bước 0,25, mỗi mục kèm lý do (intent ≥ 0,75 phải dẫn bằng chứng); Opportunity = 0,6·reach + 0,4·exposure; Score = 0,5·I + 0,25·C + 0,25·O; **quy tắc sàn Intent** (I = 0 → 0). Các dải Critical ≥ 0,85 / High ≥ 0,60 / Medium ≥ 0,35 / Low ≥ 0,10 / Negligible (cần lý do bằng văn bản), mỗi dải có tư thế phòng thủ thường trực và ngày rà soát. `--case` lưu `cases/<id>/actor_scores.json` kèm lịch sử chấm lại (thay đổi > 0,10 mà không có lý do sẽ bị gắn cờ). Là manh mối riêng cho tổ chức, không bao giờ là quy thuộc; là phán định của nhà phân tích, không phải xác suất. Phỏng theo kho đồng hành Packt *Advanced Cyber Threat Intelligence and Hunting* (2026, giấy phép MIT) — xem [`docs/research-sources.md`](docs/research-sources.md) |
| **Severity Tier Matrix** | `/exposure --model tier` — mức nghiêm trọng của mối đe dọa × mức phơi bày → P1–P4 | P1 7 ngày / P2 30 ngày / P3 90 ngày / P4 chỉ theo dõi; **P1 cần cả hai trục** và **không có gì tự đóng**. `--case` + `item=` lưu `cases/<id>/tier_log.json`, và mỗi lần xếp hạng lại phải nêu trigger. Phát hiện chính chấp nhận **P4** ("chỉ theo dõi — không có hạn chót"); lộ trình vẫn là P1–P3. Quy tắc trong `handbook/severity-tiers.md` và `analysis/weight-engine.md` §10 (cùng kho đồng hành Packt) |
| **Quy trình ứng phó mối đe dọa mới nổi** | Một trigger CVE, advisory của nhà cung cấp, chiến dịch, hồ sơ actor hoặc chuỗi cung ứng, được trả lời cho một tổ chức được bảo vệ | [`workflows/wf-emerging-threat.md`](workflows/wf-emerging-threat.md): tiếp nhận có chấm Admiralty, Trục 1 → tier tạm thời, mức phơi bày năm chiều (thụ động so với do bên dùng sở hữu), tier Trục 1 × Trục 2 (`/exposure --model tier --case`), Threat Advisory rồi Threat Assessment theo báo cáo house, một gói hunt, xác nhận đã nhận trong `cases/<id>/distribution.jsonl`, chạy lại ở mốc +7/+30 ngày (cùng kho đồng hành Packt) |
| **Báo cáo hồ sơ mối đe dọa của actor** | Một chương **Actor Profile** sau phần Phát hiện — trong báo cáo house, REPORT.json, HTML và DOCX, theo cùng thứ tự | `actor_profile` trong khối report (tên, bí danh, quy thuộc {assessment, likelihood term, confidence, dissent}, dòng thời gian hoạt động, ý định, năng lực, nạn nhân học, persona/OPSEC, tóm tắt tempo) cùng `claim_confidence`, `pivot_opportunities`, một dòng `playbook` cho mỗi tactic ATT&CK, `hunt_hypotheses` (HH-nn) và `telemetry_priorities`, kèm bảng phủ ATT&CK được suy ra. Quy thuộc luôn in thuật ngữ khả năng ICD-203 và độ tin cậy, và **mọi dòng ý kiến bất đồng đều được hiển thị**. Threat Score chỉ được đọc từ `actor_scores.json` — là manh mối, không bao giờ là quy thuộc. Lint gắn cờ quy thuộc thiếu khả năng hoặc độ tin cậy, ý định thiếu bằng chứng, khẳng định High thiếu nguồn, giả thuyết hunt thiếu telemetry, id ATT&CK trong playbook thiếu bằng chứng và một phát hiện chính Critical ở P4. Ví dụ tổng hợp: `handbook/report-template.md` |
| **Tempo của nhà vận hành** | `case_timeline --tempo` — nhà vận hành làm việc khi nào, chỉ là manh mối | `operator_tempo` trong sổ bằng chứng: biểu đồ giờ × thứ trong tuần theo UTC chỉ gồm các dấu thời gian **do nhà vận hành chọn** (giờ tác giả commit không phải bot, sự kiện đăng bài/tin nhắn/panel của nhà vận hành, chứng chỉ cấp thủ công, đăng ký — chứng chỉ ACME, crawl, scan, cửa sổ quan sát và dấu chỉ có ngày bị loại kèm lý do), các độ lệch UTC mà khung 09:00–18:00 thứ Hai–thứ Sáu theo giờ địa phương chứa nhiều sự kiện nhất, cờ nhịp thứ hai, `insufficient` khi dưới 30 sự kiện / 10 ngày khác nhau, và các yếu tố gây nhiễu. Không bao giờ đưa vào quy thuộc, gom cụm hay cạnh KB ("phù hợp với giờ hành chính UTC+N — manh mối"; `handbook/intrusion-modeling.md` §10) |
| **Thư viện gói hunt** | 67 truy vấn hunt đã công bố, **chỉ liên kết, không bao giờ sao chép**, cho bên dùng nắm giữ telemetry | `intel_engine/IntelAnalysis/references/hunt_packages.json` lập chỉ mục các truy vấn ES\|QL / EQL / KQL / Sigma / SPL của kho đồng hành Packt, ghim vào một commit, chia thành 13 nhóm tactic ATT&CK — mỗi truy vấn có giả thuyết ABLE, telemetry kiểu CAR, điều kiện tiên quyết, phương pháp và ghi chú dương tính giả. Chọn theo id ATT&CK → tactic → telemetry của bên dùng; mọi truy vấn được kiểm chứng trong môi trường của bên dùng với baseline từ dữ liệu của chính họ, và cti-expert không bao giờ chạy chúng. Bao gồm điểm đa dạng **Time-Terrain-Behavior** và phần mở rộng vận tốc cho hoạt động tốc độ máy. Quy trình: `workflows/wf-threat-analyst.md` Phase 5 |
| **REA 6.9.0** | Lớp phân tích tĩnh sâu cho tệp nhị phân chuyển phiên bản ghim từ 6.7.0 lên 6.9.0 | `/binary` chạy REA theo mặc định (chỉ lệnh tĩnh; `rea-agents@6.9.0` cài thủ công, Node ^22.23.4 / ^24.22.1 / >=26.12.1; `--no-rea` / `rea=false` để bỏ qua). **Tệp nhị phân Go** (PE, ELF, Mach-O) nay cũng trả về các **chuỗi literal** nhúng bên trong (`inspect-go-binary --include-string-literals`, tối đa 2000, trích dẫn `go string @<file offset>`) vào bước quét IOC, nên các URL được biên dịch vào bản build Go trở thành **manh mối**; một literal chứa dấu chấm chỉ được tính khi có scheme, `@`, `host/path` hoặc `ip:port`, nên tên runtime của Go không bị đọc nhầm thành host. Định dạng lỗi mới của REA 6.9.0 (chỉ có `code`/`category`, không có kết quả, exit 1) được báo là lỗi thay vì bị đọc nhầm thành một lần chạy thành công |
| **Bàn giao hunt Yamato Security** | Chỉ mục hunt **chỉ liên kết** thứ hai cho bên dùng nắm giữ log Windows hoặc log đám mây | `intel_engine/IntelAnalysis/references/hunt_rules_yamato.json` ánh xạ **389 kỹ thuật ATT&CK** tới các rule Sigma của Yamato Security — **hayabusa-rules** (log sự kiện Windows) và **suzaku-rules** (AWS / Azure / M365 / Google Workspace), cả hai theo DRL 1.1, giữ nguyên tác giả của từng rule trên mọi rule được chia sẻ hoặc kết quả khớp được báo cáo — cùng **187 hunt Senrigan** (AGPL-3.0: CloudTrail, Suzaku-timeline, VPC Flow Log). Mọi tài liệu trong một tệp tương quan Sigma đều được lập chỉ mục và là một `hunt_package_ref` hợp lệ. Chỉ có tiêu đề và metadata — **không có logic phát hiện**. Bên dùng tự chạy Hayabusa / Takajō, Suzaku hoặc Senrigan trên log của chính họ; cti-expert không bao giờ đóng gói hay chạy chúng |
| **Baseline ghi log Windows** | "Bên dùng có ghi log thứ này không?" — được trả lời trước mọi cuộc hunt | `intel_engine/IntelAnalysis/references/telemetry_baselines.json` ánh xạ mỗi nhu cầu telemetry tới hạng mục kiểm toán Windows tương ứng, giá trị mặc định của Windows, thiết lập của các baseline Yamato, Microsoft và ASD, và kích thước log tối thiểu — phỏng theo EventLog-Baseline-Guide của Yamato Security (MIT, đã ghim). Các dòng `telemetry_priorities` của hồ sơ actor có thể mang `baseline_ref`, được in thành "— Windows audit setting: <name> (<event IDs>)" trong mọi đầu ra báo cáo; ref không phân giải được chỉ là cảnh báo lint, không bao giờ là lỗi. Quy trình mối đe dọa mới nổi (`wf-emerging-threat.md` §2, §3.4) bắt đầu bước kiểm tra mức phơi bày phát hiện bằng câu hỏi này |
| **`--passive` chỉ đọc bản lưu trữ** | `cti --passive` không còn gửi bất kỳ yêu cầu nào tới mục tiêu | Pipeline tên miền giờ thu thập bằng `pivot_extract --no-live`: nội dung trang chỉ lấy từ bản chụp Wayback và DOM urlscan đã lưu; không fetch trực tiếp, không render, crawl, thăm dò, tải tài nguyên, Save-Page-Now hay gửi urlscan. CT, passive DNS, WHOIS/RDAP và kho dữ liệu quét vẫn chạy. Vụ việc có phạm vi hostile / no-direct-contact giờ cũng thu thập qua proxy hoặc bản lưu trữ khi `open`/`loop`, không bao giờ trực tiếp |
| **Chốt chặn dương tính giả** | Thêm 4 trường hợp kết quả quét trông như của đối tượng nhưng không phải | **Soft-404:** đường dẫn nhạy cảm có nội dung giống trang chủ (digest/độ dài CDX hoặc baseline truyền vào) được gắn `soft404_baseline`, không phải phát hiện — kể cả kết quả đường dẫn từ Quarry. **DMARC đặt sai chỗ:** chuỗi `v=DMARC1` ở tên miền gốc bị đánh dấu `dmarc_misplaced` và chấm như không có chính sách. **Địa chỉ đám mây xoay vòng:** nhãn tên máy hoặc dịch vụ lộ ra trên địa chỉ elastic / load balancer của AWS/GCP/Azure chỉ gắn với đối tượng khi chứng chỉ cùng lần quan sát nêu tên máy của vụ việc; tên load balancer do khách hàng đặt là dữ kiện, không phải cạnh liên kết. **Cấp lại chứng chỉ thủ công:** chứng chỉ được quản lý bị thay ngoài chu kỳ gia hạn là sự kiện thời gian `cert_manual_reissue`, chỉ để củng cố |
| **Kiểm tra chất lượng báo cáo** | Bản tóm tắt mâu thuẫn với báo cáo gốc sẽ bị cảnh báo | `report-sections lint-brief BRIEF.md --report REPORT.md`: nhận định chính được nhắc lại với khả năng/độ tin cậy khác hoặc kết luận bị đảo ngược, ứng viên dưới ngưỡng nêu tên (`candidates`) bị nêu tên hoặc kèm điện thoại/e-mail/địa chỉ, khẳng định về nguồn mà không có nguồn, thang chấm điểm sai chuẩn. `lint-prose`: bảng có xếp hạng mà thiếu cột Nguồn có liên kết, câu dài quá 40 từ, viết tắt chưa giải thích, dấu chấm giữa, nhãn phân loại — báo cáo house tự chạy cả hai. Xếp hạng Admiralty tách phần (`B2 (website: A1)`) được giữ nguyên, không lấy trung bình. Mục mới `exposed_services` (giải quyết từng cảnh báo quét) và `missing_evidence` (hồ sơ sẽ khép lại từng nhận định còn mở) |
| **Thẩm định nhà đầu tư** | Start-up ẩn danh và nhà sáng lập chưa được nêu tên | `tpl-due-diligence.md --focus investor`: tuyên bố đối chiếu hồ sơ, ma trận dấu hiệu start-up giả, danh sách tài liệu cần yêu cầu kèm điều mỗi tài liệu làm rõ, theo dõi 7/30/90 ngày. `email-osint.md` dự đoán hộp thư của đội ngũ có kèm đối chứng âm; `username-osint.md` §7.7 giữ ứng viên ẩn danh khi dưới ngưỡng nêu tên; kỹ thuật tra cứu sổ đăng ký (xác định ngày thành lập theo số hồ sơ, sổ đăng ký từ chối truy cập ghi thành tra cứu thủ công, kết quả âm tính là kết quả) và hạn tên miền theo registrar so với registry |
| **Báo cáo tiếng Việt** | Mọi báo cáo tiếng Việt được viết theo skill `bao-cao-tieng-viet` | Văn phong, cách ghi số/ngày, giải thích thuật ngữ ở lần đầu và phụ lục *Thuật ngữ* theo [tadyuh76/bao-cao-tieng-viet](https://github.com/tadyuh76/bao-cao-tieng-viet) (MIT, cài kèm); bản render `--lang vi` chạy `kiem_tra.py` và lưu `<stem>.kiem_tra.json`. Ghi chú tra cứu Việt Nam: giới hạn của cổng công bố bản án, cấu trúc CCCD/CMND, tra mã số thuế theo số định danh, danh sách doanh nghiệp bán hàng đa cấp được cấp phép, và không bao giờ dùng tra cứu bảo hiểm xã hội (nó gửi mã tới đối tượng) |
| **Báo cáo đầy đủ + bản tóm tắt** | Mỗi lần xuất đều có cả báo cáo đầy đủ và bản tóm tắt cho lãnh đạo, cùng định dạng | Bản tóm tắt được **trích từ** báo cáo đầy đủ đã hoàn tất (`report_brief.py`), không viết riêng: kết luận chính, bảng nhận định chính với đúng thuật ngữ khả năng và độ tin cậy, phát hiện chính, giới hạn của bằng chứng và khuyến nghị — bỏ liên kết, trích dẫn, mã xếp hạng, cột nguồn và phụ lục, cuối bản có dòng dẫn tới báo cáo đầy đủ, và được kiểm tra bằng `lint-brief` đối chiếu với báo cáo đó. `house-report` ghi `CTI-BRIEF-<case>-<date>.{house.md,pdf,docx}` cạnh `CTI-REPORT-…` (`--no-brief` để bỏ qua); `generate-cti-docx-hybrid.py` ghi `<out>-BRIEF.docx/.pdf`; `scripts/generate-cti-brief.py <full .md> <stem> --format md\|pdf\|docx\|html\|all [--lang vi]` dùng cho báo cáo viết tay và nhánh HTML |
| **Cài trên VPS mới, mọi thứ ở bản mới nhất** | `bash scripts/install.sh --all` hoàn tất không lỗi trên Ubuntu 24.04, Debian 13 và Ubuntu 22.04 mới cài | **Node.js** bản LTS mới nhất từ nodejs.org khi thiếu hoặc thấp hơn dải REA yêu cầu (^22.23.4 / ^24.22.1 / ≥26.12.1); **Go** bản mới nhất từ go.dev khi thiếu, `GOTOOLCHAIN=auto` cho công cụ cần bản mới hơn; venv **Python** 3.12+ (uv cài CPython 3.14 trên hệ thống cũ; venv cũ được dựng lại bên cạnh và giữ làm bản sao lưu, không bao giờ bị xóa); **pandoc** 3.0+ (bản upstream đặt trước bản cũ của distro). Mọi gói tải về (Node, Go, pandoc, gh, PhoneInfoga, TruffleHog) được đối chiếu checksum do upstream công bố. npm 12 chặn script cài đặt, nên chỉ `camofox-browser` được `--allow-scripts` (script của nó tải về và kiểm tra engine Camoufox). Amass chuyển sang `owasp-amass/amass/v5`, Blackbird sang `antoniaci/blackbird`. Cập nhật thư viện Python, công cụ uv và danh sách hậu tố công khai; CI dùng `actions/checkout@v7`. PDF house dựng được trên pandoc ≥3.2 (đã sửa xung đột tùy chọn xcolor) |
| **REA 7.0.0** | Lớp phân tích tĩnh sâu cho tệp nhị phân chuyển phiên bản ghim từ 6.9.0 lên 7.0.0 | Cài `rea-agents@7.0.0` thủ công (Node ^22.23.4 / ^24.22.1 / ≥26.12.1; script cài đặt của npm có thể vẫn bị chặn, chỉ frida cần). REA 7.0.0 chỉ trả bản tóm tắt không có kết quả khi bản ghi vượt 32 KiB, nên các bước managed, Go và JavaScript truyền `--detail complete`, và `--no-retain` giữ bằng chứng mẫu ngoài bộ nhớ đệm của REA; phản hồi chỉ có tóm tắt là lỗi, không bao giờ là kết quả rỗng. Mẫu hỏng hoặc bị cắt (`failure_kind`) là lỗi, không phải "không áp dụng". Tệp bằng chứng đặt tên theo hash `subject.identity` mới của REA. Đường dẫn `package:` của Dart không còn bị hiểu nhầm là host backend |
| **Bộ kết xuất ở bản mới nhất** | Camofox 2.5.0, Pele 1.13.0, Archify 3.3.4, Diagram Design được làm mới | **Camofox** 2.5.0 (gói npm `camofox-browser`, ghim trong `intel_engine/WebPivot/references/camofox.json`; đi ra qua proxy http / https có xác thực, proxy SOCKS bị từ chối chứ không đi thẳng). **Pele** 1.13.0 (ghim sha512; cụm có liên kết ra ngoài giờ theo hướng của cha, như Mermaid). **Archify** vendored lại ở v3.3.4 theo **Apache-2.0** (giữ NOTICE và giấy phép MIT trước đây; vẫn chặn tải logo từ xa; tắt footer phản hồi). **Diagram Design** được làm mới: màu nhấn mới, độ tương phản chữ 4,5:1, căn độ rộng chữ theo từng ký tự kể cả CJK |
| **Một engine trình duyệt duy nhất — Camofox** | Mọi trình duyệt mà skill điều khiển nay là một engine, được cài mặc định | [Camofox](https://github.com/redf0x1/camofox-browser) — một máy chủ REST cục bộ bọc [Camoufox](https://github.com/daijro/camoufox), bản fork Firefox giả mạo fingerprint ngay trong engine C++ và vượt được thử thách managed của Cloudflare — đảm nhận mọi lượt `--render`, bước leo thang `--solve-cf` (trước hết là thời gian chờ thử thách dài hơn của Camofox, **FlareSolverr** làm phương án dự phòng), ảnh chụp màn hình làm bằng chứng, xác nhận cấp renderer, Engage và các phiên masothue / OpenCorporates. Trình cài đặt thêm nó mặc định từ npm (tắt bằng `NO_CAMOFOX=1`; cờ `--headless` đã bị bỏ); máy chủ loopback tự khởi động khi cần (`CAMOFOX_URL`, `CAMOFOX_API_KEY` cho máy chủ bạn tự chạy có khóa, `CAMOFOX_BIN`). Giữ nguyên fingerprint Firefox của Camoufox — không ghi đè User-Agent; các bước trình duyệt chỉ nhận proxy http và từ chối proxy SOCKS thay vì đi thẳng; hook clipboard của render_confirm được cài khi trang đã sẵn sàng (Camofox không có hook document-start). CLI cho analyst: `camofox` — xem [`techniques/camofox-browser.md`](techniques/camofox-browser.md) |
| **`/filmot` — tìm kiếm bên trong YouTube** | Tìm những video có phụ đề *nói ra* một selector, và lịch sử đổi tên của một kênh | API v1 của [Filmot](https://filmot.com) sau một lệnh và một MCP tool (`filmot`), bảy chế độ: `subtitles` (video có bản ghi lời — kể cả phụ đề tự động — nói ra một handle, ví, tên miền — cả khi đọc thành lời, "example dot com" — số điện thoại hoặc e-mail), `titles` (tìm theo tiêu đề/metadata, **gồm cả video không công khai**), `channel-lookup`, `channel` (hồ sơ kèm tên, handle, mô tả và quốc gia trước đây, có ngày quan sát), `channel-videos`, `videos` (metadata hoặc phụ đề thô) và `discover`. Cần key (`FILMOT_API_KEY`, credit hằng tháng): mỗi lệnh gọi được tính theo giá công bố trong sổ credit, `--case` trả lời lần lặp lại từ `cases/<id>/filmot/` với 0 credit, `--free-only` không gửi gì. Vòng lặp `/cti` đề xuất `filmot.subtitles` / `filmot.titles` cho handle Telegram, ví, chính các tên miền của vụ việc, số điện thoại, e-mail và username qua bước phê duyệt mỗi vòng. Một kết quả là một **lần nhắc tới** — chỉ là fact trong KB, không bao giờ là cạnh (edge) hay tên kẻ vận hành |
| **Tự động cập nhật** | cti-expert tự giữ công cụ và dependency của nó luôn mới, chạy nền | Mọi điểm vào — hook SessionStart của Claude Code, bộ điều phối `scripts/backend/intel.py` (Codex, omp và các agent khác) và MCP server — đều kiểm tra [`scripts/autoupdate.py`](scripts/autoupdate.py). Khi đến hạn (24 giờ sau lần chạy tốt gần nhất, 6 giờ sau lần thất bại) nó chạy lại trình cài đặt với các nhóm tùy chọn máy này đang dùng (`--go`, `--telegram`, `--ghunt`, `--camofox-mcp`), rồi `scripts/smoke-test.sh` khi có script đó và Bash, ở mức ưu tiên CPU/IO thấp. Mỗi lúc chỉ một lần chạy; giới hạn 3 giờ dừng một bước bị treo cùng mọi tiến trình nó đã khởi động. Log nằm trong `intel_engine/MEMORY/autoupdate/`, trạng thái trong `intel_engine/MEMORY/autoupdate.json`; thông báo đầu phiên kế tiếp báo kết quả và trích các dòng lỗi. Các phiên bản được ghim (Camofox, Pele) được đưa **đúng tới bản ghim**, không vượt qua; REA được nâng cấp thủ công, và mã của chính skill không bao giờ bị `git pull`. `python3 scripts/autoupdate.py status` / `now`; `CTI_AUTOUPDATE=0` để tắt (lịch trong `scripts/references/autoupdate.json`) |
| **Danh sách chặn Spamhaus qua HTTPS** | IP hay tên miền này có đang bị liệt kê **ngay lúc này** không — nguồn Spamhaus chính của `/threat-check` và `/scam-check` | Spamhaus Web Query Service (`SPAMHAUS_QUERY_KEY`): IP được kiểm tra trên **ZEN** (SBL, CSS, XBL, DROP, PBL) và **AUTHBL**, tên miền trên **DBL** (host và tên miền đăng ký của nó) và **ZRD** (lần đầu thấy trong 24 giờ qua). Một liệt kê lạm dụng là một tín hiệu; một liệt kê DBL kiểu tên miền hợp pháp bị chiếm dụng được tính điểm kèm ghi chú rằng chủ sở hữu là nạn nhân; PBL và ZRD chỉ là ghi chú. Spamhaus Intelligence API vẫn là nguồn dự phòng cho lịch sử liệt kê và tag danh tiếng, và cả hai cộng lại không bao giờ quá **một** tín hiệu Spamhaus — một liệt kê dựng một phần từ dữ liệu abuse.ch không bao giờ đếm trùng một kết quả abuse.ch. Mã trả về nằm trong `scripts/osint/references/spamhaus_wqs.json`; key bị từ chối là `unavailable`, không bao giờ là "không bị liệt kê" |
| **REA 7.2.0** | Lớp phân tích tĩnh sâu cho tệp nhị phân chuyển phiên bản ghim từ 7.0.0 lên 7.2.0 | Cài `rea-agents@7.2.0` thủ công, dải phiên bản Node không đổi. Kết quả `/binary` không đổi: các mẫu ELF, PE, Mach-O, .NET, APK Flutter và `.asar` cho cùng kết quả như trên 7.0.0 |
| **Thu thập an toàn hơn, thêm nguồn miễn phí** | Skill nay bảo vệ chính *bạn* và hỏi thêm bốn nguồn | **An toàn:** trang lừa đảo không còn chuyển hướng được bộ tải trang vào mạng nội bộ của bạn; khi bật proxy, tra cứu DNS cũng đi qua proxy; `/egress-report` cho biết vụ việc đã để lộ gì về bạn; `/opsec` in ra [danh sách kiểm tra](handbook/opsec-checklist.md) thật. **Nguồn không cần key:** `/tor-history` (IP này có phải relay Tor vào ngày đó không), Feodo Tracker và OpenPhish (tự bật) trong `/threat-check`, `/breach-names`, và `/c2pa` cho Content Credentials của ảnh. **Engage** có thể hoàn tất việc đăng ký đã được xác nhận: CAPTCHA đơn giản, e-mail tạm hoặc số điện thoại công khai, và hỏi bạn khi không được |
| **Đóng góp từ cộng đồng** | Tìm kiếm mã nguồn trang miễn phí, ví Nano và thêm một nguồn xếp hạng lưu lượng | **ScanMalware** (tuyến `scanmalware.source` của `corpus-search`, không cần key): trang nào đã được quét công khai có chứa chuỗi kit hoặc tên tệp, nên lần chạy chỉ dùng nguồn miễn phí cũng tìm được mã nguồn trang. Kết quả là manh mối mức kit, không bao giờ là liên kết chủ sở hữu; không có kết quả không có nghĩa là chuỗi không được dùng. **Nano (XNO)** trong `crypto_balance`. **`/traffic --netapi`** thêm NetAPI Top 1M, chỉ khi bạn yêu cầu; tên miền phụ được tra theo tên miền đăng ký |
| **Tìm bài đăng mạng xã hội và lập bản đồ backend** | Tìm ai đăng một handle, ví hoặc tên miền trên mạng xã hội, và trang thật sự gọi những máy chủ nào | **`/social-search`** — Reddit, TikTok và YouTube qua nguồn miễn phí (lệnh gọi miễn phí của [Monid](https://monid.ai), kho lưu trữ [PullPush](https://pullpush.io) không cần key), sau đó X, Telegram, Facebook, Threads, LinkedIn và Instagram qua nguồn trả phí (Monid, [SocialListeningAPI](https://sociallisteningapi.com)); kho lưu trữ của [THINKPOL](https://think-pol.com) gồm cả bài Reddit đã xóa, với gói trả phí của họ. `/cti` cũng tự chạy: nguồn miễn phí trong mọi vụ việc, nguồn trả phí khi có key và vụ việc được phép chi tiêu. Chỉ là lần nhắc tới, không bao giờ quy kết. **`/api-map`** — mở trang một lần và liệt kê các backend mà trang gọi khi đang tải; không bấm, không gửi lại yêu cầu nào. Liên kết **Filmot** nay kèm tên miền thứ hai, filmot.org |
| **`/discord` — tra cứu tài khoản, lời mời và máy chủ** | Biết điều gì đứng sau một ID Discord, một lời mời (kể cả đã hết hạn) hay một máy chủ, và máy chủ nào nhắc tới một thương hiệu | Miễn phí, không cần key: dữ liệu lời mời của chính Discord, [Disdex](https://disdex.io), [JAPI](https://docs.japi.rest/) và [Lanyard](https://github.com/Phineas/lanyard). Key miễn phí của [CordCat](https://cord.cat) bổ sung bản ghi rò rỉ theo ID (email, IP, ASN, quốc gia); gói trả phí của [DisDog](https://dis.dog) bổ sung tên cũ, máy chủ và tin nhắn. [Disboard](https://disboard.org) và các danh bạ khác được tìm qua công cụ tìm kiếm. `/cti` nay nhận ID hoặc lời mời Discord và tra cứu các lời mời mà trang web dẫn tới. Chỉ là manh mối, không bao giờ quy kết. Các công cụ thay thế miễn phí và trả phí: [`social-media-platforms.md`](techniques/social-media-platforms.md) §5 |
| **`/cti` tự chạy nhiều hơn hẳn** | Lượt chạy tự động nay thực hiện các tra cứu mà tài liệu nói là tự động nhưng trước đây không có gì kích hoạt | Lượt chạy đầy đủ theo đường mặc định nay cũng liệt kê tên miền phụ, tìm theo chứng chỉ, kiểm tra bucket mở và phân loại trang liên quan; đồng thời tra cứu mọi tên miền, IP, handle, hash tệp, mã AdSense và mã ứng dụng có trong vụ việc: danh tiếng, tenant Microsoft 365, khả năng giả mạo email, thứ hạng lưu lượng, sự tồn tại của handle, tìm kiếm web, bên nhận tiền, nhà phát triển ứng dụng, backend của trang. Host tìm thấy ở các vòng sau cũng được tra cứu miễn phí. Kết quả chỉ là đầu mối, không bao giờ là quy kết; dịch vụ không trả lời thì mục đó vẫn để mở. Đăng ký tài khoản, quét công khai và công bố vẫn phải hỏi trước. Chi tiết: [`technique-activation.md`](handbook/technique-activation.md) |

<details>
<summary><b>Có gì mới trong v2.12</b></summary>

## Có gì mới trong v2.12

> **Bản phát hành mà các key trả phí bắt đầu gánh đúng phần việc của mình — và bản báo cáo tự viết ra.** v2.11 giao các bộ phát hiện. v2.12 biến một bản kiểm toán tám phát hiện về các nhà cung cấp trả phí thành hành vi thật (mọi nhánh tính phí đều có cổng, mua **một lần cho mỗi vụ việc** thay vì mỗi host), thêm **Netlas** làm chỉ mục độc lập, biến PDF/DOCX biên tập thành một **bản ghép tất định** từ thư mục vụ việc, và khép lại khoảng trống trung thực cuối cùng trong tài liệu ANY.RUN: đường kích nổ có tồn tại, và nó được gác bằng năm cổng.

| Hạng mục | Có gì mới | Chi tiết |
|----------|-----------|---------|
| **Vòng auto-pivot đa kiểu** | Mọi kiểu selector đều là nút frontier; `/cti` mặc định tự duyệt chi tiêu metered (`--review` khôi phục lần duyệt gắn digest theo từng vòng) | Nút có kiểu (`selector_types` + `rungs.json` owner/kit/neighbour) → `case_state.propose` → pha Plan bắt buộc (`PLAN_TOOLS`, chỉ đọc) → pivot free/urlscan tự chạy khi ≤ **N=25** hit, còn lại `proposal.json` gác bởi `audit.gate` — tự duyệt ở chế độ AUTO (`approved_by: auto` trong `proposal.json` + sổ ghi; `engage_account` · `webamon_scan` · `misp_publish` · `misp_push` không bao giờ), hoặc `harness approve` · `case_approve` · TTY khi dùng `--review`. Op dispatcher `propose` + `corpus-search` (công cụ `corpus_search`). Assessment thêm `kit_siblings` / `neighbours` / `mentions` — thu thập, không quy thuộc. Ray: thu thập ≠ quy thuộc |
| **Pivot MO-neighbour** | Đảo ngược một origin không qua CDN ra các đồng cư dân — và chỉ gieo seed khi có khóa nối registrant | `wp_mo_neighbours.discover` đảo ngược IP origin không qua CDN của estate (kể cả origin MX) qua **Netlas · Validin · urlscan**, xác minh WHOIS từng apex ứng viên, rồi phân loại `same_registrant` (chỉ khóa nối e-mail/điện thoại registrant hiện tại — bản ghi proxy **không** đóng góp số điện thoại) / `same_mo` (chính sách từ dữ liệu tham chiếu) / `unrelated` / `unverifiable`. **Chỉ `same_registrant` mới gieo vào frontier**; các persona cùng-MO hiển thị thành bảng *Related personas* bậc 10 trong báo cáo (`--mask-personas` để gộp). Cổng chống bulk-hosting kích hoạt *trước* mọi khoản chi; khóa theo origin + cache trên đĩa + sổ WhoisXML theo lượt chạy giữ vững qua các tiến trình con của collector, nên một origin chỉ mua một lần mỗi vụ việc. Thanh chắn RULE 5 nguyên vẹn: chỉ ingest KB dạng fact, không bao giờ là edge, không bao giờ là `operator_lead` |
| **Các kỷ WHOIS · vòng đời urlscan Pro** | Dòng thời gian nay biết ai từng giữ tên miền *trước* nhà vận hành này | Lịch sử WHOIS là `--whois-history purchase` tường minh, giới hạn ở seed và thành viên cụm (đường render không bao giờ mua); báo cáo house hiển thị bảng **Registrant eras** (gộp các lần đổi trong cùng ngày, phân loại placeholder của registrar) và lấy mốc bắt đầu kỷ hiện tại làm ngưỡng cắt cho ảnh chụp lưu trữ. urlscan **Pro** cung cấp chỉ mục vòng đời hostname — các kỷ A/NS, lần đầu xuất hiện trong CT và zonefile, cắt trái khi duyệt bị chặn — nuôi phần xem theo thời gian; hàng verdict chỉ xuất hiện khi có tín hiệu, và API key chỉ gửi tới urlscan.io |
| **Quyền hạn gói được đo, không giả định** | Key đo ra *free* sẽ bỏ qua các lệnh gọi sẽ trả 403 | `wp_capabilities.discover_plans` thăm dò **endpoint tài khoản miễn phí** của từng nhà cung cấp (hạn mức urlscan, gói Netlas, mức dùng SecurityTrails/DNSLytics, IntelX `/authenticate/info`, Validin `/api/paths`) một lần mỗi vụ việc vào `cases/<id>/capability_plans.json`; `enrich_live` đọc kho này và chỉ chặn **khi có kết luận `free` rõ ràng** — chưa rõ thì giữ lệnh gọi hữu ích làm chính bước thăm dò. Censys search tự ghi verdict của mình. Thăm dò thất bại được báo trong lượt này và không bao giờ bị đóng băng, nên tiến trình kế tiếp đo lại |
| **Netlas + phần dây nối nhà cung cấp còn lại** | Mọi key đã đăng ký nay đều có một pivot đứng sau | [`wp_netlas.py`](intel_engine/WebPivot/tools/wp_netlas.py) — client Bearer trên các bộ sưu tập `domains` · `responses` · `whois_domains` · `whois_ip` · `certs` (search, count, facet, reverse-IP, plan), trình dựng truy vấn không cần key + liên kết web-UI, có sổ ghi, UA an toàn với Cloudflare; `intel.py netlas ip\|ns\|spf\|domain\|san\|title\|plan\|raw`. Đo thực tế: `domains a:<origin>` trả về **32 apex** trên một estate 32 tên miền (15 thành viên + các site anh em cùng-MO dưới persona khác). Đi kèm: **SecurityTrails** các kỷ lịch sử DNS + reverse-WHOIS qua DSL (đối chiếu với WhoisXML), **DNSLytics** reverse-IP dưới key riêng định tuyến theo đồng cư, **GrayHatWarfare** lead phơi nhiễm + mục báo cáo, **Shodan** tìm theo cert/JARM, **Censys** tìm cert một lần mỗi vụ việc với cổng chống fan-out cert dùng chung, **IntelX** tự kích hoạt trong `pipeline open` (loop: chỉ `--full`; loại hộp thư vai trò), và **Validin** nối gốc (tra cứu domain, uy tín, host theo cert và favicon). Frontier xếp ứng viên liên kết chủ sở hữu trên lookalike |
| **Báo cáo house, ghép tất định** | PDF/DOCX biên tập không còn cần một mô hình để viết | `intel.py house-report <CASE-ID>` ghép tài liệu IntelReport từ thư mục vụ việc: mục I–XI, cả hai thang tin cậy + **biểu đồ phân tán ICD-203 × Admiralty**, đồ thị quan hệ + **bản đồ quan hệ thực thể**, chuỗi suy luận quy thuộc, xem theo thời gian + **bản đồ nhiệt đăng ký** + **ma trận domain × chỉ báo dùng chung** (tuân theo kiểm soát dương tính giả §2.5 và mang các khóa nối WHOIS), một **ảnh chụp trang đích** cho mỗi host trong estate (egress qua proxy có cổng; trang không render được sẽ lùi về ảnh **web-scan** công khai mới nhất, rồi ảnh **web-archive** — có chú thích, ghi ngày theo kho lưu trữ, và gắn nhãn *trang của chủ trước* khi nó có trước lần đăng ký hiện tại), **hồ sơ** từng tên miền, bảng thuật ngữ, Phụ lục **A–E**. Tẩy tên công cụ/nhà cung cấp/đường dẫn theo Rule 12; bên thứ ba được che qua một cổng duy nhất ([`scripts/cti_third_party_mask.py`](scripts/cti_third_party_mask.py)). Một nguồn hình duy nhất ([`scripts/cti_report_figures.py`](scripts/cti_report_figures.py)) nuôi cả DOCX dashboard và PDF house, nên hai sản phẩm không thể mâu thuẫn. `--no-screenshots` hoàn toàn offline; `--no-archive-fallback` cấm ảnh thay thế |
| **ANY.RUN: cổng là thật, và tài liệu nay nói đúng** | Kích nổ có tồn tại — sau năm cổng, mỗi cổng đều là mã | SKILL.md, các callout trong README, `.env.example` và sổ đăng ký key từng khẳng định "không có đường nộp mẫu". Điều đó sai kể từ khi lớp có cổng ra đời. `anyrun_submit` được gác bởi: xác nhận theo từng lần nộp (gọi `confirm=false` để nhận **bản tóm tắt** trước — ngoại lệ `approval_briefing` theo dữ liệu trong `tool_policy.json` nay cho bước đó đi qua cổng phê duyệt MCP, và fail-closed về gác toàn phần nếu tệp không đọc được); **riêng tư theo mặc định**, `public` bị từ chối trừ khi `ANYRUN_ALLOW_PUBLIC=1` cấp ủy quyền *thường trực*, và khi đó chỉ là một lần hạ cấp tường minh, có ghi lại; **kiểm tra gói fail-closed** (hạn mức riêng tư `/user` — bằng 0 là từ chối và không lời cam kết nào vượt qua được — nếu không thì một task riêng tư trước đó, nếu không thì `--i-have-a-paid-plan`); **đọc lại quyền riêng tư sau khi nộp theo kiểu thăm dò** để rút và gắn cờ task vẫn rơi vào public (`verify-privacy <uuid>` hoàn tất kiểm tra nếu task sống lâu hơn thời gian chờ); và cổng từ chối của harness trừ khi `HARNESS_ALLOW_SUBMIT=1`. 103 kiểm tra có stub trong `test_intelx_anyrun` §7b–7c; `test_tool_gate` §2 ghim briefing-được-phép / confirm-bị-chặn / fail-closed |
| **Vệ sinh repo** | Cây mã tự kiểm tra key bị dán nhầm | `audit.sh` §5b grep mọi tệp được theo dõi để tìm hình dạng key của nhà cung cấp và các dòng `KEY=value` — đã chứng minh kích hoạt với giá trị cài sẵn và sạch trên cây, nên key chỉ có thể sống trong `.env`. [AGENTS.md](AGENTS.md) viết lại thành *Repository Guidelines* dùng chung cho mọi agent. Sổ alias key được đối soát với mọi lệnh tra `_secret()` của công cụ và khóa lại (`tests/test_key_alias_registry.py`); SecurityTrails / DNSLytics / CertSpotter được đăng ký để banner năng lực không còn im lặng về những key nó đang dùng. Ba sơ đồ quy trình render lại từ nguồn hiện tại — 79 `@tool`, 9 lệnh, Netlas, ANY.RUN có cổng |
| **Mọi lệnh được ghi đều là thật** | 26 lệnh trong SKILL.md trước đây không có mã phía sau giờ phân giải về một công cụ — hoặc nói rõ chúng là gì | 18 CLI keyless-first mới dưới [`scripts/osint/`](scripts/osint/) (`hash_id` — MD5 vs NTLM *trước khi* bạn nộp, `vuln_check`, `username_enum`, `phone_osint`, `github_osint`, `reputation_check`, `msft_recon`, `cn_recon`, `traffic_rank`, `sharelink_resolve`, `dork_builder`, `exposure_score`, `signature_scan`, `kb_crossref`, `case_drift`, `deep_profile`, `wifi_ssid` …) cộng 8 shim `scripts/webpivot/` sẵn có (`cert_pivot`, `email_hygiene`, `wayback_fetch/harvest`, `rank_relations`, `sensitive_paths`, `pivot_suggest`, `crypto_balance`) được đăng ký thành `@tool` và op `intel.py`; mọi hàng lệnh trong SKILL.md giờ nêu CLI **T2** và công cụ **T1** của nó, hoặc được gắn nhãn `[model]` / `[unimplemented]`. **79 `@tool`**, và allowlist SDK bị khóa vào tập đã decorate (`test_tool_registry.py`). Phân cụm thực thi **quy tắc hai-artifact**: mỗi cụm mang `corroboration`, và một artifact dùng chung bị gắn cờ `LEAD ONLY`, không bao giờ thành estate đã quy thuộc. Các bài kiểm thử riêng của engine được vendor giờ chạy trong `audit.sh` §9–10 và CI — trước đây chúng không chạy ở đâu cả |
| **ChongLuaDao trong pipeline · subdomain · một trần timeout** | Feed first-party chấm điểm mọi host, subdomain sống tham gia vụ việc, và không lệnh gọi nào treo lượt chạy | `wp_cld.py` chạy trên mỗi host đã thu thập bên trong `enrich_live` — verdict denylist + phân tích IoC hạ cánh thành **fact uy tín** (không bao giờ là cạnh cụm) và WHOIS CLD là **nguồn chính cho tên `.vn`**. `subdomain_enum` hợp nhất subfinder (tự lấy key từ `.env`), amass, assetfinder và findomain, xác minh DNS các tên vào `cases/<id>/subenum/<apex>.json`, và frontier xếp hàng những tên **sống** cho vòng kế (plumbing của hoster là fact, không phải seed). Một trần duy nhất cho mỗi lệnh gọi — `CTI_CALL_TIMEOUT`, mặc định **18000 s** từ `WebPivot/references/timeouts.json` (env → `.env` → references) — sàn mọi fetch, lệnh gọi vendor, collector và subprocess renderer, nhưng trong một phase của harness không lệnh gọi nào vượt quá hạn của phase (`HARNESS_PHASE_TIMEOUT`, mặc định 18000 s, trừ 120 s): lệnh gọi quá hạn bị kill cả nhóm tiến trình và công cụ trả về lỗi; phase hết thời gian được ingest và đánh dấu `partial`, không phải vòng thất bại. Probe DNS/TLS thô giữ biên fail-fast của chúng, và MCP server đang chạy giữ giá trị của nó cho đến khi restart |
| **Apex có thể đăng ký · IP landlord · binder kit** | Frontier và KB thống nhất apex là gì và IP nào là landlord | Một **Public Suffix List** được vendor (`public_suffix_list.json`, `wp_psl_update.py`) điều khiển một reducer `_registrable()`, nên `shop.id.vn` và `panel.co.uk` gập về đúng apex ở mọi nơi — frontier, ingest, report, Blueprint. `shared_hosting_max_cohosts` (12) là **một** con số đánh dấu IP là hosting chia sẻ/hàng loạt: các cạnh `hosted_on` của nó trở thành fact, phân vùng cụm bỏ qua chúng, và co-tenant bị giữ lại làm lead. Độ sâu mở rộng được neo: host liên kết chủ sở hữu với một *hop trước* là `related_hosts`, không bao giờ là member. Liên kết mạng xã hội cào được phân giải về **tài khoản** — đường dẫn dành riêng theo mạng, router segment thứ hai và tài khoản credit thư viện/vendor là dữ liệu tham chiếu, và apex nền tảng trần (`t.me`, `facebook.com`) không bao giờ là handle |
| **Blueprint gập xuống mức apex** | Estate hàng trăm host không còn âm thầm làm rơi tab kiến trúc của báo cáo HTML | Kiểu architecture của Archify vẽ ≤ 12 node · 18 cạnh, nên [`cti_archify.py`](scripts/cti_archify.py) giờ **gom host dưới apex có thể đăng ký** (`Estate · N hosts`), gập đuôi dài thành `+N more apexes`, xếp các apex mang finding lên trước và đặt hub nhà vận hành giữa hàng với nan hoa phía trên và dưới. `CTI_ARCHIFY=1` (tự động: đồ thị đầy đủ nếu vừa, không thì gập) · `force` (lưới 25 node rộng nhất) · `0`; `--plan` in cả hai kết quả offline, và mọi xuất HTML giờ xác nhận chế độ Blueprint trước (Bước C — `--yolo` giữ Auto). Được khóa bởi `tests/test_archify_blueprint.py` |
| **`/cti` trên mọi tác nhân lập trình** | Một bước đăng ký gắn các lệnh vào mọi tác nhân trên máy, không chỉ Claude Code | [`scripts/register_agents.py`](scripts/register_agents.py) (được `register.sh` gọi) đăng ký 9 lệnh với **omp · pi · OpenCode · Gemini CLI · Qwen Code · Factory droid · Windsurf** và cài `/cti` thành skill dùng chung `~/.agents/skills/cti` cho **Cursor · Copilot CLI** (`/cti`), **Codex** (`$cti` — Codex đã bỏ custom prompt từ bản 0.117, nên tệp cũ `codex/cti-expert.md` đã bị gỡ) và **ứng dụng ChatGPT desktop** (`@cti`). Mỗi tệp là một stub trỏ về bản clone này, nên một lần `git pull` cập nhật mọi tác nhân cùng lúc. Cài đặt và `--uninstall` chỉ đụng tới những gì chính nó đã ghi — stub có đánh dấu, và các symlink trong `~/.claude` trỏ vào repo này — không bao giờ đụng tới lệnh hay skill cùng tên của bạn. Khóa bằng `tests/test_register_agents.py` |
| **Sơ đồ Mermaid không cần trình duyệt** | mermaid-cli + Puppeteer + Chrome headless được thay bằng một module ~700 KB | `render_mermaid.py` của IntelGraph nay dàn trang mọi sơ đồ Mermaid bằng [Pele](https://github.com/obsidianmd/pele) (MIT) trên Node 20+ hoặc Bun — nhãn là `<text>` SVG thật, không `<foreignObject>`, khoảng 3–70 ms mỗi sơ đồ. Bản phát hành npm được ghim trong `IntelGraph/references/pele.json`, kiểm sha512 và tải vào `IntelGraph/vendor/pele/` (gitignored, lưu thành `pele.mjs` để mọi bản Node 20 nạp như ESM) bởi trình cài đặt (cài mặc định, không còn sau `--all`) hoặc ở lần render đầu tiên. Các biến CSS của Pele được phân giải thành theme house (`theme.PELE_VARS`) nên SVG hiển thị giống nhau trong librsvg, cairosvg, pandoc và Word; PNG + PDF vector do `rsvg-convert` (librsvg, nay được cài mặc định) → Chrome/Edge headless → cairosvg tạo ra. Thứ tự này giữ các biểu tượng loại node (🌐 💬 📧): cairosvg vẽ một nhãn bằng một phông duy nhất và bỏ mọi glyph phông đó thiếu, nên nó là phương án cuối và có cảnh báo. `references/diagram.css` và các shim cờ mmdc đã bị gỡ, `render_mermaid.py` bỏ `--theme` / `--css` / `--no-css` / `--puppeteer-config` |

</details>

<details>
<summary><b>Có gì mới trong v2.11</b></summary>

## Có gì mới trong v2.11

> **Lô tiếp nối eCrime 2026 — lập kế hoạch trước, rồi hiện thực.** Bốn pha bị hoãn từ đợt nghiên cứu v2.10 nay đã giao dưới dạng các module không cần key, chạy offline, có kiểm thử (được lập kế hoạch trong `plans/260826-1935-ecrime-2026-followup-analyzers/`, hiện thực qua `/ak:cook`). Cam kết không đổi: test zero-dep trong `audit.sh`, an toàn quy thuộc (RULE 5). Ánh xạ đầy đủ: [docs/ecrime-research-integration.md](docs/ecrime-research-integration.md) §6.

| Hạng mục | Có gì mới | Chi tiết |
|----------|-----------|----------|
| **Chấm điểm phạm vi quyền APK** | Năng lực gian lận trên-thiết-bị suy ra từ manifest | [`scripts/apk_permission_scope.py`](scripts/apk_permission_scope.py) chấm điểm các **tổ hợp** quyền nguy hiểm (accessibility+overlay+SMS = chân dung trojan ngân hàng) — tín hiệu nằm ở tổ hợp, không phải một quyền đơn lẻ, nên app ngân hàng/AV không bị gắn cờ mù quáng; kết quả là **năng lực, không phải tội trạng**. Xử lý cả manifest văn bản lẫn AXML nhị phân (string pool UTF-8 **và** UTF-16; giải mã ra 0 quyền sẽ hạ cấp thành ghi chú, không bao giờ báo "sạch" sai). Mở rộng BinaryPivot. Dựa trên *"The 'Allow' Reflex"* (Kandagadla Srinivasamurthy, Dupuis — UW). Xem [`techniques/apk-permission-scope.md`](techniques/apk-permission-scope.md) |
| **Quy thuộc theo kit/mẫu** | Nối cùng một kit qua các host luân phiên | [`scripts/kit_template_fingerprint.py`](scripts/kit_template_fingerprint.py) lấy vân tay cấu trúc DOM + tập tên trường của biểu mẫu thu hoạch + khung tài sản rồi phân hạng độ tương đồng — nhưng một mẫu **thương phẩm** (WordPress/Wix/Shopify) trùng khớp bị xếp là *nhiễu*, không phải liên kết cùng nhà vận hành (bẫy §2.5), và không hạng nào tự động hợp nhất. Dựa trên bài *quy thuộc theo cấu trúc cây* của Vicomtech. Xem [`techniques/kit-template-attribution.md`](techniques/kit-template-attribution.md) |
| **Xác nhận cấp renderer** | Xác nhận động cho phán quyết tĩnh ClickFix/khả kiến | [`scripts/render_confirm.py`](scripts/render_confirm.py) đưa **các lần ghi clipboard lúc chạy** và **phần tử ẩn theo computed-style** mà renderer bắt được trở lại các bộ phát hiện sẵn có (qua các mối nối cộng thêm mới) rồi dung hòa tĩnh với động — nâng một payload do JS ráp mà bản tĩnh bỏ sót, hoặc cân nhắc một HIGH chỉ-tĩnh. Renderer (Camofox) là tùy chọn và **hạ cấp thành ghi chú**. Dựa trên *PasteJacked* + *Visibility-Aware HTML*. Xem [`techniques/renderer-confirmation.md`](techniques/renderer-confirmation.md) |
| **Đặc trưng động PhishTrace** | Mô tả trang từ dấu vết lúc chạy | [`scripts/phishtrace_features.py`](scripts/phishtrace_features.py) biến một dấu vết lúc chạy (request, chuyển hướng, form POST, cloaking) thành phán quyết + **IOC điểm rò rỉ** — nơi một dấu vết mỏng/cloaked trên trang đã bị gắn cờ được đọc là **cloaked, không bao giờ benign**, và host rò rỉ là manh mối xoay chứ không phải quy thuộc. Dựa trên *"PhishTrace"* (Islam, Mannan). Xem [`techniques/phishtrace-dynamic-features.md`](techniques/phishtrace-dynamic-features.md) |
| **Lớp phủ mô hình hóa đối thủ AAM** | Dự đoán nước đi kế, không chỉ quy thuộc quá khứ | [`handbook/aam-actor-modeling.md`](handbook/aam-actor-modeling.md) thêm một lớp phủ tùy chọn cho `/threat-model` (các mặt OODA + Mirror/Twin/Opposite/Lever) song song với ACH. Dựa trên khóa huấn luyện *"Modeling Adversaries Through Chaos"* của ISECOM. Chỉ tài liệu |
| **Đã kiểm thử & gác cổng** | Thêm bốn bộ test zero-dep trong `audit.sh` | `test_apk_permission_scope` (tổ hợp vs đơn lẻ + đối chứng lành tính + hạ cấp AXML 0-quyền), `test_kit_template_fingerprint` (bẫy thương phẩm RULE 5 + không bao giờ tự hợp nhất), `test_render_confirm` (nâng cấp + mối nối cộng thêm + hạ cấp khi không renderer), `test_phishtrace_features` (cloaked không-benign) |

</details>

<details>
<summary><b>Có gì mới trong v2.10</b></summary>

## Có gì mới trong v2.10

> **Đây là bản phát hành biến nghiên cứu APWG eCrime 2026 thành các bộ phát hiện chạy được, có kiểm thử.** Ba bộ phân tích không cần key, chạy offline, kiểm thử tất định hạ cánh ở ranh giới Enrich→Assess, mỗi cái ứng với một bài báo eCrime 2026 có tên — bịt hai lỗ hổng đã được kiểm toán: phân loại mối đe dọa theo nội dung trang, và một phán quyết rõ ràng "đăng ký-độc-hại vs bị-xâm-nhập". Ánh xạ đầy đủ + kiểm toán repo: [docs/ecrime-research-integration.md](docs/ecrime-research-integration.md).

| Hạng mục | Có gì mới | Chi tiết |
|----------|-----------|----------|
| **Chân dung sống sót của tên miền lừa đảo** | Chiến lược đăng ký/DNS → đăng ký-độc-hại vs **bị-xâm-nhập**, kèm khả năng chống gỡ bỏ | [`scripts/phish_domain_survival.py`](scripts/phish_domain_survival.py) biến WHOIS/DNS đã thu thập thành một phán quyết hai-trục, hoàn toàn kiểm toán được (mỗi tín hiệu mang trọng số + lý do; danh sách seed chỉnh được qua `--refs`). Việc phân định bị-xâm-nhập/độc-hại là chuyện an toàn quy thuộc: một tên miền lâu đời tại nhà đăng ký uy tín phục vụ nội dung hợp pháp không liên quan là **nạn nhân**, không bao giờ bị nêu tên như nhà vận hành (RULE 5). Dựa trên *"Built to Last?"* (Lim và cộng sự, eCrime 2026). Xem [`techniques/phishing-domain-survival.md`](techniques/phishing-domain-survival.md) |
| **Phát hiện ClickFix / PasteJacking** | Mồi cướp clipboard + giải mã `-EncodedCommand` → IOC C2 | [`scripts/clickfix_detect.py`](scripts/clickfix_detect.py) chấm điểm ba họ đồng-xuất-hiện (ghi clipboard · mồi social · payload lệnh hệ điều hành) nên một nút "sao chép" mã giảm giá hay chữ *powershell* trong văn bản không bao giờ đọc thành HIGH; nó giải mã base64 UTF-16LE của `-enc` PowerShell để lộ URL C2 ẩn, và ánh xạ sang ATT&CK T1204.004/T1059. Dựa trên *"PasteJacked"* (Nabeel, Melicher, Starov — Palo Alto, eCrime 2026). Xem [`techniques/clickfix-clipboard-hijack.md`](techniques/clickfix-clipboard-hijack.md) |
| **Phân tích HTML nhận-biết-khả-kiến** | Lộ ra biểu mẫu thông tin đăng nhập ẩn / liên kết khác-nguồn / văn bản thương hiệu ngoài màn hình | [`scripts/html_visibility_analysis.py`](scripts/html_visibility_analysis.py) bắt được kiểu ẩn inline + theo class mà một parser ngây thơ bỏ sót, xếp hạng theo ý đồ che giấu + nguồn gốc (biểu mẫu thông tin đăng nhập ẩn trỏ khác nguồn là HIGH; một trường CSRF `type=hidden` lành tính thì **không** bị gắn cờ). Là xấp xỉ tĩnh, với đường renderer (Camofox, qua `render_confirm.py`) là hướng nâng cấp. Dựa trên *"Visibility-Aware HTML Analysis through Renderer-Level Extraction"* (Betts và cộng sự, Auckland, eCrime 2026). Xem [`techniques/visibility-aware-html.md`](techniques/visibility-aware-html.md) |
| **Đã kiểm thử & gác cổng** | Ba bộ test zero-dep nối vào `audit.sh` | `tests/test_phish_domain_survival.py`, `tests/test_clickfix_detect.py`, `tests/test_html_visibility_analysis.py` — với các chốt chặn dương-tính-giả tường minh (sao chép mã giảm giá, nhắc trong văn bản, trường CSRF) và phân định bị-xâm-nhập/độc-hại RULE 5 — chạy trong [`scripts/audit.sh`](scripts/audit.sh) §6 |

</details>

<details>
<summary><b>Có gì mới trong v2.9</b></summary>

## Có gì mới trong v2.9

> **Đây là bản phát hành mà "cài nó" và "cài mọi thứ" trở thành cùng một lệnh — và vòng lặp auto-pivot ngừng bỏ sót chỉ dấu trên sàn.** v2.8 dời các thanh chắn an toàn tới đúng nơi harness thực sự chạy. v2.9 sửa tầng *bên dưới* bộ thu thập: trình cài đặt đóng gói sẵn giờ cấp phát toàn bộ ngăn xếp hai lớp, không chỉ bộ thu thập nhẹ — và bốn ngõ cụt auto-pivot cuối cùng, nơi một chỉ dấu đã thu thập được gõ ra nhưng chưa từng bị truy đuổi, đã được hàn kín.

| Hạng mục | Có gì mới | Chi tiết |
|----------|-----------|----------|
| **Trình cài đặt cấp phát tầng chuyên sâu** | "Cài một lần" giờ cài cả pipeline, không chỉ bộ thu thập | Cả `scripts/install.{sh,ps1}` đều **chỉ** cài `scripts/requirements.txt` (bộ thu thập nhẹ) và không bao giờ cài `requirements.txt` ở **gốc** — nên pipeline Agent-SDK của IntelHarness (`claude-agent-sdk`, `pydantic`, `rich`), MCP server có kiểu, và đường kết xuất `graphviz` của IntelGraph đều được khai báo, được import, rồi **âm thầm vắng mặt** trên một máy mới. Trình cài đặt giờ chạy manifest gốc vô điều kiện (nhỏ, thuần Python), nên `/harness`, bề mặt MCP, và kết xuất sơ đồ liên kết hoạt động ngay khi cài xong |
| **`--all` = mọi thứ, kể cả các engine kết xuất nặng** | Các engine mà pandoc/IntelGraph gọi ra ngoài giờ cài được | `dot` (binary Graphviz — sơ đồ liên kết của IntelGraph) và `gh` (GitHub CLI mà toàn bộ luồng `/github-osint` gọi tới) giờ cài được trên **mọi** nền tảng — trước đây `gh` chỉ có trên Windows. Engine trình duyệt (**Camofox**: kết xuất sau-JS, bằng chứng ảnh chụp màn hình, tự động hóa Engage) được cài mặc định. `--all` thêm hai thứ nặng — **mermaid-cli** (`mmdc`, sơ đồ luồng/kill-chain) và **xelatex** (PDF của IntelReport) — đặt sau cờ vì mỗi thứ nặng hàng trăm MB và DOCX/HTML thì không cần đến cái nào |
| **Auto-pivot: những ngõ cụt cuối cùng đã được hàn kín** | Một chỉ dấu đã gõ ra mà không bao giờ sinh ra pivot là một lỗ hổng câm trong bản đồ nhện | Bốn sửa lỗi trong [`scripts/pivot_orchestrator.py`](scripts/pivot_orchestrator.py): (1) **ví altcoin** — TRON/LTC/XMR được `pivot_extract` cào ra và có thể truy vết bằng `crypto_balance.py`, nhưng trước đây chỉ BTC/ETH được gõ kiểu; cả ba giờ đều được phân loại, quay lại biên giới (frontier), và chạy dòng tiền on-chain. (2) **mật khẩu breach** không còn seed sai — một mật khẩu khôi phục được trước đây lọt qua regex username và bị liệt kê trên hơn 3000 nền tảng; nó giờ bị loại khỏi kết quả breach. (3) hạ tầng (domain/IP) của **`/email-deep`** và (4) link chia sẻ của **`/gdoc`** giờ mang theo mục nhập trong ma trận cạnh (edge-matrix), nên cả hai đều đưa phát hiện quay lại vòng lặp thay vì dừng ở một lá cây. Tên công ty có quy tắc gắn nhãn `type:"org"` đã được ghi lại — `classify()` không thể phân biệt một tổ chức với một cá nhân |
| **46 → 52 công cụ MCP** | Bề mặt tình báo có kiểu đã lớn hơn; changelog giờ mới ghi lại điều đó | `intel_engine/harness/tools.py` đăng ký **52** `@tool` (24 collect + 28 analyze) — nhiều hơn 6 so với con số ở v2.8, được thêm cùng lần đồng bộ engine nhưng chưa từng được ghi lại. Không có bước cài đặt mới nào; chúng lộ diện qua cùng một MCP server `intel` |
| **Số lệnh đã được sửa lại cho đúng** | Cái badge đã định giá thấp bộ công cụ | §3 giờ mang **120+** lệnh (đo đạc thực tế: 145 dòng, ~123 lệnh gốc duy nhất) — cái badge "75+" đã có từ trước ba bản phát hành bổ sung |

</details>

<details>
<summary><b>Có gì mới trong v2.8</b></summary>

## Có gì mới trong v2.8

> **Đây là bản phát hành mà engine bắt kịp thượng nguồn, và các thanh chắn an toàn được dời tới nơi harness thực sự nhìn thấy.** v2.7 hạ cánh pipeline chiều sâu. v2.8 kéo engine được vendor **tiến khoảng 30 commit** — **24 → 46 công cụ MCP**, một skill tương tác mới, và một vòng lặp vụ việc chạy tới hội tụ — rồi sửa chính tầng bên dưới nó: hai thuộc tính an toàn vốn được thực thi ở thời điểm mà Claude Code không bao giờ chạm tới. Cả hai giờ đều kích hoạt đúng nơi công việc thực sự diễn ra.

| Hạng mục | Có gì mới | Chi tiết |
|----------|-----------|----------|
| **Đồng bộ engine — 24 → 46 công cụ MCP** | Một phép hợp nhất ba chiều, không phải một bản sao — và chính sự khác biệt đó là toàn bộ câu chuyện | `intel_engine/` được vendor đã tụt lại ~30 commit. Thay vì tin vào một danh sách bản vá cục bộ nhớ trong đầu, mọi tệp được vendor đều được phân loại bằng **định danh blob đối chiếu toàn bộ lịch sử thượng nguồn**: 114 bản sao thuần, **15 tệp đã được vá có chủ đích**, **6 tệp chỉ có ở cti-expert**. Một lệnh `rsync` thẳng tay sẽ âm thầm hoàn tác ba hành vi thật — độ sâu `.env` bổ sung của `wp_common` (cti-expert lồng sâu hơn một cấp, nên phiên bản thượng nguồn khiến **mọi khóa API phân giải thành rỗng**, và một lượt chạy không khóa sẽ báo *"không có domain anh em"* như một sự thật về đối tượng), mặc định bật reverse-WHOIS của `pivot_extract`, và việc dùng chung một nguồn `collect_core` — đồng thời xóa mất `email_permute` và biến ba shim RULE 4 trở lại thành bản sao. **48 → 69** op CLI, tất cả đều phân giải được |
| **Engage — bề mặt xác thực** | Tìm ra chỗ đăng nhập; rồi, chỉ khi có xác nhận rõ ràng, **vào bên trong** | Việc phát hiện là thụ động và miễn phí: định vị biểu mẫu đăng nhập, trường mật khẩu và trang đăng ký, rồi phân loại theo **TRƯỜNG DỮ LIỆU** chứ không theo nhãn — một ô xác nhận mật khẩu nghĩa là *đăng ký*, một mã mời là **điểm xoay, không phải OTP**. Xa hơn thế, `engage_account` tạo tài khoản bằng **danh tính tổng hợp** và đọc khu vực thành viên mà trang công khai che đi (bảng điều khiển, luồng nạp/rút, cây giới thiệu, kênh hỗ trợ). Nó từ chối danh tính không tổng hợp, và từ chối đi thẳng ra mạng. Khi bạn đã xác nhận, nó tự vượt CAPTCHA đơn giản, dùng e-mail tạm hoặc số điện thoại công khai khi cần mã, và hỏi bạn nếu không được. Việc tạo tài khoản là hướng ra ngoài, có thể quy trách nhiệm và không thể hoàn tác — **được chốt cổng y hệt như nộp mẫu lên sandbox** |
| **Vòng lặp vụ việc** | Phán xét theo **cụm**, không theo vụ việc — và chạy tới hội tụ, không tới một độ sâu tùy tiện | `/clusters` phân hoạch một vụ việc thành các thành phần cùng-một-đối-tượng *trước khi* phán xét bất cứ điều gì, hiển thị **độ phổ biến trên toàn KB** của từng chỉ dấu ràng buộc — nhờ đó một chỉ dấu nối 3 domain ở đây nhưng nằm trên 400 domain toàn KB sẽ lộ ra là nhiễu, không phải mối liên hệ chủ sở hữu. `/frontier` báo cáo các khoảng trống chưa giải quyết: các seed miễn phí đã phát hiện, cộng với **các đầu mối tính phí bị hoãn** đang chờ phê duyệt. `/loop` chạy thu thập → đánh giá cho tới khi vụ việc hội tụ; `/reopen` mở lại một vụ đã hội tụ khi có seed mới; `/scope` suy ra phần tiếp nhận — lớp không-được-chạm, quyền sở hữu nạn nhân, cổng ra mạng — ngay từ đầu thay vì giả định giữa chừng |
| **Sáu tầng thu thập mới** | Mỗi tầng bịt một cách cụ thể mà câu trả lời cũ đã sai | **`/liveness`** — một trang 200 dạng đỗ tạm/mặc định/bị treo/soft-404 **không** phải là còn sống, và 404/403/tường-chặn-bot **không** phải là đã chết; chỉ NXDOMAIN mới báo chết, và mọi tên vẫn còn bị kiểm soát đều được đặt `reuse_watch`. **`/pssl`** — passive SSL chạy chiều **chứng chỉ → IP** trong lịch sử để khôi phục máy chủ gốc nấp sau CDN, kèm rào chắn tỷ lệ nền giữ cho một chứng chỉ CDN dùng chung (915 địa chỉ trong đo đạc thực tế) không lọt vào phép gom cụm. **`/paths`** — *đường dẫn* URL như một chỉ dấu (`path_kit:`) cho kẻ vận hành xoay vòng host và chọn mẫu giao diện bằng thư mục; một đường dẫn phổ thông không sinh ra gì cả. **`/serp`** — Ads Transparency chỉ ra ai đã **trả tiền** (một nhà quảng cáo đã xác minh và bị tính phí), kèm phép dò cloaking có đối chứng phủ định. **`/docmeta`** — `/Info` + XMP của PDF, EXIF kể cả GPS, các chunk PNG. **`/victims`** — suy ra **vector xâm nhập** từ tập nạn nhân |
| **RULE 1 giờ kích hoạt ngay lúc ghi tệp** | Cổng chống rò rỉ đang được thực thi ở thời điểm mà một harness tác tử hiếm khi chạm tới | `leakcheck.sh` chỉ chạy như một git hook trước commit. Claude Code ghi tệp liên tục và commit thưa thớt, nên một chỉ dấu bị rò có thể nằm trong cây làm việc suốt cả phiên — và `git commit --no-verify` bỏ qua cổng này hoàn toàn. [`hooks/leakguard.py`](hooks/leakguard.py) dời phép kiểm tra sang **PreToolUse trên `Write`/`Edit`**, nơi cờ đó không tồn tại. Nó **không cài đặt lại các mẫu nhận dạng** — nó gọi sang `leakcheck.sh`, bởi bản sao thứ hai sẽ trôi lệch và một thanh chắn đã trôi lệch thì luôn báo sạch. Phạm vi hẹp có chủ ý: chỉ từ chối bên trong một bản checkout cti-expert, trên đường dẫn mà git không bỏ qua — nên việc ghi dữ liệu vụ việc vào `intel_engine/cases/`, vốn là việc đúng, không bao giờ bị chặn |
| **Các cổng hướng-ra-ngoài dời lên trên phần code được vendor** | Một cái cổng mà chỉ cần một lần hợp nhất tồi là mất thì không phải là cổng | `submit()` từ chối khi thiếu `confirm=True`; các công cụ Engage từ chối danh tính không tổng hợp. Những cổng đó là thật — và chúng nằm trong `intel_engine/`, tức phần được **vendor**. Đồng bộ lại nó là một phép hợp nhất ba chiều trên ~150 tệp, nơi một hành vi cục bộ có chủ đích bị hoàn tác *âm thầm*; ba lần hoàn tác như vậy đã bị bắt bằng tay ngay trong chính bản phát hành này. [`hooks/actionguard.py`](hooks/actionguard.py) nằm phía trên các công cụ, trong cây mã của chính cti-expert, và kích hoạt theo **tên** công cụ. Nó trả về **hỏi** kèm bản tóm tắt rủi ro, không bao giờ chặn cứng — một thanh chắn mà bạn phải tắt đi mới làm việc được là thanh chắn sẽ bị tắt. Công cụ hai chế độ được chốt theo **cờ**, không theo công cụ: thu thập thông thường im lặng, chỉ `--submit` mới hỏi |
| **Sự cố MCP cũ mèm giờ đã có tên** | Một phiên đang chạy trên bề mặt công cụ cũ bốn tuần mà không có lỗi nào ở đâu cả | Claude Code phân giải danh sách công cụ của một MCP server lúc **kết nối** rồi giữ nguyên suốt phiên. Đã phát hiện một phiên giữ **17** công cụ trong khi engine trên đĩa phục vụ **46** — và không có gì báo hiệu; mô hình chỉ đơn giản là không bao giờ thấy các công cụ mới và tự xoay xở quanh sự vắng mặt đó. [`hooks/sessionguard.py`](hooks/sessionguard.py) báo cáo tầng backend đã phân giải lúc SessionStart và cảnh báo khi số lượng `@tool` **đã thay đổi so với phiên trước**, tức đúng lúc một đăng ký bị cache trở nên cũ |
| **Cài được như một plugin Claude Code** | Skill + lệnh + MCP + hook thành **một** khối | `register.sh` tạo symlink cho skill, các lệnh và MCP server — nhưng nó không cài được **hook**, mà đó lại chính là nơi hai thanh chắn ở trên sinh sống. [`.claude-plugin/plugin.json`](.claude-plugin/plugin.json) gói cả bốn: `/plugin marketplace add <clone>` rồi `/plugin install cti-expert`. Đường dẫn hook dùng dạng exec với `${CLAUDE_PLUGIN_ROOT}`, nên không gì bị gán cứng vào một máy và không đường dẫn nào bị shell phân tích. Cả hai hook PreToolUse đều **hỏng theo hướng mở** — một lỗi hook không bao giờ được phép làm hỏng repo của bạn; `audit.sh` và git hook trước commit vẫn là lưới đỡ |
| **Cổng OPSEC được đáp ứng, không phải nới lỏng** | Thượng nguồn mọc ra một đường nộp mẫu, nên bài kiểm tra phải được thỏa mãn một cách trung thực | API của ANY.RUN phần lớn là API *nộp mẫu*, và engine thượng nguồn đã thêm một đường có chốt cổng tới đó — khiến `tests/test_no_sample_submission.py` thất bại, đúng như thiết kế. Cách sửa không phải là làm yếu khẳng định: dấu `REQUIRES_ANALYST_CONFIRMATION` được đặt ngay trên chính `submit()`, bốn endpoint thuộc vòng đời nộp mẫu được liệt kê **tường minh** (một khóa mới chưa được duyệt vẫn khiến bài kiểm tra đỏ), và bài kiểm tra giờ đòi hỏi cả dấu **lẫn phép từ chối mà dấu đó tuyên bố** — nên dấu không thể thoái hóa thành một chuỗi ký tự thần chú. Đã kiểm chứng bằng cách cấy từng lỗi: gỡ dấu → đỏ; gỡ phép từ chối → đỏ; khôi phục → xanh |
| **Chính quy trình đồng bộ lại mới là thứ làm hỏng repo** | Lời hướng dẫn đã ghi mà thất bại *âm thầm* thì tệ hơn là không có | [STRUCTURE.md](STRUCTURE.md) từng bảo người kế tiếp "chép vào `intel_engine/`, rồi áp lại 5 shim". Điều đó sai, và thất bại của nó không có thông báo lỗi nào: các bộ thu thập vẫn chạy, chỉ là ngừng tìm ra thứ gì. Nay nó ghi lại quy trình đứng vững — phân loại bằng **định danh blob**, hợp nhất ba chiều trên nền có khoảng cách nhỏ nhất, kiểm tra các khối `@tool` trùng lặp mà một nền cũ sinh ra — cộng với cái bẫy tách từ của `zsh` biến một danh sách loại trừ `rsync` không đặt trong dấu nháy thành **không loại trừ gì cả**. **17 cổng kiểm tra** của chính engine được vendor nay cũng đi kèm và được chạy cùng 6 cổng của cti-expert, và `audit.sh` có thêm một phép kiểm tra rằng mọi đường dẫn mà `hooks.json` đăng ký đều còn phân giải được, bởi một script bị đổi tên sẽ vô hiệu hóa hook của nó trong im lặng |

</details>

<details>
<summary><b>Có gì mới trong v2.7</b></summary>

## Có gì mới trong v2.7

> **Đây là bản phát hành mà pipeline chiều sâu chính thức hạ cánh.** v2.6 mài sắc bộ thu thập. v2.7 biến cti-expert thành một **hệ thống hai lớp** — bộ thu thập diện rộng *cộng thêm* một pipeline tình báo khép kín, có cơ sở tri thức bền vững — chạm tới được chỉ bằng một lệnh từ dấu nhắc nguội, và được canh giữ bởi một cổng kiểm tra chính repo theo đúng luật của nó trên mỗi lần push.

| Hạng mục | Có gì mới | Chi tiết |
|----------|-----------|---------|
| **Một skill, hai lớp** | Pipeline chiều sâu giờ **tích hợp sẵn** — không cần dựng backend ngoài | `intel_engine/` đóng gói trọn vẹn pipeline **Collect → Correlate → Assess**: **cơ sở tri thức** bền vững, hồ sơ vụ việc có phiên bản, tương quan liên vụ, đánh giá đã hiệu chuẩn và kết xuất (WebPivot · IntelAnalysis · IntelGraph · IntelReport · BinaryPivot). `/backend` phân giải về **SELF** — không cấu hình, không cần host. Cài phụ thuộc lớp sâu một lần bằng `uv venv && uv pip install -r requirements.txt`. Cây thư mục gom từ **22 thư mục gốc xuống 14**, sau một `SKILL.md` duy nhất. Xem [STRUCTURE.md](STRUCTURE.md) |
| **8 lệnh đã đăng ký** | `/cti` chạy được **từ dấu nhắc nguội, trong mọi dự án** | Trước đây mọi lệnh đều đòi phải nạp skill trước. [`scripts/register.sh`](scripts/register.sh) tạo symlink skill và `commands/*.md` vào `~/.claude/` rồi ghi `.mcp.json` riêng cho từng máy, nên `/cti`, `/cti-recall`, `/cti-case`, `/cti-pivot`, `/cti-cluster`, `/cti-check`, `/cti-report` và `/cti-status` dùng được ngay. **Giờ chỉ cần nhớ một lệnh — `/cti <mục tiêu>`** — nó tự định tuyến theo loại mục tiêu (tên miền · IP · email · username · số điện thoại · ví · hash · APK) và chạy đúng chuỗi. Mọi lệnh còn lại vẫn là lệnh quy ước |
| **`--deep` song song thật sự** | Fan-out sub-agent trên **cả** thu thập *lẫn* đánh giá | `/cti --deep` sinh một sub-agent cho mỗi seed biên giới phát hiện được — đã lọc qua bước recall và kiểm soát dương tính giả trước, **tối đa 6 tiến trình đồng thời, giới hạn 2 bước nhảy**, và `--passive` lan xuống mọi tiến trình con — rồi hội tụ tất cả về một vụ việc. Mới ở bản này: khi hội tụ cho ra **từ 2 cụm trở lên**, pha *Assess* cũng fan-out, mỗi cụm một agent (ACH, độ tin cậy, rủi ro, giới hạn trong cụm đó), còn **phán đoán liên cụm vẫn nằm tập trung** ở orchestrator. Bề rộng chạy song song; tổng hợp thì ở một chỗ |
| **IntelX + ANY.RUN** | Tìm selector rò rỉ/darknet và C2 quan sát từ sandbox — bằng chứng được **phân hạng, không gộp bừa** | `intelx_search` với tới paste site, log infostealer, darknet và WHOIS lịch sử. Điểm mấu chốt: kết quả được **phân hạng** — một lần xuất hiện trong kho dữ liệu rò rỉ hay log infostealer là **bằng chứng phơi nhiễm và dứt khoát không dùng để gom cụm**: hai địa chỉ trong cùng một combolist chung *tập nạn nhân*, chứ không chung operator. Selector quá mơ hồ bị từ chối ngay tại chỗ để một cái tên chung chung không đốt mất một đơn vị truy vấn. `anyrun_lookup` trả lời câu hỏi các mẫu mang chỉ dấu đó thực sự đã *làm gì* — endpoint thật mà một binary đóng gói gọi ra — và ở chế độ **chỉ-đọc: skill này không bao giờ nộp mẫu**, được bảo đảm bởi `tests/test_no_sample_submission.py` |
| **Lưu trữ bằng chứng đã âm thầm không chạy** | Lớp bọc đang loại bỏ **22 cờ**, trong đó có `--archive-missing` | Engine được vendor vào còn dở dang — lớp `wp_*` mô-đun đã có nhưng collector đang chạy vẫn là bản nguyên khối 2.274 dòng trước khi tách, nên bước dò `--help` của harness lọc mất những cờ mà collector không còn công bố. **Vì vậy việc lưu trữ bằng chứng hoàn toàn không chạy.** `collect_core` giờ không loại bỏ cờ nào và bề mặt hỗ trợ tăng **19 → 42**. Cờ bị loại vẫn được hiển thị trong kết quả công cụ một cách có chủ đích: loại bỏ âm thầm chính là kiểu lỗi mà lớp bug này ẩn mình |
| **Câu trả lời không-key vẫn trung thực** | Hạch toán năng lực — thiếu key không bao giờ bị báo thành phát hiện | `wp_capabilities` gọi tên **lớp bằng chứng mà mỗi key thiếu khiến ta đánh mất**, nên một lượt chạy không key mà không thấy site anh em sẽ báo *"chưa truy vấn"* — chứ không phải *"không tồn tại site anh em"*. Đi kèm: **Censys** (trình dựng CenQL không cần key, tra cứu gói miễn phí, bộ canh hạn mức tháng), **khám phá tài sản** (bundle JS, source map, route SPA, tệp well-known), **săn tên miền mạo danh**, vân tay TLS **JARM**, và `search_pivot` đa công cụ tìm kiếm. Mọi denylist, sổ đăng ký nhà cung cấp và bảng hoán vị đã chuyển khỏi mã nguồn thành `references/*.json` mà nhà phân tích chỉnh được |
| **Không còn ngõ cụt** | Sáu loại định danh được phân loại nhưng không có bước pivot nào | Bản đồ mạng nhện nhận diện `document`, `image`, `youtube_channel`, `coordinates`, `vin` và `ipv6` — rồi im lặng dừng lại ở đó. Nay đã nối: **tài liệu** → exiftool + oletools truy tác giả → người/email/tổ chức; **ảnh** → EXIF GPS → tọa độ, với tìm ảnh ngược và nhận diện khuôn mặt xếp hạng **THẤP và bị giữ lại chờ chứng cứ bổ trợ, không bao giờ tự động gộp**; kênh YouTube → liên kết ở mục giới thiệu; **tọa độ và VIN chỉ làm giàu dữ liệu, cố ý không sinh seed mới**, nên chúng không thể bịa ra một quy kết sai; IPv6 → reverse/passive DNS + ASN, phản chiếu IPv4. Được giữ nguyên trạng bởi một bài kiểm thử bất biến: *mọi loại phân loại được đều phải có ít nhất một bước pivot* |
| **Repo tự kiểm tra chính nó** | `audit.sh` + CI + quét rò rỉ trước khi commit | [`scripts/audit.sh`](scripts/audit.sh) là cổng kiểm soát: mọi op `DISPATCH` phải trỏ tới một script có thật, cả năm collector dùng chung phải là một tệp gốc + một shim tái xuất, số lượng `@tool` phải khớp luật đóng góp, các mô-đun biên dịch được, kiểm thử phải xanh. Nó chạy trên **GitHub Actions ở mọi lần push và PR**, chỉ quét những dòng *được thêm* trong PR nên các giá trị ví dụ đã tuyển chọn không bao giờ bị gắn cờ lại. [`scripts/install-hooks.sh`](scripts/install-hooks.sh) gắn bộ quét rò rỉ định danh thành **pre-commit hook**. Năm bộ kiểm thử không phụ thuộc đi kèm — lõi thu thập, phân loại chỉ dấu, sổ dương-tính-giả, không-nộp-mẫu, và kiểm soát nhiễu ứng viên email |
| **Mọi lượt thu thập mở đầu bằng bảng** | Kết quả nhìn được ngay, trước phần diễn giải | Trước đây thu thập chỉ hiện kết quả ở phần văn xuôi cộng với các tệp xuất bền vững; không gì bảo đảm có một bản tóm tắt theo từng tên miền ngay trong hội thoại. Một luật đầu ra mới đặt bảng markdown **lên đầu** ở mọi lượt thu thập — **Phân giải · Pivot hàng đầu · Rủi ro · Cụm · Đã gặp trước đây** — để bạn thấy ngay thành quả thay vì phải đọc dò |
| **Khả chuyển & không lệ thuộc framework** | Không còn ràng buộc framework trợ lý nào trong skill | Khối thông báo giọng nói bắt buộc đã bị gỡ và thư mục tùy biến chuyển từ đường dẫn riêng của framework sang `~/.config/cti-expert/` trung lập (`.env` ở repo/thư mục hiện hành vẫn được ưu tiên). Cũng trong bản này: mục **Nhà tài trợ &amp; Đơn vị hỗ trợ** — Rexxfield · Hudson Rock · ParanoidLab · ANY.RUN · ZETAlytics · IntelX — và các sơ đồ quy trình được dựng lại dưới dạng **SVG**, kèm một sơ đồ tuần tự công cụ-và-skill đầu-cuối hoàn toàn mới |

</details>

<details>
<summary><b>Có gì mới trong v2.6</b></summary>

## Có gì mới trong v2.6

| Hạng mục | Có gì mới | Chi tiết |
|----------|-----------|---------|
| **`/case` chạy không cần giám sát** | Vòng lặp pivot mặc định **`autonomy=auto`**; các lệnh trinh sát mới tự động kích hoạt | Bản đồ mạng nhện giờ **mở rộng đến khi khép kín mà không hỏi phê duyệt** — cổng độ tin cậy, chứ không phải lời nhắc con người, mới là thứ giữ cho việc mở rộng gọn gàng (liên kết khớp chính xác tự động theo đuổi, liên kết yếu được giữ lại, khử trùng lặp + giới hạn độ sâu giữ nguyên). Tóm tắt theo từng độ sâu vẫn được in ra, nên lượt chạy vẫn kiểm toán được. Và các lệnh trinh sát v2.6 đã nằm trong pipeline mà **không cần cờ nào**: `/icp` trên mọi mục tiêu tên miền/URL/tổ chức, `/cn-corp` trên bất kỳ tên công ty hay USCC nào tìm được, `/iban` trên mọi chi tiết thanh toán, `/hash-id` trên mọi hash (trước `/hash`) — và cả ba lệnh dựa trên phát hiện đều nạp kết quả **trở lại vòng lặp như những seed mới**. `/redact` vẫn là **opt-in** (`--redact`): một báo cáo đã che PII là một tang chứng yếu hơn, nên việc tạo ra nó phải là một quyết định có chủ đích. Thu hẹp phạm vi bằng `--checkpoint`, `--no-cn`, `--reach balanced\|focused`, `--depth N` |
| **Trinh sát Trung Quốc / Sinophone** | `/icp` + `/cn-corp` — lớp quy thuộc mà các cơ quan đăng ký phương Tây không chạm tới được | **Giấy phép ICP (工信部备案)** ánh xạ một tên miền sang pháp nhân đã đăng ký tại Trung Quốc, và **số sê-ri giấy phép** pivot đảo ngược sang mọi website anh em thuộc cùng một hồ sơ — một liên kết cùng nhà vận hành mạnh ngang một GA ID dùng chung. Rồi đến chuỗi đăng ký: **GSXT** (dữ liệu gốc) → TianYanCha/QCC/Aiqicha → danh sách đen **信用中国** → chủ sở hữu hưởng lợi (UBO), kèm xác thực USCC và cờ trạng thái bị thu hồi. Bổ sung **Quake (360)** và **ZoomEye** làm các chỉ mục không gian mạng độc lập, một **tầng Baidu** cho `/dork-sweep` (tầng 1–4 gần như không index nội dung Trung Quốc), và **sinh biến thể CJK** — pinyin, Giản thể↔Phồn thể và thân từ tên công ty — thành một trục mới của `/pivot-suggest`. Xem [`techniques/china-recon.md`](techniques/china-recon.md) |
| **Đường thanh toán fiat** | `/iban` — tài khoản ngân hàng trở thành selector, như ví crypto đã từng | Phần lớn nạn nhân chẳng bao giờ động tới crypto — họ chuyển khoản ngân hàng. [`iban_analyze.py`](scripts/iban_analyze.py) chạy kiểm tra **ISO 7064 mod-97** (chứng minh một "số tài khoản ngân hàng" trên trang thanh toán là bịa đặt *mà không cần liên hệ với ai*), phân tách BBAN thành ngân hàng/chi nhánh/số tài khoản, và cảnh báo **lệch quốc gia** — mẫu hình mule kinh điển với người thụ hưởng ở nước ngoài. Tài khoản hợp lệ được xuất thành IOC `financial/iban`; tài khoản không hợp lệ được ghi nhận là phát hiện hành vi. Bao phủ cả **các đường thanh toán ngoài IBAN của VN/ĐNÁ**: VietQR/NAPAS BIN, BIN thẻ, ví điện tử, BIC. Xem [`techniques/fiat-payment-osint.md`](techniques/fiat-payment-osint.md) |
| **Báo cáo chia sẻ được** | `/redact` — che PII có thể đảo ngược | [`redact.py`](scripts/redact.py) thay PII bằng **placeholder đánh số ổn định** (`[EMAIL_1]` luôn là cùng một địa chỉ trên toàn bộ vụ việc) và ghi ra một **bản đồ JSON đảo ngược được**, nhờ đó báo cáo có thể rời khỏi tổ chức mà vẫn khôi phục được để làm bằng chứng. Xử lý `.md`/`.json`/`.csv`; round-trip chính xác từng byte. Hạ tầng *không* bị che theo mặc định — trong một báo cáo CTI, tên miền của đối tượng chính là nội dung phân tích, không phải PII ngẫu nhiên |
| **Chặt chẽ trong phân tích** | Thuật ngữ khả năng gắn dải xác suất + 5W1H + ACH | Các phán định giờ mang **thuật ngữ khả năng kèm dải xác suất** (*gần như không thể* → *gần như chắc chắn*) báo cáo song song với độ tin cậy bằng chứng, bởi riêng chữ "MODERATE" có thể lệch tới 30 điểm giữa người viết và người đọc. `/coverage` được bổ sung **lượt kiểm 5W1H** — ma trận kỹ thuật chỉ đo nỗ lực, nên một vụ việc có thể đạt 96% mà chẳng trả lời được **Vì sao** hay **Bằng cách nào**. `/threat-model` giờ yêu cầu một **ma trận ACH** cho quy thuộc: các giả thuyết đối thủ được chấm theo *mức bất nhất*, nêu tên giả thuyết á quân, và nói rõ bằng chứng nào sẽ đảo thứ hạng. Xem [`handbook/analytic-standards.md`](handbook/analytic-standards.md) |
| **Định kiểu hash** | `/hash-id` — trước mọi lượt tra cứu hash | 32 ký tự hex là MD5 **hoặc NTLM** — một bên là hash tệp, bên kia là dữ liệu đăng nhập, và tra nhầm dịch vụ sẽ trả về một kết quả "mẫu không xác định" đầy tự tin nhưng lại được đọc như bằng chứng vô can. Định tuyến hash tệp tới MalwareBazaar/VT và hash credential tới `/breach-deep`, không bao giờ tới một dịch vụ crack công khai |

</details>

<details>
<summary><b>Có gì mới trong v2.5</b></summary>

## Có gì mới trong v2.5

| Hạng mục | Có gì mới | Chi tiết |
|----------|-----------|---------|
| **Pivot đệ quy** | `/case` là một **bản đồ mạng nhện** — mở rộng toàn bộ mạng lưới | `/case` giờ chạy một cỗ máy pivot BFS đệ quy ([`pivot_orchestrator.py`](scripts/pivot_orchestrator.py) + [`engine/pivot-orchestration.md`](engine/pivot-orchestration.md)): mọi định danh phát hiện được (email/tên miền/IP/username/ví/…) trở thành một seed mới và đồ thị quan hệ mở rộng từng bước **cho đến khi cạn frontier**. Có cổng độ tin cậy (liên kết khớp chính xác tự động theo đuổi, liên kết yếu/PII được giữ lại), an toàn vòng lặp (khử trùng lặp + giới hạn độ sâu), kèm **checkpoint theo từng độ sâu**. Mặc định: active · exhaustive · checkpoint-per-depth |
| **Thu hoạch IOC từ archive** | `/webpivot --harvest` — mọi selector site từng để lộ | [`wayback_harvest.py`](scripts/webpivot/wayback_harvest.py) chạy bộ trích xuất đầy đủ trên **toàn bộ lịch sử Wayback** của một tên miền, gộp **email, số điện thoại, ví crypto, ID tracking/verification, ID nhà vận hành SaaS và mạng xã hội** kèm first-seen/last-seen — khôi phục cả những selector mà mạng lưới sau này đã xóa sạch. Xuất `indicators[]` theo case-schema thẳng vào gói IOC; tự chạy trong `/case` với mục tiêu tên miền/URL. `/webpivot` giờ cũng trích xuất **số điện thoại** (`tel:` + đã định dạng) làm lead pivot có xếp hạng |
| **Truy cập archive** | Tải các trang đã lưu trữ mà WebFetch của Claude Code không với tới được | WebFetch bị chặn khỏi `web.archive.org` (robots.txt ở tầng fetch). [`wayback_fetch.py`](scripts/webpivot/wayback_fetch.py) đi vòng qua — tra CDX → phân giải snapshot gần nhất → tải raw `id_`, có retry/backoff (`--near`, `--list`, `--url-only`, `--json`) |
| **Pivot hạ tầng web** | `/webpivot` — vẽ bản đồ hạ tầng đằng sau một trang | Favicon **mmh3**, ID GA/GTM/AdSense, ví và token nhà vận hành SaaS từ DOM của trang → các pivot có xếp hạng; tương quan cùng nhà vận hành qua `/rank-relations` (chấm điểm có trọng số + danh sách chặn nhiễu), `/cert-pivot`, `/pivot-suggest`, `/crypto-balance`, `/email-hygiene`, `/sensitive-paths`. Tự chạy trong `/case` với mục tiêu tên miền/URL |
| **Không cần key theo mặc định** | 100% miễn phí — không key, không đăng ký | crt.sh (certificate transparency) + passive DNS + urlscan ẩn danh **luôn chạy**; pivot đầy đủ với chi phí bằng không, không có gì phải cấu hình |
| **Tự phát hiện key premium** | Thả một key vào → nó tự nâng cấp | `/webpivot` **tự động phát hiện** mọi key premium bạn đã đặt (Shodan, Censys, FOFA, Hunter.how, DNSLytics, SecurityTrails, urlscan-PRO, WhoisXML) và mở khóa tầng cao hơn — không cờ, không chạy lại; key thiếu/sai chỉ hạ xuống thành ghi chú, không bao giờ làm hỏng lượt chạy. Quản lý key bằng `/apikeys` |
| **Bề mặt tấn công** | `/appliance-scan` — thiết bị biên/VPN → ánh xạ KEV | Fingerprint ưu tiên bị động các thiết bị Citrix/F5/Cisco/Ivanti/Forti/Palo Alto/Exchange hướng Internet (Shodan InternetDB/Censys) → danh sách **CISA KEV/CVE** khớp; cấp dữ liệu cho `/vuln-check` + `/threat-model` |
| **Kết cấu danh tính** | `/saas-map` — tenancy SaaS + bề mặt IdP | Token tenancy qua DNS-TXT (Google/Atlassian/Zscaler/Salesforce/Workday…), fingerprint IdP ngoài Microsoft (Okta/Auth0/OneLogin/Ping/Keycloak/ADFS), phát hiện API/GraphQL/OpenAPI-spec không cần xác thực |
| **Thông tin đăng nhập** | Xác thực còn sống chỉ-đọc | Một key phát hiện được sẽ được xác nhận còn sống qua các endpoint chỉ định danh (AWS STS, phạm vi GitHub, Slack `auth.test`, `…/v1/models`) — không bao giờ là một lời gọi làm thay đổi dữ liệu — nâng nó lên CRITICAL kèm bằng chứng tài khoản/phạm vi |
| **Tính toàn vẹn** | Phân tích có kiểm soát bằng chứng | mọi khẳng định đều trích dẫn một phát hiện phân giải được; dữ liệu thu thập không đáng tin được gắn thẻ và không bao giờ được thực thi |
| **Trinh sát** | Lệnh `asn` bản địa | Tra cứu IP/ASN/tên miền không cần key (ipwho.is + RDAP) trên Windows; bản nitefood/asn đầy đủ tự động cài trên Linux/macOS/WSL |
| **Công cụ hệ thống** | `whois` + `dig` + `asn` tự động cài trên Windows | winget `Microsoft.Sysinternals.Whois` + `ISC.Bind`; trước đây là các bước thủ công |
| **Độ tin cậy** | Gia cố Windows PowerShell 5.1 | Sửa lỗi native-stderr làm dừng script, lỗi crash khi dò `OSArchitecture`, và maigret qua `uv tool --force`; cài sạch trên WinPS 5.1 |
| **Đóng gói** | Tự động thêm PATH cho công cụ CLI | `~/.local/bin` (công cụ uv + `asn`) được thêm vào PATH tự động — cho phiên hiện tại **và** vĩnh viễn |

</details>

<details>
<summary><b>Có gì mới trong v2.4</b></summary>

## Có gì mới trong v2.4

| Hạng mục | Có gì mới | Chi tiết |
|----------|-----------|---------|
| **Nền tảng** | Phát hiện hệ điều hành đa nền tảng (Windows/macOS/Linux) | Tự động cài đặt theo OS; DOCX tự khắc phục (UTF-8 + tự định vị pandoc) |
| **Đóng gói** | Bộ công cụ ưu tiên uv | `uv venv` / `uv pip` / `uv tool`; script `uv run` PEP 723 không cần thiết lập; dự phòng pip/pipx/venv |
| **Tính di động** | Hỗ trợ đa tác nhân | Chạy trên Claude Code **và** OpenAI Codex qua `AGENTS.md` + một prompt Codex `/cti-expert` sẵn sàng sao chép |
| **CTI** | Trình phân tích nhật ký infostealer (`/stealer-log`) | Định danh họ mã độc, phân tích nạn nhân vs. nhà vận hành, tương quan chéo nhiều nhật ký, trích xuất IOC + tang chứng thô |
| **Trinh sát** | Phát hiện trang quản trị / điểm cuối nhạy cảm | Bộ phân loại tiền tố subdomain + đường dẫn + CJK (`admin`, `adm`, `kef`, `ador`, `panel`…) |
| **Thu thập** | Trình duyệt tương tác | Analyst tự duyệt bằng CLI `camofox`: ảnh chụp cây accessibility, click, điền biểu mẫu, screenshot; không cần API key |
| **Thu thập** | Phân tích media & thị giác | Bằng chứng ảnh/A-V được phân tích nội dung: OCR + đọc biển hiệu/địa danh/logo/khuôn mặt và bóc băng A/V, kèm tiền xử lý keyframe/âm thanh bằng FFmpeg; văn bản/GPS/thực thể trích được quay lại vòng lặp pivot. **Mặc định không cần key** — thị giác của chính tác nhân + OCR `tesseract` + Whisper cục bộ; `GEMINI_API_KEY` nâng chất lượng/đọc bối cảnh. Độc lập (`npx` multix + `ffmpeg`). Xem [`techniques/media-vision-analysis.md`](techniques/media-vision-analysis.md) |
| **Độ tin cậy** | Gia cố cài đặt trên VPS sạch + CI | Bootstrap root/sudo + điều kiện tiên quyết; smoke test + GitHub Actions trên container Ubuntu root tối giản |

<details>
<summary><b>Có gì mới trong v2.3</b></summary>

## Có gì mới trong v2.3

| Hạng mục | Có gì mới | Chi tiết |
|----------|-----------|---------|
| **WHOIS** | WHOIS toàn cầu cho mọi TLD | whoisdomain + CLI + Whoxy API; .vn, .th, .sg, .kr, 27+ máy chủ ccTLD |
| **WHOIS** | WHOIS đảo ngược & lịch sử (miễn phí) | Whoxy reverse API, tra cứu lịch sử, ViewDNS |
| **Thu thập web** | Thu thập web thích ứng | 3 tầng: tĩnh → chống bot → kết xuất JS; tự mở trình duyệt |
| **Thu thập web** | Mặc định tự mở trình duyệt | Các site nặng JS được tự phát hiện và kết xuất trong trình duyệt |
| **Điều phối** | Làm giàu song song AgentFlow | Mở rộng pivot song song dựa trên DAG cho 3+ đối tượng |
| **Nền tảng** | Tối thiểu Python 3.10+ (venv 3.12+ từ đợt cập nhật phụ thuộc) | Yêu cầu bởi AgentFlow |

<details>
<summary><b>Có gì mới trong v2.2</b></summary>

## Có gì mới trong v2.2

| Hạng mục | Có gì mới | Chi tiết |
|----------|-----------|---------|
| **Pháp y hình ảnh** | Tìm kiếm khuôn mặt, tìm ảnh ngược, phát hiện chỉnh sửa, định vị bằng AI | FaceCheck.id, TinEye, FotoForensics, Forensically, picarta.ai, GeoSpy, Pic2Map |
| **Blockchain** | Truy vết ví crypto, đồ thị giao dịch, phát hiện lừa đảo | Blockchair, Etherscan, WalletExplorer, OXT.me, Chainabuse, Breadcrumbs |
| **Vận tải** | Theo dõi máy bay (không lọc), AIS tàu biển, tra cứu VIN xe | ADS-B Exchange, Flightradar24, Marine Traffic, VesselFinder, NICB VINCheck |
| **Darknet** | Tìm kiếm Tor, giám sát ransomware, phát hiện dịch vụ onion | Ahmia.fi, onionsearch, DarknetLive, ransomwatch |
| **Mạng xã hội** | Điều tra Reddit, Instagram, TikTok, Telegram | Osintgram, instaloader, toutatis, RedditMetis, TGStat, TelegramDB, Bellingcat TikTok Timestamp |
| **Tra cứu người** | Công cụ tra cứu người tại Mỹ, tra cứu ngược miễn phí | TruePeopleSearch, FastPeopleSearch, IDCrawl, That's Them |
| **Mega-Dork** | 11 mẫu Google dork đa nền tảng bao phủ 73 tên miền khác nhau | Mạng xã hội, hệ sinh thái Telegram, nền tảng dev, diễn đàn, site paste, darknet, CSDL rò rỉ, doanh nghiệp, hình ảnh, nhắn tin, việc làm |
| **IoT** | Danh bạ webcam, tìm kiếm thiết bị IoT | Insecam, Thingful |

<details>
<summary><b>Có gì mới trong v2.1</b></summary>

| Hạng mục | Lệnh mới | Chức năng |
|----------|-------------|--------------|
| **Tình báo** | `/render threat-path`, `/render attack-surface` | Trực quan hóa luồng đường tấn công + mức phơi bày hạ tầng |
| **Tình báo** | `/snapshots`, `/diff` | Ảnh chụp Wayback Machine và so sánh phiên bản |
| **Tình báo** | `/drift`, `/report ioc` | Theo dõi rủi ro theo thời gian + xuất IOC (STIX 2.1) |
| **UX** | `/onboard`, `/clarify`, `/quality` | Hướng dẫn cho người mới, giải thích phát hiện, chấm điểm chất lượng |
| **UX** | `/blind-spots`, `/source-check` | Phân tích khoảng trống + xác minh URL hàng loạt |
| **UX** | `/workspace diff` | So sánh hai phiên điều tra đã lưu |
| **Mô hình dữ liệu** | Độ tin cậy nguồn A-F | Bổ trợ cho điểm trust bằng thang xếp loại ở cấp nguồn |
| **Mô hình dữ liệu** | 4 loại thực thể mới | Thiết bị, Hình ảnh, Địa chỉ crypto, Tùy chỉnh |
| **Mô hình dữ liệu** | Mức nghiêm trọng xung đột HIGH | 4 mức: CRITICAL/HIGH/NOTABLE/MINOR |

</details>

</details>

</details>

</details>

<br>

---

<br>

## Cài đặt

> **Khuyến nghị:** Dùng **Claude Code CLI** — nó cho bạn trọn vẹn workflow terminal, phiên làm việc bền vững, và gọi skill trực tiếp. [Tải tại đây](https://docs.anthropic.com/en/docs/claude-code/overview) hoặc chạy `npm install -g @anthropic-ai/claude-code`.

### Lựa chọn A &mdash; Cài như một plugin Claude Code

Repository chính là marketplace plugin của nó (`.claude-plugin/marketplace.json`):

```bash
claude plugin marketplace add 7onez/cti-expert
claude plugin install cti-expert@7onez
# trong một phiên: /plugin marketplace add 7onez/cti-expert, rồi /plugin install cti-expert@7onez
```

Lệnh này cài skill, chín lệnh `/cti*`, các hook an toàn và MCP server `intel` thành một khối. `claude plugin marketplace update 7onez` nhận các bản phát hành mới. Dependency Python của engine không thuộc plugin, nên hãy chạy `bash scripts/install.sh` một lần từ một bản clone (Lựa chọn B bên dưới). Nó dựng `~/.claude/skills/.venv`, thứ MCP server của plugin sử dụng; sau đó việc cập nhật tự động lo phần còn lại. Xem [Công bố plugin](#công-bố-plugin--nó-chạy-gửi-và-tải-những-gì) để biết mọi thứ plugin chạy và liên hệ.

**Dữ liệu của bạn được giữ qua các lần cập nhật plugin.** Claude Code cài mỗi phiên bản plugin vào thư mục riêng dưới `~/.claude/plugins/cache/` và dọn thư mục cũ sau khi cập nhật. Vì vậy CTI Expert giữ trạng thái trong một data root riêng, `~/.config/cti-expert/`, và để lại liên kết tại các đường dẫn quen thuộc bên trong thư mục plugin:
- vụ việc: `intel_engine/cases/`
- cơ sở tri thức: `intel_engine/knowledge/`
- bộ nhớ và sổ sử dụng: `intel_engine/MEMORY/`
- cache phản hồi: `intel_engine/cache/`
- `osint-reports/`
- API key: `.env`, kể cả key ghi bằng `/apikeys set`
- pool proxy: `scripts/proxy/proxies.json`

Hook khởi động phiên, MCP server và bộ điều phối CLI thiết lập việc này ở lần dùng đầu tiên. Chúng cũng chuyển vào mọi trạng thái mà một phiên bản plugin cũ để lại trong thư mục của nó:
- Không gì bị ghi đè. Nếu cùng đường dẫn đã có trong data root, bản chuyển vào được giữ dưới `~/.config/cti-expert/_migration-conflicts/<version>/`.
- Để đặt data root ở nơi khác, export `CTI_DATA_HOME=/path` trước khi khởi động `claude`. Giá trị trong `.env` không được đọc, vì chính `.env` nằm trong data root.
- `python3 intel_engine/tools/data_home.py` hiển thị data root đang dùng.
- `claude plugin uninstall` để nguyên data root.

Một bản clone (Lựa chọn B) không bao giờ bị liên kết lại: kho dữ liệu của nó ở lại trong checkout và `git pull` không đụng tới chúng.

### Lựa chọn B &mdash; Clone và chạy trình cài đặt (workflow đầy đủ)

### Tại sao nên dùng Claude Code CLI?

Toàn bộ workflow của CTI Expert được tối ưu cho Claude Code CLI. CLI mang lại:
- **Phiên làm việc bền vững** — các cuộc điều tra sống sót qua lần khởi động lại terminal nhờ `/workspace save`
- **Truy cập công cụ đầy đủ** — ghi tệp, chạy script Python, tạo DOCX, tất cả đều chạy bản địa
- **Gọi skill trực tiếp** — gõ `/cti-expert` ngay trong terminal, không cần trình duyệt
- **Agent nền** — làm giàu song song qua AgentFlow hoạt động tốt nhất với CLI

#### 🖥️ Nên chạy ở đâu — CLI là lựa chọn tốt nhất cho skill này

> [!IMPORTANT]
> CTI Expert **nặng về thực thi**: nó chạy `uv`/Python, cài công cụ OSINT, ghi báo cáo `.md`/`.json`/`.csv`/`.html`/`.docx`/`.pdf` + gói IOC, truy cập nhiều trang bên ngoài, và lưu workspace vụ việc. Thứ quan trọng là **một shell cục bộ thật + tệp lưu bền + mạng không bị chặn** — một **CLI hoặc tác nhân desktop cục bộ** cho bạn điều đó; một **sandbox đám mây tạm thời thì không**. Điều này đúng với cả **Claude** lẫn **Codex**.

| Môi trường | Chạy điều tra | Lý do |
|---|---|---|
| **Claude Code CLI** · **Codex CLI** | ✅ **Tốt nhất** | Shell thật, lưu bền, tác vụ nền, mạng mở — đúng thứ skill được xây dựng cho |
| **Claude Code Desktop** · **Tiện ích IDE Codex** | ✅ Rất tốt | Cùng khả năng thực thi cục bộ; dễ chịu nhất khi **đọc** báo cáo, biểu đồ và sơ đồ đã kết xuất |
| **claude.ai/code (web)** · **Codex cloud / ChatGPT web** | ⚠️ Hạn chế | Phần suy luận và sinh truy vấn vẫn chạy, nhưng tệp không lưu xuống ổ đĩa của bạn và mạng ra ngoài thường bị hạn chế |

> [!TIP]
> **Hãy chạy điều tra trong một CLI** (Claude Code hoặc Codex); mở tệp `.docx`/báo cáo đã tạo trong cửa sổ Desktop/IDE nếu bạn thích đọc ở đó. Chỉ dùng bề mặt web/đám mây cho phần suy luận phân tích, không dùng cho trinh sát nặng về thực thi.

---

### Bước 1 &mdash; Cài đặt Claude Code CLI

```bash
npm install -g @anthropic-ai/claude-code
```

> Yêu cầu Node.js 22+. Tài liệu đầy đủ: [docs.anthropic.com/en/docs/claude-code/overview](https://docs.anthropic.com/en/docs/claude-code/overview)

---

### Bước 2 &mdash; Clone + trình cài đặt all-in-one

Trình cài đặt lo trọn gói: phụ thuộc Python, công cụ hệ thống (`whois`, `dig`, `asn`, `jq`, `exiftool`), công cụ OSINT (`maigret`, `sherlock`, `holehe`, `h8mail`, và nhiều hơn nữa), engine trình duyệt Camofox, cùng Go tools tùy chọn. Nó **được vận hành bởi [uv](https://docs.astral.sh/uv/)** (trình quản lý gói viết bằng Rust cực nhanh của Astral) — script tự bootstrap uv, rồi dùng `uv venv` / `uv pip` / `uv tool` cho mọi lượt cài Python, chỉ lùi về `pip`/`pipx`/`venv` nếu không cài được uv. Dùng `install.ps1` trên Windows (PowerShell) hoặc `install.sh` trên macOS/Linux/Git Bash/WSL.

<table>
<tr>
<th>Nền tảng</th>
<th>Lệnh</th>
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
<td><b>Windows (Git Bash hoặc WSL)</b></td>
<td>

```bash
git clone https://github.com/7onez/cti-expert.git ~/.claude/skills/cti-expert
bash ~/.claude/skills/cti-expert/scripts/install.sh
```

</td>
</tr>
<tr>
<td><b>Windows (PowerShell — bản địa)</b></td>
<td>

```powershell
git clone https://github.com/7onez/cti-expert.git "$env:USERPROFILE\.claude\skills\cti-expert"
powershell -ExecutionPolicy Bypass -File "$env:USERPROFILE\.claude\skills\cti-expert\scripts\install.ps1"
```

</td>
</tr>
</table>

> **Người dùng Windows:** `install.ps1` là một **trình cài đặt bản địa đầy đủ** (công cụ hệ thống qua winget + Python venv + công cụ OSINT + Camofox) — không cần Git Bash hay WSL. Nó nhận đúng các cờ `-Go`, `-Telegram`, `-GHunt` và `-All` (VD: `install.ps1 -All`). Người dùng Git Bash / WSL có thể chạy `install.sh` thay thế. Trình tạo DOCX tự khắc phục kết xuất UTF-8 và tự định vị pandoc, nên báo cáo dựng được trên Windows mà không cần thiết lập môi trường gì thêm. Bản thân skill tự phát hiện hệ điều hành lúc chạy và cài mọi công cụ còn thiếu bằng đúng trình quản lý (`winget` / `brew` / `apt`) — xem `scripts/platform-setup.md`.

---

### Tùy chọn trình cài đặt

**macOS / Linux / Git Bash / WSL:**

```bash
bash scripts/install.sh               # Core: Python deps + system tools + OSINT tools + trình duyệt Camofox
bash scripts/install.sh --go          # + Go tools (subfinder, amass, gau, gitleaks, httpx)
bash scripts/install.sh --telegram    # + Telegram stack (telethon, opentele2) — chỉ tài khoản nghiên cứu
bash scripts/install.sh --ghunt       # + GHunt CLI (uv tool / pipx)
bash scripts/install.sh --all         # + Everything above
```

**Windows (PowerShell):**

```powershell
powershell -ExecutionPolicy Bypass -File scripts\install.ps1              # Core (gồm trình duyệt Camofox)
powershell -ExecutionPolicy Bypass -File scripts\install.ps1 -Go          # + Go tools
powershell -ExecutionPolicy Bypass -File scripts\install.ps1 -Telegram    # + Telegram stack
powershell -ExecutionPolicy Bypass -File scripts\install.ps1 -GHunt       # + GHunt CLI
powershell -ExecutionPolicy Bypass -File scripts\install.ps1 -All         # + Everything above
```

| Cờ | Cài những gì | Dung lượng |
|------|-----------------|------|
| *(không có)* | Python packages, whois, dig, asn, jq, exiftool, maigret, sherlock, holehe, h8mail, theHarvester, waymore, xeuledoc, agentflow, trình duyệt Camofox (gói npm `camofox-browser` + engine Camoufox mà nó tải về; tắt bằng `NO_CAMOFOX=1`) | ~50 MB + ~2,6 GB trình duyệt |
| `--go` | subfinder, amass, gau, gitleaks, httpx, trufflehog, phoneinfoga | +150 MB |
| `--telegram` | telethon, opentele2, qrcode[pil], python-socks[asyncio] vào venv (sau đó, trong terminal của bạn với một tài khoản nghiên cứu riêng: `python3 scripts/backend/intel.py telegram login --qr --profile desktop`; TELEGRAM_API_ID/HASH không bắt buộc với opentele2; trái điều khoản API của Telegram) | +10 MB |
| `--ghunt` | GHunt dạng CLI cô lập (sau đó `ghunt login` với một tài khoản Google nghiên cứu) | +30 MB |
| `--all` | Tất cả (tắt từng thành phần: `NO_CAMOFOX=1`, `NO_TELEGRAM=1`, `NO_GHUNT=1`) | ~2,9 GB |

> **Các bản cập nhật thường kỳ chạy tự động.** Sau lần cài đầu tiên, mỗi ngày một lần (6 giờ sau một lần thất bại) phiên khởi động, bộ điều phối hoặc MCP server chạy lại trình cài đặt ở chế độ nền với các nhóm máy này đang dùng, rồi chạy smoke test khi có `scripts/smoke-test.sh` và Bash. Một lần chạy thất bại hoặc bị bỏ qua được báo ở lần khởi động phiên kế tiếp; hãy chạy trình cài đặt bằng tay để sửa lỗi được nêu. `python3 scripts/autoupdate.py status` cho biết lần chạy trước và kế tiếp, `python3 scripts/autoupdate.py now` chạy một lần ở tiền cảnh, và `CTI_AUTOUPDATE=0` để tắt.

---

### Bước 3 &mdash; Đăng ký các lệnh với Claude Code và mọi tác nhân khác

`install.sh` cài các *công cụ* OSINT. Bước một lần này gắn **skill, 9 lệnh slash `/cti*`, và các công cụ MCP** vào Claude Code để chúng hoạt động ngay từ một prompt lạnh trong bất kỳ dự án nào — nó tạo symlink `commands/*.md` vào `~/.claude/commands/` và ghi tệp `.mcp.json` riêng cho từng máy. Sau đó nó đăng ký `/cti` với mọi tác nhân lập trình khác phát hiện được trên máy (xem [Dùng trong các tác nhân khác](#dùng-trong-các-tác-nhân-khác-codex--chatgpt--cursor--gemini--omp--pi-)). Bước này idempotent, nên chạy lại sau một `git pull` là an toàn.

```bash
# Register the skill + 9 commands + write the per-machine .mcp.json + other detected agents
bash ~/.claude/skills/cti-expert/scripts/register.sh

# Recommended: install the built-in deep-pipeline (intel_engine) deps once
cd ~/.claude/skills/cti-expert && uv venv && uv pip install -r requirements.txt
```

> **Windows (PowerShell bản địa):** hãy chạy `register.sh` từ **Git Bash** — `~` của Git Bash chính là `%USERPROFILE%`, nơi các tác nhân chạy bản địa trên Windows (Claude Code, Codex, Cursor, Gemini …) đọc cấu hình. **Không dùng WSL:** trong WSL, `~` là thư mục home của Linux, nên chạy trong WSL chỉ đăng ký cho các tác nhân cũng chạy bên trong WSL. Mặc định `ln -s` của Git Bash âm thầm sao chép tệp, nên `register.sh` yêu cầu symlink Windows thật (cần **Developer Mode** hoặc shell quản trị) và, nếu Windows từ chối, sẽ ghi stub con trỏ thay thế — cách nào thì các lệnh cũng theo kịp `git pull`; bật Developer Mode rồi chạy lại để nâng stub thành liên kết. Stub và các tác nhân khác cần Python 3.10+ — `.venv` của repo (`.venv\Scripts\python.exe`), `python3`, `python` hoặc trình khởi chạy `py`, thử theo thứ tự đó; nếu không cái nào chạy được, `register.sh` in **Registration INCOMPLETE** và thoát với mã 1 thay vì báo thành công. Riêng bước đăng ký các tác nhân khác cũng chạy trực tiếp được bằng `py scripts\register_agents.py`. Sau đó, trên mọi nền tảng, hãy **khởi động lại từng tác nhân** để skill và các lệnh được nạp lúc khởi động.

> **Gỡ cài đặt:** `bash scripts/register.sh --uninstall` gỡ các liên kết Claude Code trỏ vào bản clone này và mọi stub do `register_agents.py` ghi. Lệnh hay skill cùng tên do bạn tự viết không bao giờ bị đụng tới — dù là lúc cài hay lúc gỡ.

<details>
<summary><b>Lựa chọn khác — cài đặt dưới dạng plugin Claude Code (skill + lệnh + MCP + hook an toàn trong một khối)</b></summary>

`register.sh` gắn skill, các lệnh và MCP server, nhưng không cài được **hook** — mà hai thuộc tính an toàn của cti-expert lại được thực thi chính ở đó:

| Hook | Chức năng |
|---|---|
| `hooks/leakguard.py` | **PreToolUse** trên `Write`/`Edit` — quét payload sắp ghi bằng `scripts/leakcheck.sh` và **từ chối** lệnh ghi có thể đưa dữ liệu vụ việc vào một tệp *được theo dõi*. Git hook trước commit chỉ kích hoạt lúc commit và `git commit --no-verify` bỏ qua nó; hook này kích hoạt ngay lúc ghi, nơi cờ đó không tồn tại. Các lệnh ghi vào kho vụ việc nằm trong git-ignore, và các lệnh ghi bên ngoài một bản checkout cti-expert, đều không bị đụng tới. |
| `hooks/actionguard.py` | **PreToolUse** trên các hành động ra ngoài — `engage_account`, `harvest_authenticated`, `anyrun_submit`, mọi `--submit` — trả về **ask** kèm bản tóm tắt rủi ro. Bản thân các công cụ đã từ chối nếu không có xác nhận, nhưng mã đó là mã *vendor*; cổng này nằm trong cây mã riêng của cti-expert, nên một lần đồng bộ engine lỗi không thể xóa nó. Phát hiện (`detect_login`, `url_paths`, `passive_ssl`) và thu thập thông thường **không** bị gác. |
| `hooks/sessionguard.py` | **SessionStart** — báo cáo tầng backend đã phân giải, và cảnh báo khi số `@tool` của engine thay đổi so với phiên trước. Claude Code cache danh sách công cụ của MCP server lúc *kết nối*, nên một bản đăng ký cũ sẽ âm thầm điều khiển một bề mặt cũ mà không báo lỗi gì. |

```bash
# from a local clone
claude
/plugin marketplace add ~/.claude/skills/cti-expert
/plugin install cti-expert
```

Sau đó khởi động lại Claude Code. Kiểm tra bằng `/hooks` (ba mục) và `/mcp` (server `intel`).

Mọi thứ đều giữ nguyên hành vi: cả hai hook `PreToolUse` đều **hỏng theo hướng mở** khi gặp lỗi nội bộ, nên một lỗi hook không bao giờ làm hỏng repo của bạn — `scripts/audit.sh` và git hook trước commit vẫn là lưới đỡ.

</details>

---

### Kiểm tra cài đặt

```bash
claude              # open Claude Code CLI, then type:
/cti-status         # health check — backend tier, MCP tools, API-credit balances
/cti example.com    # …or just start investigating
```

> `/cti-status` xác nhận backend, các công cụ MCP và số dư tín dụng API chỉ trong một lượt. Nếu các lệnh `/cti*` không được nhận diện, hãy chạy lại **Bước 3** (`register.sh`) rồi khởi động lại tác nhân; `python3 scripts/register_agents.py --list` cho biết tác nhân nào được phát hiện và lệnh của từng tác nhân nằm ở đâu. Trong Codex, lệnh là `$cti`. Bạn cũng có thể gõ `/cti-expert` (Claude Code) để nạp skill trực tiếp, sau đó mô tả mục tiêu của bạn bằng lời thường.

---

### Dùng trong các tác nhân khác (Codex · ChatGPT · Cursor · Gemini · omp · pi …)

CTI Expert có tính di động: phần logic phân tích là Markdown thuần và các script là Python/shell tự nhận diện hệ điều hành, nên nó chạy được trên mọi tác nhân lập trình hiểu [`AGENTS.md`](AGENTS.md), chứ không chỉ Claude Code. [`scripts/register_agents.py`](scripts/register_agents.py) (được `register.sh` gọi) đăng ký `/cti` với mọi tác nhân nó phát hiện được:

| Tác nhân | Đăng ký dưới dạng | Gọi |
|---|---|---|
| oh-my-pi (omp) | `~/.omp/agent/commands/cti*.md` | `/cti example.com` |
| pi | `~/.pi/agent/prompts/cti*.md` | `/cti example.com` |
| OpenCode | `~/.config/opencode/commands/cti*.md` | `/cti example.com` |
| Gemini CLI | `~/.gemini/commands/cti*.toml` | `/cti example.com` |
| Qwen Code | `~/.qwen/commands/cti*.md` | `/cti example.com` |
| Factory droid | `~/.factory/commands/cti*.md` | `/cti example.com` |
| Windsurf | `~/.codeium/windsurf/global_workflows/cti*.md` | `/cti example.com` |
| Cursor · GitHub Copilot CLI | agent skill `~/.agents/skills/cti/` | `/cti example.com` |
| OpenAI Codex (CLI / IDE) | cùng agent skill đó | `$cti example.com` — Codex đã bỏ custom prompt từ bản 0.117 và gọi skill bằng `$`, không bao giờ bằng `/` |
| Ứng dụng ChatGPT desktop | cùng agent skill đó | `@cti example.com` |

```bash
python3 scripts/register_agents.py --list            # which agents are detected, and where each stub goes
python3 scripts/register_agents.py --host all        # register for every agent, installed or not
python3 scripts/register_agents.py --host gemini,pi  # just these
python3 scripts/register_agents.py --uninstall       # remove every stub this script wrote
```

- Các tác nhân dùng tệp lệnh nhận đủ 9 lệnh; các tác nhân dùng skill chung nhận `/cti` (điểm vào duy nhất). Mỗi stub chỉ là một con trỏ ngắn tới `commands/<cmd>.md` và `SKILL.md` của bản clone này theo đường dẫn tuyệt đối, nên một lần `git pull` cập nhật mọi tác nhân cùng lúc — chỉ cần chạy lại khi di chuyển bản clone hoặc thêm lệnh mới. Tệp cùng tên do bạn tự viết không bao giờ bị ghi đè hay xóa.
- **[`AGENTS.md`](AGENTS.md)** là hợp đồng runtime đa tác nhân (phát hiện OS, uv, đường dẫn). Codex tự nối nó từ gốc repo; bạn cũng có thể tham chiếu từ `~/.codex/AGENTS.md`.
- **Công cụ MCP** cho Codex và omp: `python3 scripts/backend/intel.py mcp --host codex|omp|all --write`. Không có chúng, mọi lệnh vẫn chạy qua CLI dispatcher (Tier 2).
- **ChatGPT trên web (không thực thi mã):** không có cơ chế đăng ký lệnh slash; phần suy luận, sinh truy vấn và soạn thảo báo cáo đều chạy được (nạp `SKILL.md`/`AGENTS.md` làm chỉ dẫn hoặc kiến thức Custom-GPT); chỉ các bước cục bộ (dựng DOCX, chạy công cụ CLI) mới cần một môi trường có khả năng thực thi mã.

> Đường dẫn được phân giải tương đối với thư mục skill (thư mục chứa `SKILL.md`), nên không có gì giả định vị trí `~/.claude/skills/` riêng của Claude.

---

### Lựa chọn khác &mdash; Claude Code Desktop (macOS / Windows)

> Tải về: [claude.ai/download](https://claude.ai/download) &mdash; hỗ trợ **macOS** và **Windows**

**Từng bước (không cần terminal):**

1. **Cài Claude Code Desktop** &mdash; Tải từ [claude.ai/download](https://claude.ai/download) và cài ứng dụng
2. **Tải CTI Expert** &mdash; Vào [kho GitHub](https://github.com/7onez/cti-expert), nhấn nút **"Code"** màu xanh, rồi chọn **"Download ZIP"**
3. **Giải nén vào thư mục skills** &mdash; Giải nén tệp đã tải, rồi chuyển thư mục vừa giải nén vào thư mục skills của bạn và đổi tên thành `cti-expert`:

   | Nền tảng | Cách điều hướng |
   |----------|----------------|
   | **macOS** | Mở **Finder** &rarr; Nhấn **Shift + Cmd + G** &rarr; Nhập `~/.claude/skills/` &rarr; Nhấn **Go** &rarr; Chuyển thư mục vào đây |
   | **Windows** | Mở **File Explorer** &rarr; Nhập `%USERPROFILE%\.claude\skills\` vào thanh địa chỉ &rarr; Nhấn **Enter** &rarr; Chuyển thư mục vào đây |

   > **Lưu ý:** Nếu thư mục `skills` chưa tồn tại, hãy tạo nó bên trong thư mục `.claude` trước.

4. **Chạy trình cài đặt + đăng ký** &mdash; Mở terminal của Claude Code Desktop và chạy:

   ```bash
   bash ~/.claude/skills/cti-expert/scripts/install.sh      # OSINT tools
   bash ~/.claude/skills/cti-expert/scripts/register.sh     # skill + 9 commands + MCP + other agents
   ```

   Hoặc trên Windows PowerShell (phụ thuộc Python + các tác nhân khác; hãy chạy `register.sh` từ Git Bash — không phải WSL — để tạo liên kết cho Claude Code):

   ```powershell
   pip3 install -r "$env:USERPROFILE\.claude\skills\cti-expert\scripts\requirements.txt"
   py "$env:USERPROFILE\.claude\skills\cti-expert\scripts\register_agents.py"   # /cti for the other agents
   ```

5. **Khởi động lại Claude Code Desktop** &mdash; Đóng và mở lại ứng dụng
6. **Xác nhận** &mdash; Gõ `/cti-status` trong khung chat để xác nhận skill và các lệnh đã được nạp (hoặc `/cti-expert` để nạp skill trực tiếp)

<details>
<summary><b>Yêu cầu hệ thống</b></summary>
<br>

| Yêu cầu | Phiên bản | Mục đích |
|-------------|---------|---------|
| [Claude Code CLI](https://docs.anthropic.com/en/docs/claude-code/overview) | Mới nhất | Runtime terminal **được khuyến nghị** |
| [Claude Code Desktop](https://claude.ai/download) | Mới nhất | Runtime giao diện (macOS/Windows) |
| Node.js | ^22.23.4, ^24.22.1 hoặc 26.12.1+ | Claude Code CLI (22+), REA 7.2.0, Camofox (22+), Pele, Archify — trình cài đặt thêm bản LTS mới nhất từ nodejs.org (có kiểm tra checksum) khi thiếu hoặc cũ hơn |
| [uv](https://docs.astral.sh/uv/) | Mới nhất | **Được khuyến nghị** — trình cài đặt tự bootstrap; quản lý Python, venv, gói & công cụ CLI |
| Python | 3.12+ cho venv của skill | numpy / networkx mới nhất cần 3.12+; trình cài đặt dùng uv cài CPython 3.14 khi Python hệ thống cũ hơn (ví dụ 3.10 của Ubuntu 22.04). Venv cũ không bao giờ bị xóa: venv mới được dựng và kiểm tra bên cạnh, các gói do skill khác cài được chuyển sang, bản gốc giữ lại làm bản sao lưu có dấu thời gian kèm lệnh khôi phục (`--keep-venv` / `CTI_KEEP_VENV=1` để bỏ qua). Các lớp engine chỉ dùng thư viện chuẩn vẫn chạy trên 3.10+ |
| Go | 1.21+ (chỉ với `--go` / `--all`) | Tự cài từ go.dev (có kiểm tra checksum) khi thiếu; `GOTOOLCHAIN=auto` tải toolchain mới hơn mà công cụ yêu cầu |
| pandoc | 3.0+ | Báo cáo PDF/DOCX; bản phát hành upstream được cài khi bản của distro cũ hơn (Ubuntu 22.04 có 2.9) |
| gói pip | Xem `requirements.txt` | Biểu đồ, sơ đồ, định dạng |
| git | Bất kỳ | Clone kho mã |

</details>

<br>

---

<br>

## Bắt đầu nhanh

> [!TIP]
> **Mới dùng, hay trên một VPS sạch?** Các bước dưới đây đưa bạn từ một máy trống tới một vụ việc hoàn chỉnh trong vài phút. Không cần API key cho phần cốt lõi.

```bash
# 1 — cài công cụ (Linux/macOS): Python + ffmpeg + Node + toàn bộ công cụ OSINT
git clone https://github.com/7onez/cti-expert.git ~/.claude/skills/cti-expert
bash ~/.claude/skills/cti-expert/scripts/install.sh
# 2 — đăng ký skill + 9 lệnh /cti* + MCP với Claude Code và mọi tác nhân khác tìm thấy, rồi KHỞI ĐỘNG LẠI chúng
bash ~/.claude/skills/cti-expert/scripts/register.sh
#     (Windows: chạy register.sh trong Git Bash, không dùng WSL — ~ của WSL là home Linux. Codex: lệnh là $cti.)
# 3 — điều tra bất cứ thứ gì (không key, chạy đến khi khép kín):
/cti example.com
# 4 — tùy chọn: mở khóa reverse pivot + thị giác ảnh (đã có fallback không key)
/apikeys set shodan <KEY>     # reverse host / favicon
/apikeys set gemini <KEY>     # OCR ảnh, đọc biển hiệu/địa danh, bóc băng A-V
```

Biến thể Windows, `--all` và các tác nhân khác (Codex · ChatGPT · Cursor · Gemini · omp · pi …): xem [Cài đặt](#cài-đặt).

### Cách các lệnh hoạt động — đọc phần này trước

Chỉ có **một lệnh cần nhớ: `/cti <mục-tiêu>`.** Nó nhìn vào thứ bạn đưa cho nó — một tên miền, IP, email, username, số điện thoại, ví, hash hay APK — và chạy đúng chuỗi kỹ thuật một cách tự động. Thường thì thế là đủ.

Bên dưới nó là **9 lệnh đã đăng ký** mà Claude Code và mọi tác nhân dùng tệp lệnh do `register.sh` gắn (omp · pi · OpenCode · Gemini CLI · Qwen Code · Factory droid · Windsurf) nhận ra ngay từ một prompt lạnh trong bất kỳ dự án nào, không cần nạp skill trước. Cursor, Copilot CLI, Codex (`$cti`) và ứng dụng ChatGPT desktop (`@cti`) nhận chính điểm vào `/cti`:

| Lệnh | Chức năng |
|---------|--------------|
| **`/cti <target>`** | **Điểm vào** — định tuyến theo loại mục tiêu và chạy toàn bộ chuỗi |
| `/cti-recall <seed>` | *"Mình đã gặp cái này chưa?"* — đối chiếu với mọi vụ việc trước đó. **Chạy lệnh này đầu tiên.** |
| `/cti-case <ID> <seeds>` | Pipeline tất định đầy đủ: thu thập → nạp KB → phân cụm → đánh giá |
| `/cti-pivot <url\|ip>` | Thu thập artifact pivot từ một mục tiêu |
| `/cti-cluster <domain>` | Mở rộng & tương quan một vụ việc sẵn có |
| `/cti-check <indicator>` | Kiểm soát dương tính giả — liên kết nhà vận hành thật, hay nhiễu dùng chung? |
| `/cti-report <ID>` | Kết xuất đồ thị quan hệ + một bản PDF/DOCX chỉn chu |
| `/cti-status` | Kiểm tra sức khỏe — backend, công cụ MCP, số dư tín dụng API |
| `/cti-proxy [op]` | Proxy egress / pool xoay vòng cho **mọi** lệnh gọi ra ngoài |

Mọi lệnh *khác* trên trang này (`/case`, `/webpivot`, `/report`, `/sweep`…) là **lệnh quy ước**: cú pháp rút gọn hoạt động sau khi skill đã được nạp — qua `/cti`, hoặc bằng cách gõ `/cti-expert` để mở skill trực tiếp. Ở một prompt lạnh, hãy dùng một lệnh đã đăng ký ở trên, hoặc chỉ cần mô tả mục tiêu bằng lời thường — kết quả y hệt.

### 60 giây đầu tiên — bật toàn bộ sức mạnh

Trước vụ việc thật đầu tiên, chạy các lệnh này một lần trong Claude Code để bạn không âm thầm chạy ở chế độ không key hoặc giảm cấp:

```bash
/cti-expert      # nạp skill trước — bốn lệnh dưới là lệnh quy ước
/onboard         # hướng dẫn chạy lần đầu tương tác
/capabilities    # lớp bằng chứng nào đang thiếu + đường miễn phí thay thế; báo REA lỗi thời/thiếu kèm lệnh npm + REA_BIN để sửa
/backend         # xác nhận MCP có kiểu Tier-1 (117 công cụ) đang chạy, không phải Tier-3 stateless
/apikeys status  # không key vẫn chạy; thêm key free/trả phí để mở khóa reverse pivot
```

### 1 &mdash; Điều tra bất cứ thứ gì

```bash
/cti example.com          # domain  → full pipeline
/cti user@domain.com      # email   → breach + infrastructure + cross-platform
/cti @username            # handle  → 3000+ platform enumeration, then pivot
/cti 185.1.1.1            # IP      → ASN, co-tenancy, open ports, passive DNS
/cti ./trader.apk         # file    → static IOCs, clustered with the web infra
```

> `/cti` chọn đúng kỹ thuật cho mục tiêu, rồi mở rộng đồ thị pivot **đến khi khép kín — không hỏi phê duyệt.** Thêm `--deep` để fan-out sub-agent song song, `--quick` để chạy một lượt duy nhất, hoặc `--passive` cho mục tiêu thù địch (không tiếp xúc trực tiếp). Kết xuất mặc định: gói cơ bản (Markdown + JSON + CSV + gói IOC) cộng với báo cáo trình bày bạn chọn (PDF, DOCX, HTML, hoặc tất cả).

### 2 &mdash; Chạy một vụ việc từ đầu đến cuối

```bash
/cti-recall example.com               # always first — have we seen this seed before?
/cti-case CASE-0001 example.com       # full pipeline on one or more seeds
/cti-cluster CASE-0001                # expand: peers, shared indicators, TLS overlap
/cti-report CASE-0001                 # giao nộp: đồ thị quan hệ + báo cáo house (PDF/DOCX)
```

### 3 &mdash; Quy trình có hướng dẫn

> Các lệnh dưới đây là **lệnh quy ước** — gõ chúng sau khi skill đã được nạp.

```bash
/flow person           # Person investigation workflow
/flow domain           # Domain reconnaissance workflow
/flow image            # Image verification workflow
```

### 4 &mdash; Trinh sát có mục tiêu

```bash
/sweep @username                    # Multi-vector recon on handle
/query example.com                  # 12-15 advanced search queries
/username johndoe                   # Platform enumeration (3000+)
/email-deep user@domain.com         # Deep email investigation
/subdomain example.com              # Certificate transparency + brute-force
/github-osint github.com/org/repo   # GitHub profiles, repos, code, commits, forks
/filmot subtitles '"@handle"'       # Video YouTube có phụ đề nói ra nó (cần key)
/threat-check 185.1.1.1             # IP/domain/URL threat intelligence (+ danh sách chặn Spamhaus khi có key)
/scam-check suspicious-site.xyz     # Phishing/scam domain check
/breach-deep user@domain.com        # Multi-source breach lookup
```

### 5 &mdash; Phân tích & Đánh giá

```bash
/exposure domain.com                # Composite risk score (0-100)
/threat-model                       # Build threat model from findings
/validate                           # Verify all findings
/coverage                           # Check investigation completeness
```

### 6 &mdash; Báo cáo

```bash
/report                             # Technical INTSUM report
/report brief                       # Executive summary
/brief                              # Plain-language summary
/workspace save                     # Save case workspace state (resume later)
```

### 7 &mdash; Full pipeline & full harness (chế độ sâu nhất)

`/cti` là lối vào hằng ngày. Với một **vụ việc có phiên bản, được lưu bền** chạy đến hội tụ và tương quan xuyên mọi vụ việc trước, hãy dùng lớp sâu. Chạy `/backend` trước — nó báo tầng (Tier-1 MCP kiểu `intel-harness` = 117 tool → Tier-2 CLI → Tier-3 phi trạng thái); trình cài đặt đi kèm đã cung cấp sẵn (`SELF`, trong repo, không cần thiết lập ngoài).

> **`/case` vốn đã lưu bền một vụ việc có phiên bản — và bước lưu KHÔNG phát sinh thêm egress.** Khi `/backend` đang chạy (Tier 1/2), một lượt `/case` **tái sử dụng các pivot vừa thu thập** (nó **không** tải lại): ghi chúng vào `$SKILL_DIR/intel_engine/cases/<CASE-ID>/raw/` và chạy pipeline tất định ở chế độ tái sử dụng — `intel.py pipeline open <CASE-ID> <seeds> --no-collect` — bỏ qua bước tải trực tiếp và chạy toàn bộ chuỗi (ingest → recall → risk → clusters → `case_graph.json` → `assessment.md` theo ICD-203) trên dữ liệu thô đó. Vụ việc có phiên bản hoàn chỉnh nằm tại `$SKILL_DIR/intel_engine/cases/<CASE-ID>/` (**không phải CWD của bạn**) và được tương quan xuyên mọi vụ việc trước. **Nếu vụ việc chưa hội tụ** (`intel.py convergence <ID>` báo trạng thái ≠ `converged`, hoặc `/frontier` vẫn liệt kê lead còn mở) **và** posture đang chủ động, `/case` sẽ **tự động nâng cấp lên vòng đào sâu `/harness`** — ưu tiên không-key (dùng chính model của CLI), egress bị **chặn cứng** với hạ tầng thù địch (`audit.py` của harness từ chối thu thập ra ngoài khi `hostile=True`), dùng `--no-harness` để tắt. `/pipeline open` thuần (không có `--no-collect`) và `/cti-case` vẫn **thu thập** — chúng tải lại trực tiếp mọi seed — nên chỉ chạy tay hai lệnh này cho một vụ việc **mới** chưa từng thu thập, sau khi đã đặt posture egress (`/scope`, `/cti-proxy`, hoặc `--passive` cho hạ tầng thù địch). Tier 3 / không có seed host → `/case` âm thầm bỏ qua bước chuyển giao.

```bash
/cti-expert                           # nạp skill trước (các lệnh bên dưới là lệnh quy ước)
/backend                              # xác nhận lớp sâu đang chạy (Tier-1 = 117 MCP tool)

# A — pipeline TẤT ĐỊNH đầy đủ (không cần LLM key, tái lập được, lưu vào cases/<ID>/)
printf "example.com\nsibling.com\n" > seeds.txt
/pipeline open CASE-0001 seeds.txt    # collect → ingest → recall → risk → cluster → đánh giá ICD-203
                                      #   + pivot MO-neighbour trên origin · quyền hạn gói được đo · IntelX tự kích hoạt
                                      #   --free-only: không tiêu credit · --whois-history purchase: các kỷ registrant
/clusters CASE-0001                   # phán xét theo cụm cùng-nhà-vận-hành, kèm mức phổ biến toàn KB
/frontier CASE-0001                   # khoảng trống chưa giải: seed miễn phí kế tiếp + lead tính phí bị hoãn

# B — HARNESS đầy đủ (do agent dẫn dắt; cũng tự động nâng cấp trong /case khi vụ việc chưa hội tụ)
/harness open CASE-0001 example.com sibling.com
/harness continue CASE-0001 --depth 4 # Collect→Correlate→Assess, xuyên vụ việc, đến khi frontier cạn
/harness status CASE-0001             # status không cần key
/loop CASE-0001                       # hoặc: collect↔assess lặp lại đến khi hội tụ

/cti-report CASE-0001                 # giao nộp: đồ thị quan hệ + báo cáo house (PDF/DOCX biên tập từ thư mục vụ việc)
```

> **Pipeline vs harness:** `/pipeline` là chuỗi tất định (không cần LLM key, tái lập từng byte). `/harness` là điều phối toàn vụ việc **do agent dẫn dắt**, suy luận xuyên các vụ việc đến hội tụ (chế độ sâu nhất), và **tự động nâng cấp trong `/case`** khi pipeline tất định chưa hội tụ và posture đang chủ động (dùng `--no-harness` để tắt). **Ưu tiên không-key:** chạy tương tác trong Claude Code, nó dùng chính model của CLI trên gói đăng ký của bạn (không cần LLM key riêng); `HARNESS_BACKEND=local` (Ollama/vLLM/LM Studio, không key) hoặc một API key chỉ cần cho `continue` chạy SDK không giám sát. Cả hai lưu dưới `cases/<ID>/`; alias đăng ký chạy nguội `/cti-case <ID> <seeds>` chạy pipeline tất định.

<br>

---

<br>

## Thực hành tốt nhất

Những thói quen giúp cuộc điều tra nhanh, rẻ và chính xác — phần lớn đã được chính skill cưỡng chế,
nhưng biết chúng vẫn có ích.

**Chạy một vụ việc**
- **Bắt đầu bằng `/cti <mục-tiêu>`.** Đó là điểm vào duy nhất và tự định tuyến theo loại mục tiêu
  (tên miền, IP, email, username, số điện thoại, ví, hash, APK). Đừng tự tay chạy từng collector.
- **Recall trước khi thu thập.** `/cti-recall <seed>` (hoặc Bước 0 của `/cti`) là lời gọi rẻ nhất
  trong toàn bộ bộ công cụ — nó cho bạn biết một seed đã được quy thuộc hay chưa, tiết kiệm tín dụng
  và tránh mâu thuẫn với một đánh giá trước đó.
- **`--passive` cho mọi thứ có tính thù địch.** Cổng egress từ chối tải trực tiếp hạ tầng thù địch;
  chế độ passive làm việc từ bản chụp Wayback/urlscan, nên IP của bạn không bao giờ chạm vào nó.
- **Sàng lọc chỉ báo trước khi phân cụm.** `/cti-check <indicator>` (kiểm soát dương tính giả) —
  một lần gộp sai sẽ nêu tên một người vô can; một lần tách sai sẽ đánh mất vụ việc.
- **`--deep` xứng đáng với chi phí từ 3 seed sống trở lên** (fan-out sub-agent song song); một seed
  đơn lẻ chạy nội tuyến.
- **`/cti-status` khi có gì đó hoạt động bất thường** — tầng backend, công cụ MCP và số dư API trong
  một lượt.

**Chi phí & key**
- **Hai sổ cái tách biệt:** chi phí suy luận của mô hình (`/cost`) và tín dụng API bên thứ ba
  (`api_usage`) — không bao giờ là cùng một con số.
- **Không cần key theo mặc định; `/apikeys` để nâng cấp.** Key làm giàu các pivot
  (Shodan/Censys/FOFA/…) nhưng không có gì bắt buộc phải có chúng.

**Nếu bạn đang phát triển skill này**
- `bash scripts/install-hooks.sh` một lần cho mỗi bản clone — gắn kiểm tra rò rỉ thành pre-commit hook.
- `bash scripts/audit.sh` trước khi push — cổng drift/rò rỉ/kiểm thử (cũng chạy trong CI trên mọi PR).
- Một thay đổi về phân loại phải đi **kèm** bài kiểm thử của nó (RULE 5).

<br>

---

<br>

## Tính năng

<table>
<tr>
<td width="33%" valign="top">

### Danh tính & Con người

- Tra cứu cá nhân — 50+ điểm dữ liệu
- Số điện thoại — nhà mạng, danh tiếng, liên hệ liên quan
- Email — tài khoản, dữ liệu rò rỉ, hạ tầng
- Tên người dùng — liệt kê 3000+ nền tảng
- Dấu vết nhà phát triển GitHub — hồ sơ, tổ chức, repo, commit, fork
- Tìm kiếm phụ đề, tiêu đề & lịch sử kênh YouTube (Filmot)
- Tìm bài đăng trên chín nền tảng mạng xã hội, ưu tiên nguồn miễn phí
- Tài khoản, lời mời và máy chủ Discord, dữ liệu rò rỉ theo ID (`/discord`)
- Các máy chủ backend mà trang gọi khi đang tải (`/api-map`)
- Thang khẳng định danh tính L1 chuỗi &rarr; L4 danh tính có tên; độ hiếm của handle giới hạn pivot username

</td>
<td width="33%" valign="top">

### Tên miền & Hạ tầng

- Liệt kê subdomain qua log CT
- Fingerprint CMS, CDN, analytics
- Pháp y DNS & WHOIS chuyên sâu/đảo ngược
- Phân tích lưu lượng & nhân khẩu học khán giả
- Giấy phép ICP &rarr; pháp nhân Trung Quốc + pivot tên miền anh em
- Xác thực & quy thuộc IBAN/tài khoản ngân hàng
- Quét thiết bị biên/VPN thụ động &rarr; khớp KEV + độ trễ vá
- Danh sách chặn Spamhaus qua HTTPS — đang bị liệt kê trên ZEN, AUTHBL, DBL, ZRD
- Bản đồ nhà cung cấp từ bằng chứng SPF/MX/NS/TXT/CNAME/chứng chỉ

</td>
<td width="33%" valign="top">

### Phân tích & Xác minh

- Tìm kiếm khuôn mặt (FaceCheck.id) & tìm ảnh ngược (TinEye)
- Pháp y hình ảnh (FotoForensics, Forensically)
- Định vị ảnh bằng AI (picarta.ai, GeoSpy)
- Pháp y metadata tài liệu/email
- Trích xuất danh tính từ Google Docs
- 100+ site paste & CSDL rò rỉ
- Phán định gắn dải khả năng, phủ 5W1H, ACH
- Rủi ro tổ chức theo lĩnh vực (mười lĩnh vực do nhà phân tích chấm)
- Chuỗi lưu giữ bằng chứng — bản chụp niêm phong, sổ lưu giữ, kiểm tra fixity
- Quy trình dựa trên nghiên cứu & vệ sinh đánh giá
- Actor Threat Score & Severity Tier Matrix (P1–P4)
- Quy trình ứng phó mối đe dọa mới nổi
- Tempo nhà vận hành (chỉ là manh mối) & 67 truy vấn hunt dạng liên kết
- REA 7.2.0 — kết quả đầy đủ từ REA (`--detail complete`), không để lại gì trong bộ nhớ đệm của REA
- Bàn giao hunt Yamato — 389 kỹ thuật ATT&CK &rarr; rule Hayabusa/Suzaku + hunt Senrigan (chỉ liên kết)

</td>
</tr>
<tr>
<td width="33%" valign="top">

### WiFi, Định vị & Vận tải

- Tra cứu SSID/BSSID qua Wigle.net
- W3W, Plus Codes, MGRS, Street View
- Theo dõi máy bay (ADS-B Exchange, Flightradar24)
- Theo dõi tàu biển (Marine Traffic, VesselFinder)
- Tra cứu VIN xe & nhận dạng biển số

</td>
<td width="33%" valign="top">

### Kiểm toán bảo mật

- Kiểm toán đám mây (AWS/GCP/Azure)
- Rà soát mã nguồn theo OWASP Top 10
- Kiểm tra CVE & lỗ hổng chuỗi cung ứng
- Kiểm toán prompt injection cho LLM/agent/MCP
- Baseline ghi log Windows — thiết lập kiểm toán & kích thước log theo từng nhu cầu telemetry

</td>
<td width="33%" valign="top">

### Báo cáo & Xuất dữ liệu

- INTSUM, bản tóm tắt điều hành, ngôn ngữ phổ thông
- DOCX kèm biểu đồ, sơ đồ, dòng thời gian
- Lưu/nạp workspace vụ việc
- Định dạng cho pháp lý, nhà báo, nhân sự, nhà phân tích mối đe dọa
- Che PII đảo ngược được để chia sẻ ra ngoài
- Bản đồ thẻ quan hệ — cá nhân, toàn cảnh mối đe dọa, nhà cung cấp
- Phát hiện chính, mức phơi bày đối tác, sự kiện đe dọa, "đã kiểm tra — không thấy gì"
- Gói IOC tuân thủ STIX 2.1, marking TLP 2.0
- Báo cáo hồ sơ mối đe dọa của actor — quy thuộc kèm khả năng, độ tin cậy, ý kiến bất đồng
- In "Windows audit setting" cho từng ưu tiên telemetry trong hồ sơ actor

</td>
</tr>
</table>

<br>

---

<br>

## Vòng đời vụ việc AEAD

Mọi cuộc điều tra đều đi qua bốn pha tự động:

```
                         ╭──────────────────────────────────────╮
                         │          VÒNG ĐỜI CASE AEAD          │
                         ╰──────────────────────────────────────╯

   ┌─── ACQUIRE ────────────────────────────────────────────────────────┐
   │  Thu thập dữ liệu thô qua /sweep, /query, /username, /phone, v.v. │
   │  Tìm kiếm cơ sở dữ liệu, liệt kê, ghi nhận khoảng trống thu thập  │
   └────────────────────────────────┬───────────────────────────────────┘
                                    ▼
   ┌─── ENRICH ─────────────────────────────────────────────────────────┐
   │  Mở rộng qua /branch, /crossref, /link-subjects, /signatures      │
   │  Phát hiện định danh dùng chung, lập bản đồ quan hệ               │
   └────────────────────────────────┬───────────────────────────────────┘
                                    ▼
   ┌─── ASSESS ─────────────────────────────────────────────────────────┐
   │  Chấm điểm qua /exposure, /threat-model, /validate, /coverage     │
   │  Chấm rủi ro, kiểm tra độ đầy đủ, chuỗi bằng chứng                │
   └────────────────────────────────┬───────────────────────────────────┘
                                    ▼
   ┌─── DELIVER ────────────────────────────────────────────────────────┐
   │  Đóng gói kết quả qua /report, /brief, /render, /workspace save   │
   │  Tự động lưu .md, .html, .json, .csv + bộ IOC                     │
   └────────────────────────────────────────────────────────────────────┘
```

> Chạy `/progress` bất cứ lúc nào để xem pha hiện tại và các tác vụ còn tồn.

<br>

### Sơ đồ quy trình

**Luồng công cụ &amp; skill đầu-cuối** — một lệnh gọi `/cti` chạy recall, tiếp nhận (intake), tái sử dụng Quarry (tùy chọn), thu thập, vòng làm giàu đa kiểu (mặc định tự duyệt pivot tính phí; `--review` để duyệt theo từng vòng), đánh giá và bàn giao qua cả hai lớp: 9 lệnh đã đăng ký và 60 kỹ thuật ở Lớp 1, cùng 117 `@tool` của harness trên `intel_engine` được vendor (backend claude, codex, omp hoặc bất kỳ backend tương thích OpenAI nào):

<div align="center">
<img src="assets/workflow-skills.svg" alt="Luồng công cụ và skill đầu-cuối của cti-expert — sơ đồ tuần tự qua cả hai lớp" width="900">
</div>

**Pipeline `/cti` · `/case` đầy đủ (AEAD)** — một vòng lặp đệ quy Acquire → Enrich → Assess → Deliver: mọi collector ghi lại kết quả theo từng lớp (một lớp thất bại có thể chạy lại, không bao giờ bị coi là "rỗng"), các pivot miễn phí có từ 25 hit trở xuống tự chạy, các pivot tính phí hoặc quá khổ đi qua `proposal.json` — tự duyệt ở chế độ AUTO mặc định, chờ phê duyệt khi dùng `--review` — và chỉ những kết quả liên kết chủ sở hữu mới trở thành seed mới:

<div align="center">
<img src="assets/workflow-case.svg" alt="Pipeline /case của cti-expert (AEAD)" width="820">
</div>

**Luồng `/webpivot` + tương quan + API key premium** — một nền tảng không cần key luôn chạy, cộng thêm ChongLuaDao, Validin và Webamon dùng key miễn phí; các engine tính phí chỉ tham gia khi key của chúng được đặt và `--free-only` / `no_spend` đang tắt; ngưỡng sử dụng chỉ cảnh báo chứ không bao giờ chặn, nên HTTP 402/429 của nhà cung cấp là giới hạn duy nhất:

<div align="center">
<img src="assets/workflow-apikeys.svg" alt="Quy trình /webpivot + tương quan + API key của cti-expert" width="820">
</div>

<sub>Nguồn: <a href="workflow-skills.puml"><code>workflow-skills.puml</code></a> · <a href="workflow-case.puml"><code>workflow-case.puml</code></a> · <a href="workflow-apikeys.puml"><code>workflow-apikeys.puml</code></a> — render bằng <a href="https://plantuml.com">PlantUML</a> ra <b>SVG</b> trong <a href="assets/"><code>assets/</code></a> (vector, nét ở mọi mức phóng to và không cần Git-LFS). Render lại sau khi sửa nguồn:</sub>

```bash
plantuml -tsvg -o assets workflow-case.puml workflow-apikeys.puml workflow-skills.puml
# thêm -tpng nếu cần bản raster cho slide
```

<sub>Xem thêm <a href="handbook/api-keys.md">hướng dẫn API key &amp; webpivot</a>.</sub>

<br>

---

<br>

## Tham chiếu lệnh

> Các bảng dưới đây là **lệnh quy ước** — toàn bộ vốn từ vựng kỹ thuật, dùng được sau khi skill đã nạp (qua `/cti` hoặc `/cti-expert`). 9 lệnh vào đã đăng ký (`/cti`, `/cti-recall`, `/cti-case`…) nằm ở [Bắt đầu nhanh](#bắt-đầu-nhanh) phía trên. Để có tham chiếu chuẩn xác nhất, xem **[SKILL.md](SKILL.md)**.

<details>
<summary><b>Acquire</b> — Các lệnh thu thập dữ liệu</summary>
<br>

| Lệnh | Mục đích |
|---------|---------|
| `/case [target]` | Pipeline đầy đủ — mọi kỹ thuật áp dụng được (**bí danh của `/cti`**; nên dùng `/cti`) |
| `/sweep [target]` | Trinh sát đa vector (cá nhân/tên miền/tổ chức/username/email/IP) |
| `/query [subject]` | 12-15 truy vấn dùng toán tử tìm kiếm nâng cao |
| `/username [handle]` | Liệt kê 3000+ nền tảng |
| `/phone [number]` | Tra cứu nhà mạng, danh tiếng, liên hệ liên quan |
| `/email-deep [email]` | Tài khoản, dữ liệu rò rỉ, hạ tầng |
| `/subdomain [domain]` | Log CT + liệt kê bị động |
| `/github-osint [target]` | Hồ sơ người dùng/tổ chức/repo GitHub, mã nguồn, commit, fork |
| `/filmot [mode] [query]` | Filmot — phụ đề/phụ đề tự động YouTube, tiêu đề (gồm video không công khai), tra cứu kênh và lịch sử đổi tên (cần key; chỉ là lần nhắc tới, không bao giờ quy kết) |
| `/social-search [text]` | Bài đăng công khai trên mạng xã hội có chứa handle, ví, tên miền hoặc số điện thoại; dùng nguồn miễn phí trước, chỉ dùng nguồn trả phí khi cần (chỉ là lần nhắc tới, không bao giờ quy kết) |
| `/discord [id\|invite\|name\|text]` | Tài khoản, lời mời hoặc máy chủ Discord; dùng nguồn miễn phí trước, thêm CordCat và DisDog khi có key (chỉ là manh mối, không bao giờ quy kết) |
| `/api-map [url]` | Máy chủ backend và đường dẫn mà trang gọi khi đang tải (mở trang một lần, không bấm, không gửi lại yêu cầu nào) |
| `/cld [target]` ⭐ | ChongLuaDao first-party cao cấp — xác minh URL/AI/IoC/breach/CVE; client chỉ kết nối tới CLD, CLD tải ở phía máy chủ (cần key) |
| `/threat-check [target]` | Tình báo mối đe dọa cho IP/tên miền/URL/hash — nguồn không cần key, danh sách chặn Spamhaus (ZEN/AUTHBL/DBL/ZRD) khi có key, Spamhaus Intelligence API làm dự phòng |
| `/free-feeds [target]` | Chỉ hai nguồn cục bộ: OpenPhish (tắt mặc định, `CTI_OPENPHISH_OPT_IN=1`) và Feodo Tracker — không hỏi nguồn uy tín khác |
| `/breach-deep [email]` | Tra cứu dữ liệu rò rỉ đa nguồn |
| `/breach-names [email]` | Tên và ngày các vụ rò rỉ từ XposedOrNot, không cần key (gửi địa chỉ cho bên thứ ba nên chỉ chạy khi bạn yêu cầu) |
| `/tor-history [ip]` | IP này có phải là relay Tor vào ngày đó không (có / không / không rõ) |
| `/traffic [domain]` | Xếp hạng phổ biến từ Tranco, thêm NetAPI Top 1M với `--netapi` |

</details>

<details>
<summary><b>Enrich</b> — Các lệnh mở rộng theo chiều ngang</summary>
<br>

| Lệnh | Mục đích |
|---------|---------|
| `/branch [data]` | Mở rộng ngang (email&rarr;username, username&rarr;email, v.v.) |
| `/crossref` | Phát hiện định danh dùng chung giữa các đối tượng |
| `/link-subjects [A] [B]` | Định nghĩa mối liên hệ giữa các đối tượng |
| `/show-connections` | Hiển thị các liên hệ đã ghi nhận |
| `/graph` | Bản đồ quan hệ đối tượng dạng ASCII đầy đủ |

</details>

<details>
<summary><b>Assess</b> — Các lệnh chấm điểm & xác minh</summary>
<br>

| Lệnh | Mục đích |
|---------|---------|
| `/exposure [target]` | Điểm rủi ro tổng hợp (0-100) |
| `/threat-model` | Dựng mô hình mối đe dọa từ các phát hiện |
| `/validate` | Xác minh chuỗi bằng chứng của phát hiện |
| `/coverage` | Kiểm tra độ đầy đủ của cuộc điều tra |
| `/c2pa [file]` | Đọc Content Credentials của ảnh hoặc video ngay trên máy (không có không chứng minh điều gì) |
| `/egress-report [case]` | Vụ việc đã để lộ gì về bạn: qua proxy hay trực tiếp, DNS, host và mức đánh giá |
| `/opsec` | Danh sách kiểm tra OPSEC cho vụ việc hiện tại |

</details>

<details>
<summary><b>Deliver</b> — Các lệnh tạo báo cáo</summary>
<br>

| Lệnh | Mục đích |
|---------|---------|
| `/report` | Báo cáo kỹ thuật INTSUM |
| `/report brief` | Bản tóm tắt điều hành |
| `/brief` | Bản tóm tắt bằng ngôn ngữ phổ thông |
| `/workspace save` | Lưu bền trạng thái workspace vụ việc (tiếp tục sau) |

</details>

<details>
<summary><b>Pivot & Tương quan hạ tầng web</b> — phân tích hạ tầng & cùng nhà vận hành</summary>
<br>

| Lệnh | Mục đích |
|---------|---------|
| `/webpivot [url]` | Trích xuất artifact favicon/tracker/ví/nhà vận hành SaaS &rarr; truy vấn pivot có xếp hạng (Shodan/FOFA/urlscan). Cờ: `--rank`, `--cert`, `--graph`, `--history`, `--whois` |
| `/rank-relations` | Chấm điểm + xếp hạng các quan hệ cùng nhà vận hành giữa các trang (tín hiệu có trọng số, đã lọc nhiễu, đã phân cụm) |
| `/cert-pivot [domain]` | Tìm các host khác phục vụ cùng chứng chỉ TLS + tên miền anh em trong SAN (không cần key; Shodan/Censys khi có key) |
| `/pivot-suggest` | Xếp hạng "nên pivot vào đâu tiếp theo" từ các phát hiện (cụm leet/biến thể/thời gian/tên miền, **pinyin CJK + Phồn thể + thân từ tên công ty**) |
| `/crypto-balance [addr]` | Số dư on-chain + dòng tiền trọn đời của một ví, định giá theo tỷ giá hiện hành |
| `/iban [value]` | Xác thực + phân tách một tài khoản ngân hàng (mod-97, tách BBAN, mã ngân hàng, tín hiệu mule) |
| `/email-hygiene [email]` | Chấm điểm tên miền email 0-100 + A-F (dùng một lần/MX/miễn phí/vai trò) |
| `/sensitive-paths [list]` | Phân loại danh sách Wayback/URL để tìm đường dẫn bị phơi bày (.git/.env/backup/config) |
| `/appliance-scan [domain\|ip]` | Fingerprint thiết bị biên/VPN thụ động &rarr; khớp CISA KEV + độ trễ vá sau một advisory đã xác minh; không bao giờ chạm vào mục tiêu. **CRITICAL** chỉ khi nhà phân tích xác nhận phiên bản, còn lại là TENTATIVE |
| `/suppliers <CASE> --subject <apex>` | Bản đồ nhà cung cấp của đối tượng từ dữ liệu thô đã lưu (token TXT, SPF, MX, NS, chuỗi CNAME, bên cấp chứng chỉ, metadata tài liệu) &rarr; `cases/<id>/suppliers.json`; là quan hệ của đối tượng, không bao giờ là liên kết nhà vận hành |

</details>

<details>
<summary><b>Trinh sát Trung Quốc / Sinophone</b> — giấy phép ICP, cơ quan đăng ký Trung Quốc, chỉ mục CN</summary>
<br>

| Lệnh | Mục đích |
|---------|---------|
| `/icp [domain\|serial]` | Giấy phép ICP &rarr; pháp nhân Trung Quốc đã đăng ký + số giấy phép; pivot đảo ngược **số sê-ri giấy phép** ra các tên miền anh em thuộc cùng một hồ sơ |
| `/cn-corp [name\|USCC]` | Chuỗi GSXT &rarr; TianYanCha/QCC/Aiqicha &rarr; 信用中国: người đại diện, cổ đông, công ty con, UBO, cờ trạng thái bị thu hồi |
| `/dork-sweep [t] --baidu` | Tầng Baidu — tầng 1&ndash;4 (Google/Bing/DDG) gần như không index nội dung hosted tại Trung Quốc |
| `/pivot-suggest --cjk` | Biến thể pinyin, Giản thể&harr;Phồn thể và thân từ tên công ty |

Các cơ quan đăng ký cần egress từ đại lục (TianYanCha/QCC/Aiqicha) được ghi nhận là **khoảng trống thu thập**, không bao giờ là vật cản.

</details>

<details>
<summary><b>Vệ sinh báo cáo</b></summary>
<br>

| Lệnh | Mục đích |
|---------|---------|
| `/redact [file]` | Biến thể báo cáo chia sẻ được — placeholder ổn định `[EMAIL_1]` + bản đồ JSON đảo ngược được (`.md`/`.json`/`.csv`). Opt-in; bộ xuất mặc định vẫn không bị che |
| `/hash-id [hash]` | Nhận diện thuật toán của một hash trước khi tra cứu — hash tệp hay dữ liệu đăng nhập |

</details>

<details>
<summary><b>Pipeline chuyên sâu &amp; Cơ sở tri thức</b> — tích hợp sẵn (vendored <code>intel_engine</code>)</summary>
<br>

Tích hợp sẵn trong skill dưới `intel_engine/` (`intel_engine/harness/`, `tools/`, `knowledge/`, `cases/`). `/backend` phân giải về SELF — không cần thiết lập. Cài phụ thuộc lớp sâu một lần: `uv venv && uv pip install -r requirements.txt`. Xem [connectors/intel-backend.md](connectors/intel-backend.md).

| Lệnh | Mục đích |
|---------|---------|
| `/backend` | Phát hiện backend và báo tầng — Tier 1 (MCP có kiểu) → Tier 2 (CLI) → Tier 3 (không trạng thái). `/backend check` hiển thị toàn bộ dấu vết phân giải |
| `/kb [query]` | Truy vấn cơ sở tri thức dùng chung — thống kê, tra cứu thực thể/cụm/chỉ báo dùng chung, sổ nhà vận hành đã xác nhận |
| `/recall [seed]` | *"Mình đã gặp cái này chưa?"* — đối chiếu một seed với mọi vụ việc trước đó trước khi thu thập |
| `/risk [case]` | Chấm điểm các host của một vụ việc theo cờ đỏ NRD / hosting chống đạn / đường tiền |
| `/reverse-whois [email\|name]` | Reverse-WHOIS một registrant → chỉ giữ các pivot giá trị cao (đã lọc privacy/hàng loạt) |
| `/cert-overlap [d1 d2 …]` | Phán định cùng nhà vận hành qua TLS/SAN có nhận thức KB, trên nhiều tên miền |
| `/reference [check\|add\|list]` | Sổ kiểm soát dương tính giả — fingerprint BENIGN vs SIGNAL |
| `/harness [open\|continue\|status]` | Điều phối toàn vụ việc do agent dẫn dắt — bền vững, có phiên bản, xuyên vụ việc cho tới khi hội tụ; **tự động nâng cấp trong `/case`** (ưu tiên không-key) |
| `/graph --render` | IntelGraph kết xuất đồ thị vụ việc chất lượng xuất bản → PNG/SVG |
| `/report pdf` | IntelReport kết xuất một bản đánh giá bằng pandoc → PDF/DOCX chỉn chu |
| `/binary [file\|url]` | Trích xuất IOC tĩnh từ APK/exe lừa đảo (chứng chỉ ký, package, host C2, ví) → gộp cụm với hạ tầng web |

Mọi lệnh backend đều điều phối qua `scripts/backend/intel.py` ở Tier 2 (hoặc công cụ MCP có kiểu ở Tier 1); nếu vắng mặt → chúng hạ xuống thành một ghi chú.

</details>

<br>

---

<br>

## Cấp độ kỹ năng

Mật độ thông tin đầu ra và mức tự động hóa thích ứng theo trình độ của bạn. **Chuyển cấp bất cứ lúc nào — kết quả đầu ra thay đổi ngay lập tức:** `/novice` vào cấp Người mới, `/novice off` cho bạn cấp Chuyên gia, và Người hành nghề là mặc định ở giữa.

<table>
<tr>
<th width="33%">Người mới</th>
<th width="33%">Người hành nghề</th>
<th width="33%">Chuyên gia</th>
</tr>
<tr>
<td valign="top">

Chế độ ít thuật ngữ, hướng dẫn từng bước, mẫu dựng sẵn cho thẩm định, kiểm tra lý lịch, rà soát bảo mật.

**Chuyển cấp:** `/novice`

**Thử ngay:** `/flow person`, `/flow domain`, `/template list`

</td>
<td valign="top">

Toán tử tìm kiếm nâng cao, mở rộng pivot thủ công, mô hình mối đe dọa tùy chỉnh, quy trình có hướng dẫn kèm giải thích.

**Chuyển cấp:** mặc định — không cần lệnh

**Thử ngay:** `/query [target]`, `/branch [data]`, `/crossref`, `/threat-model`

</td>
<td valign="top">

Truy cập kỹ thuật thô, tự gán trọng số bằng chứng, xử lý phát hiện CONTESTED, truy vấn cơ sở dữ liệu trực tiếp.

**Chuyển cấp:** `/novice off`

**Thử ngay:** `/username [handle]`, `/email-deep [email]`, `/secrets [target]`, `/threat-check [target]`

</td>
</tr>
</table>

<br>

---

<br>

## Danh mục kỹ thuật

<details>
<summary><b>60 kỹ thuật</b> — nhấn để mở toàn bộ danh mục</summary>
<br>

| Kỹ thuật | Phạm vi | Cần API key? |
|-----------|----------|-------------------|
| `fx-metadata-parsing.md` | EXIF, header email, pháp y tài liệu | Không |
| `fx-image-verification.md` | Tính xác thực, nguồn gốc, tìm ảnh ngược | Không |
| `media-vision-analysis.md` | Nội dung bằng chứng ảnh / tài liệu / audio-video — OCR, logo, địa danh, khuôn mặt, bản chép lời → seed mới | Tùy chọn (vision + transcription cần Gemini key qua `multix`) |
| `fx-breach-discovery.md` | Liệt kê CSDL rò rỉ + site paste | Tùy chọn (HIBP bulk, DeHashed trả phí) |
| `fx-http-fingerprint.md` | Phân tích chữ ký HTTP, fingerprint máy chủ | Không |
| `fx-leak-monitoring.md` | Tự động giám sát rò rỉ và dữ liệu bị lộ | Hỗn hợp (IntelligenceX/Shodan trả phí) |
| `fx-dns-cert-history.md` | Lịch sử DNS + dòng thời gian chứng chỉ SSL/TLS | Không |
| `fx-document-forensics.md` | Tác giả PDF/Office, chuỗi tạo lập, nội dung ẩn | Không |
| `fx-network-mapping.md` | Cấu trúc mạng, dựng đồ thị thực thể | Không |
| `username-osint.md` | Liệt kê 3000+ nền tảng | Không |
| `phone-osint.md` | Tra cứu nhà mạng, VoIP, FreeCNAM, WhoCalld | Không |
| `email-osint.md` | Điều tra email chuyên sâu, lịch sử rò rỉ | Không |
| `people-records-global.md` | Hồ sơ dân sự, tòa án, cử tri và doanh nghiệp công khai theo khu vực để đối chứng một tuyên bố danh tính; nghiệp vụ tra sổ đăng ký (định niên bằng số hồ sơ, sổ đăng ký từ chối truy cập, kết quả âm tính); Việt Nam: bản án, cấu trúc số định danh, sổ thuế | Phần lớn không (một số sổ đăng ký cần tài khoản miễn phí hoặc thu phí theo bản ghi) |
| `threat-intel.md` | GreyNoise, AbuseIPDB, OTX, VirusTotal, CIRCL CVE, NVD | Tùy chọn (key miễn phí VT/URLScan) |
| `web-traffic-analysis.md` | Ước lượng qua SimilarWeb, Semrush | Không |
| `domain-advanced.md` | Log CT, Amass, Subfinder, liệt kê bị động | Không |
| `social-media-platforms.md` | Twitter/X, Discord, Strava, BlueSky, ShareTrace, Reddit, Instagram, TikTok, Telegram | Một phần (CordCat, DisDog cần key) |
| `image-forensics-and-face-search.md` | FaceCheck.id, TinEye, FotoForensics, Forensically, picarta.ai, GeoSpy, Pic2Map | Không |
| `blockchain-investigation.md` | Blockchair, Etherscan, WalletExplorer, OXT.me, Chainabuse, Breadcrumbs | Tùy chọn (Etherscan API cho truy vấn hàng loạt) |
| `drainer-investigation.md` | Trang wallet-drainer — bề mặt trang Web3 → mẫu drainer nghi vấn → manh mối cấp kit, không bao giờ là tên kẻ vận hành | Không |
| `fiat-payment-osint.md` | IBAN mod-97 + phân tách BBAN, BIC, VietQR/NAPAS BIN, BIN thẻ, pivot tái dùng tài khoản | Không |
| `china-recon.md` | Giấy phép ICP, GSXT/信用中国/TianYanCha/QCC/Aiqicha, USCC, Quake/ZoomEye/FOFA, dork Baidu, biến thể CJK | Một phần (chỉ mục CN cần key miễn phí; site tổng hợp cần egress CN) |
| `transport-tracking.md` | ADS-B Exchange, Flightradar24, Marine Traffic, VesselFinder, giải mã VIN | Không |
| `darknet-investigation.md` | Ahmia.fi, onionsearch, DarknetLive, ransomwatch | Không |
| `advanced-geolocation-techniques.md` | W3W, Plus Codes, MGRS, Overpass Turbo | Không |
| `wifi-ssid-osint.md` | Định vị SSID/BSSID qua Wigle.net | Tài khoản miễn phí (Wigle API) |
| `web-dns-forensics.md` | Zone transfer, GitHub, Telegram, WHOIS | Tùy chọn (WHOIS API) |
| `scam-check.md` | Xác minh tên miền lừa đảo/phishing | Không |
| `ioc-export.md` | Xuất IOC (STIX 2.1, danh sách phẳng) | Không |
| `cloud-audit.md` | Kiểm toán IAM, mạng, compute trên AWS/GCP/Azure | Không |
| `dependency-audit.md` | CVE, chuỗi cung ứng, bảo mật CI/CD | Không |
| `disk-forensics.md` | Sleuth Kit, file carving, phục hồi tang chứng | Không |
| `incident-triage.md` | NIST 800-61, cô lập, trích xuất IOC | Không |
| `owasp-audit.md` | Rà soát mã nguồn theo OWASP Top 10 | Không |
| `prompt-injection-audit.md` | Đánh giá bảo mật LLM/agent/MCP | Không |
| `fx-visitor-intelligence.md` | Thống kê khách truy cập, tech stack, phân tích địa lý | Không |
| `fx-social-topology.md` | Dựng và phân tích đồ thị xã hội | Không |
| `fx-geolocation.md` | GPS, W3W, Plus Codes, MGRS, Street View | Không |
| `secret-scanning.md` | Phát hiện credential/secret trong mã nguồn | Tùy chọn (GitHub token cho GitDorker) |
| `github-osint.md` | Trinh sát hồ sơ, tổ chức, repo, mã nguồn, commit, fork và cộng tác trên GitHub | Tùy chọn (GitHub token để nâng giới hạn API) |
| `fx-email-header-analysis.md` | Phân tích header email, SPF/DKIM | Không |
| `fx-edge-appliance-recon.md` | Fingerprint thiết bị biên/VPN → danh mục CISA KEV/CVE + ma trận rủi ro cổng + suy luận độ trễ vá thụ động (uptime trong chỉ mục quét → "không khởi động lại từ", bản build công bố → độ trễ sau một advisory đã xác minh) | Không (Shodan/Censys tùy chọn) |
| `fx-saas-identity-recon.md` | Tenancy SaaS (DNS-TXT) + fingerprint IdP + phát hiện API/GraphQL/spec | Không |
| `fx-supplier-exposure.md` | Bản đồ nhà cung cấp từ bằng chứng DNS/mail/cert/tài liệu đã thu thập (`wp_suppliers.py` → `cases/<id>/suppliers.json`) + rủi ro bên thứ ba theo từng nhà cung cấp: vụ rò rỉ công khai, KEV trong sản phẩm của nhà cung cấp, nhiễm stealer trong nhân sự nhà cung cấp. Nhà cung cấp là một mối quan hệ của đối tượng, không bao giờ là liên kết operator | Không |
| `web-pivot.md` | Pivot hạ tầng web — favicon mmh3, artifact tracker/ví/nhà vận hành SaaS → pivot có xếp hạng | Tùy chọn (key premium nâng tầng truy cập) |
| `whois-universal.md` | Chuỗi WHOIS toàn cầu đa TLD — gTLD/ccTLD (.vn/.th/.sg/.kr), đảo ngược & lịch sử | Tùy chọn (Whoxy/WhoisXML cho tra ngược/lịch sử) |
| `web-collection.md` | Thu thập web thích ứng — tải tĩnh → kết xuất Camofox → leo thang Cloudflare | Không |
| `camofox-browser.md` | Thu thập bằng trình duyệt tương tác — CLI Camofox, ảnh chụp cây accessibility, screenshot làm bằng chứng | Không |
| `agentflow-enrichment.md` | Điều phối làm giàu song song theo DAG cho 3+ đối tượng | Không |
| `microsoft-tenant-recon.md` | Trinh sát tenant M365/Azure — tenant ID, liên kết liên thông, MDI, SharePoint | Không |
| `stealer-log-analysis.md` | Phân loại nhật ký infostealer — định danh họ mã độc, phân tích nạn nhân vs. nhà vận hành, tương quan chéo nhiều nhật ký, IOC | Không |
| `fx-dork-sweep.md` | Quét dork không cần xác thực — hệ sinh thái Telegram, host tài liệu, nhóm filetype | Không |
| `fx-document-leak-hunt.md` | Truy tìm tài liệu rò rỉ trên 18 nền tảng kèm phân loại mức nghiêm trọng | Không |
| `phishing-domain-survival.md` | Chiến lược đăng ký/DNS → đăng ký-độc-hại vs bị-xâm-nhập + triển vọng sống sót (eCrime 2026 "Built to Last?") | Không |
| `clickfix-clipboard-hijack.md` | Phát hiện cướp clipboard ClickFix / PasteJacking + giải mã `-enc` → IOC C2 (eCrime 2026 "PasteJacked") | Không |
| `visibility-aware-html.md` | Biểu mẫu đăng nhập ẩn / liên kết khác-nguồn / văn bản thương hiệu ngoài màn hình (eCrime 2026 "Visibility-Aware HTML Analysis") | Không |
| `apk-permission-scope.md` | Chấm điểm phạm vi quyền APK — tổ hợp quyền gian lận trên-thiết-bị, năng lực≠tội trạng (eCrime 2026 "The 'Allow' Reflex") | Không |
| `kit-template-attribution.md` | Vân tay cấu trúc kit/mẫu lừa đảo + độ tương đồng; mẫu thương phẩm bị xếp là nhiễu (eCrime 2026 quy thuộc cấu trúc cây) | Không |
| `renderer-confirmation.md` | Xác nhận cấp renderer cho ClickFix + khả kiến (clipboard lúc chạy / ẩn theo computed-style → dung hòa); renderer tùy chọn (eCrime 2026 PasteJacked + Visibility-Aware HTML) | Không |
| `phishtrace-dynamic-features.md` | Mô tả lừa đảo từ dấu vết lúc chạy → phán quyết + IOC rò rỉ; dấu vết mỏng trên trang bị gắn cờ = cloaked (eCrime 2026 "PhishTrace") | Không |

</details>

<br>

---

<br>

## Định dạng báo cáo

Bạn không bao giờ phải yêu cầu kết xuất. Mọi lệnh `/report`, `/brief` và `/case` đều tự ghi ra trọn bộ — một trang web tương tác để khám phá vụ việc, cộng với các tệp máy đọc được cho công cụ và bằng chứng. Cần chia sẻ báo cáo ra ngoài đội của bạn? Thêm `--redact` và PII sẽ được thay bằng placeholder ổn định (và có thể đảo ngược lại sau).

<table>
<tr>
<td width="50%" valign="top">

### 🌐 Báo cáo HTML tương tác — *bản bạn sẽ thực sự đọc*

Một tệp duy nhất, tự chứa — không cần internet, không cần máy chủ, mở được trên mọi trình duyệt.

- **Bảng điều khiển** — KPI, đồng hồ đo mức phơi bày, và biểu đồ tròn / cột / vành khuyên
- **Đồ thị thực thể** — kéo, thu phóng, và nhấn vào bất kỳ node nào để xem chi tiết
- **Hạ tầng & dòng thời gian** — bản đồ cấu trúc mạng cùng lịch sử sự kiện tương tác
- **Chỉ báo & Selector** — mọi IOC, liên hệ, handle và ví, kèm quy thuộc đối tượng ↔ nạn nhân
- **Điều hướng** — tìm kiếm toàn cục, menu theo hạng mục, giao diện sáng / tối, in ra PDF

</td>
<td width="50%" valign="top">

### 📄 Markdown · JSON · CSV · gói IOC — *cho công cụ & bằng chứng*

Cùng một vụ việc, ở những định dạng mà công cụ khác đọc được.

- **Markdown** — bản báo cáo viết: INTSUM, tóm tắt điều hành, ngôn ngữ phổ thông, hoặc pháp lý
- **JSON** — dữ liệu vụ việc có cấu trúc để nạp vào pipeline và các công cụ khác
- **CSV** — phát hiện và chỉ báo, sẵn sàng cho bảng tính hoặc SIEM
- **Gói IOC** — STIX 2.1, danh sách phẳng, CSV và JSONL của mọi selector
- **Word (.docx) / PDF** — chọn tại lời nhắc (lựa chọn **a**/**b**/**d**) hoặc `/report legal`; trang bìa, mục lục, biểu đồ

</td>
</tr>
</table>

**Mỗi biến thể báo cáo chỉ là một lệnh** — bộ dữ liệu nền luôn được lưu (`.md` · `.json` · `.csv` · gói IOC: `.stix.json`/`.txt`/`.csv`/`.jsonl`) ở mọi lượt `/report`, `/brief` và `/case`, sau đó bạn được hỏi muốn xuất báo cáo trình bày nào: **(a) PDF · (b) DOCX · (c) HTML · (d) tất cả**; khi HTML nằm trong các lựa chọn, một xác nhận thêm cho thấy **Blueprint** Archify sẽ nhúng gì (`cti_archify.py --plan`) và cho bạn chọn Auto / force / off trước khi tệp được ghi (`--yolo`/luồng tự động bỏ qua cả hai lời nhắc và mặc định HTML với Blueprint ở Auto). Các biến thể dưới đây chọn một định dạng hoặc một đối tượng người đọc cụ thể:

| Lệnh | Định dạng | Phù hợp nhất cho |
|---------|--------|----------|
| `/report html` · chọn **c**/**d** | HTML tương tác *(sản phẩm bàn giao chính)* | Tất cả mọi người — từ nhà phân tích đến lãnh đạo |
| `/report` | INTSUM kỹ thuật (Markdown) | Nhà phân tích, đội bảo mật |
| `/report brief` | Bản tóm tắt điều hành | Người ra quyết định, ban quản lý |
| `/brief` | Bản tóm tắt bằng ngôn ngữ phổ thông | Các bên liên quan không chuyên kỹ thuật |
| `/report legal` | Định dạng bằng chứng pháp lý *(mặc định tất cả: PDF + DOCX + HTML)* | Luật sư, đội tuân thủ |
| `/report journalist` | Nặng về trích dẫn nguồn | Phóng viên, cơ quan truyền thông |
| `/report json` · `/report csv` | Xuất JSON · CSV | Pipeline, bảng tính, SIEM |
| `/report ioc` | Gói IOC / selector (STIX 2.1 · danh sách phẳng · CSV) | Nạp vào SIEM / TIP, chia sẻ tình báo mối đe dọa |
| `/report docx` · `/report pdf` · chọn **a**/**b**/**d** | Tài liệu Word / PDF *(biểu đồ, trang bìa, mục lục)* | Chia sẻ chính thức |
| `/cti-report <ID>` | **Báo cáo house** — PDF/DOCX biên tập ghép từ thư mục vụ việc *(biểu đồ, ảnh chụp trang đích, hồ sơ, Phụ lục A–E)* | Sản phẩm bàn giao chỉn chu, đạt chuẩn xuất bản |

<sub>Được tạo bởi <code>scripts/build_report_data.py</code> (JSON báo cáo) · <code>scripts/generate-cti-html.py</code> (HTML) · <code>scripts/generate-cti-iocs.py</code> (IOC) · <code>scripts/generate-cti-docx-hybrid.py</code> (DOCX dashboard) · <code>intel_engine/tools/house_report.py</code> + <code>intel_engine/IntelReport</code> (PDF/DOCX house)</sub>

<br>

---

<br>

## Kiến trúc

<details>
<summary><b>Cấu trúc dự án</b> — nhấn để mở rộng</summary>
<br>

cti-expert là **một skill, hai lớp** — một *bộ thu thập* diện rộng cộng với một *pipeline chuyên sâu* tự chứa, được vendor sẵn. `STRUCTURE.md` là bản đồ chuẩn xác.

```
cti-expert/
├── SKILL.md                    The single skill entrypoint — commands & tradecraft
├── README.md                   This file  ·  README.vi.md · README.zh-CN.md
├── STRUCTURE.md                Authoritative layout + anti-drift rules
├── AGENTS.md                   Cross-agent runtime contract (every AGENTS.md-aware coding agent)
├── CLAUDE.md                   Contributor rules (loads only when building the repo)
│
├── commands/                   9 registered slash commands — work from a cold prompt
│   ├── cti.md                  /cti — the entry point, routes by target type
│   ├── cti-recall.md · cti-case.md · cti-pivot.md · cti-cluster.md
│   └── cti-check.md · cti-report.md · cti-status.md · cti-proxy.md
│
│  ── LAYER 1 · Broad collector — cti-expert's own tools ──────────────
├── scripts/                    Collectors, backend dispatcher, report generators
│   ├── backend/                backend.py (tier resolver) · intel.py (T2 CLI dispatch)
│   ├── webpivot/               pivot_extract · cert_pivot · wayback_* · rank_relations …
│   ├── osint/                  18 keyless-first CLIs behind the SKILL.md commands — hash_id · vuln_check · username_enum · phone_osint · github_osint · reputation_check · cn_recon · kb_crossref · case_drift …
│   ├── build_report_data.py    Case dir → REPORT.json (deterministic report bridge)
│   ├── generate-cti-html.py    Interactive, offline, self-contained HTML report
│   ├── generate-cti-iocs.py    IOC / selector export (STIX 2.1 · flat · CSV · JSONL)
│   ├── generate-cti-docx-hybrid.py   Dashboard DOCX/PDF (charts, diagrams, cover page)
│   ├── iban_analyze.py · redact.py · stealer_log_parse.py · pivot_orchestrator.py
│   ├── register.sh · register_agents.py   /cti for Claude Code · every other coding agent
│   ├── install.sh · install.ps1      All-in-one cross-platform installer
│   ├── autoupdate.py           Background re-install + smoke test when due (daily; CTI_AUTOUPDATE=0 off)
│   └── audit.sh · leakcheck.sh · install-hooks.sh   Drift · leak · pre-commit gates
│
├── techniques/                 60 collection techniques (the OSINT tradecraft)
├── handbook/                   Pivot artifacts, API keys, operator queries, analytic standards
├── engine/                     Case data-model design docs (schema, findings, pivot logic)
├── analysis/ · validation/     Pattern & exposure engines · QA + coverage matrices
├── experience/                 UX — skill tiers, guided flows, case templates
├── workflows/ · guides/        Professional use-case guides · worked walkthroughs
├── connectors/                 intel-backend · Maltego · Notion · Obsidian export
│
│  ── LAYER 2 · Deep pipeline — vendored, self-contained ──────────────
└── intel_engine/               Collect → Correlate → Assess pipeline + knowledge base
    ├── harness/                Pipeline brain — orchestrator.py · mcp_server.py · tools.py (117 @tool)
    ├── tools/                  intel.py (deterministic pipeline) · house_report*.py · case_state · kb/ (KB + correlation)
    ├── WebPivot/               Canonical collector — pivot_extract · wp_* vendor clients · enrich_live
    ├── IntelGraph/             Publication-quality case-graph rendering (PNG/SVG)
    ├── IntelReport/            Pandoc render of the composed house report → PDF/DOCX
    ├── IntelAnalysis/          Correlation, attribution, confidence calibration
    ├── IntelShare/             MISP export · stage · publish (two separate decisions)
    ├── Engage/                 Login detection · synthetic persona · gated members-area harvest
    ├── BinaryPivot/            Static IOC extraction from a scam APK / exe · ANY.RUN lookup + gated submit
    └── knowledge/ · cases/     Local runtime data — gitignored, never committed
```

</details>

<br>

---

<br>

## Quy trình chuyên nghiệp

| Quy trình | Đối tượng | Tệp |
|----------|----------|------|
| **Xác minh nguồn tin báo chí** | Phóng viên, người kiểm chứng | `workflows/wf-journalist.md` |
| **Sàng lọc nhân sự** | Chuyên viên nhân sự, nhà tuyển dụng | `workflows/wf-hr-screening.md` |
| **Tình báo mối đe dọa mạng** | Nhà phân tích bảo mật, đội IR | `workflows/wf-threat-analyst.md` |
| **Ứng phó mối đe dọa mới nổi** | Nhà phân tích CTI trả lời một trigger CVE, advisory, chiến dịch hoặc actor | `workflows/wf-emerging-threat.md` |
| **Thám tử tư** | Thám tử có giấy phép, đội pháp chế | `workflows/wf-private-investigator.md` |

> Kích hoạt bằng `/flow [type]` để có lời nhắc hướng dẫn tương tác.

<br>

---

<br>

## Công bố plugin — nó chạy, gửi và tải những gì

Cài CTI Expert như một plugin (hoặc clone nó) mang lại cho Claude Code những thứ sau. Không gì ở đây chạy cho tới khi bạn gọi một lệnh, bắt đầu một phiên hoặc phê duyệt một lệnh gọi công cụ — trừ việc cập nhật tự động, được khởi động ở chế độ nền mỗi ngày một lần bởi lúc bắt đầu phiên, một lệnh hoặc MCP server (xem bên dưới; `CTI_AUTOUPDATE=0` để tắt).

**Tiến trình cục bộ nó khởi động**

- **Hook** (`hooks/hooks.json`, đều là `python3`):
  - `leakguard.py` — trước `Write` / `Edit` / `NotebookEdit`, chặn một lần ghi sẽ đưa dữ liệu vụ việc (e-mail kẻ vận hành, tên miền vụ việc, ID vụ việc) vào một tệp được theo dõi.
  - `actionguard.py` — trước `Bash` và các lệnh gọi MCP tool, hỏi xác nhận cho hành động ra ngoài (kích nổ trong sandbox, tạo tài khoản, xuất bản MISP).
  - `sessionguard.py` — khi bắt đầu phiên, báo backend tier nào khả dụng, số MCP tool có thay đổi không, kết quả lần cập nhật tự động gần nhất, và khởi động một lần cập nhật khi đến hạn. Nó ghi `intel_engine/MEMORY/hook_state.json`.
- **MCP server** `intel` — `intel_engine/harness/mcp-server`, một shim bash chạy `mcp_server.py` (stdio JSON-RPC) dưới venv của skill. Nó chỉ chạy cục bộ.
- **Script** dưới `scripts/` và `intel_engine/` mà skill bảo Claude chạy (thu thập, cơ sở tri thức, kết xuất báo cáo). `scripts/install.sh` cài gói Python bằng uv và pip, trình duyệt Camofox từ npm, và có thể thêm các binary tùy chọn (pandoc, Graphviz, Node.js). Nó chạy khi bạn chạy nó, và qua việc cập nhật tự động.
- **Cập nhật tự động** — `scripts/autoupdate.py`, được kiểm tra bởi hook SessionStart, bộ điều phối `scripts/backend/intel.py` và MCP server. Khi đến hạn (24 giờ sau lần chạy tốt gần nhất, 6 giờ sau lần thất bại) nó chạy lại trình cài đặt với các nhóm tùy chọn máy này đang dùng, rồi `scripts/smoke-test.sh` khi có script đó và Bash, ở chế độ nền với mức ưu tiên thấp, giới hạn 3 giờ. Nó không bao giờ cập nhật mã của chính skill. Log trong `intel_engine/MEMORY/autoupdate/`, trạng thái trong `intel_engine/MEMORY/autoupdate.json`; `CTI_AUTOUPDATE=0` để tắt.

**Đích mạng — chỉ cho mục tiêu bạn đưa vào**

- **Chính mục tiêu** — các trang, bản ghi DNS và chứng chỉ TLS của tên miền, URL hoặc IP đang điều tra. Một mục tiêu thù địch chỉ được tải theo cách thụ động hoặc qua proxy bạn đã cấu hình.
- **Nguồn công khai không cần key** — certificate transparency (crt.sh), RDAP/WHOIS (endpoint WHOIS của ChongLuaDao cho `.vn`), Internet Archive Wayback Machine, passive DNS (CIRCL, HackerTarget), AlienVault OTX, tìm kiếm urlscan.io, CIRCL cve-search và NVD, Shodan InternetDB, GLEIF, Tranco, tìm kiếm mã nguồn trang của ScanMalware (`CTI_SCANMALWARE=0` để tắt), kho lưu trữ Reddit PullPush (`CTI_PULLPUSH=0` để tắt), abuse.ch Feodo Tracker, Tor Metrics (ExoneraTor, Onionoo), keyserver PGP, các blockchain explorer công khai, các container registry công khai, và các công cụ tìm kiếm mà `search_pivot` truy vấn. Khi có cấu hình proxy, tra cứu DNS đi qua proxy đến DNS-over-HTTPS của Google và Cloudflare. Chỉ hỏi khi bạn yêu cầu: XposedOrNot (`/breach-names`), NetAPI Top 1M (`/traffic --netapi`) và OpenPhish (`CTI_OPENPHISH_OPT_IN=1`).
- **Nhà cung cấp cần key — chỉ khi bạn thêm key vào `.env`**. Mỗi bên chỉ nhận selector bạn đang pivot. [`scripts/apikeys/registry.json`](scripts/apikeys/registry.json) ánh xạ key với thứ chúng mở khóa. Gồm ANY.RUN, Censys, Cert Spotter, ChongLuaDao, UK Companies House, DNSlytics, Filmot, FOFA, GrayHatWarfare, Hudson Rock, Hunter.how, Intelligence X, IPinfo, Monid (chuyển nội dung tìm kiếm tới nhà cung cấp đứng sau từng endpoint), Netlas, OpenCorporates, OSINT Industries, CIRCL Passive DNS, PublicWWW, Quake, Quarry, SecurityTrails, SerpApi, Shodan, SocialListeningAPI, Spamhaus (danh sách chặn qua HTTPS và Intelligence API), Telegram (tài khoản nghiên cứu của chính bạn), THINKPOL, urlscan.io, Validin, VirusTotal, AbuseIPDB, Webamon, WhoisXML, WiGLE và ZoomEye. `--free-only` (hoặc `no_spend` trong phạm vi vụ việc) tắt mọi lệnh gọi tính phí.
- **Nguồn cập nhật — chỉ qua trình cài đặt** (của bạn hoặc của việc cập nhật tự động): PyPI, npm, nodejs.org, go.dev và Go module proxy, GitHub releases và public-suffix list; mỗi archive tải về đều được kiểm tra với checksum upstream công bố.
- **Hành động ra ngoài có cổng chặn** — kích nổ mẫu trong ANY.RUN hoặc Webamon, tạo tài khoản trên mục tiêu (`engage_account`, có thể dùng dịch vụ email tạm hoặc SMS công khai), và đẩy hoặc xuất bản lên MISP. Mỗi công cụ từ chối nếu không có xác nhận rõ ràng, và `actionguard.py` hỏi lại lần nữa.

**Những gì nó không bao giờ làm**: không telemetry, không analytics, và không gửi gì cho tác giả. API key được đọc từ môi trường của bạn hoặc `.env` bị gitignore và chỉ đi tới đúng nhà cung cấp của nó. Dữ liệu vụ việc ở lại trên đĩa: trong bản clone dưới `intel_engine/cases/`, `intel_engine/knowledge/` và `intel_engine/MEMORY/`, đều bị gitignore; trong bản cài plugin dưới data root `~/.config/cti-expert/` (hoặc `$CTI_DATA_HOME`), được liên kết từ các đường dẫn đó.

<br>

## Đạo đức & Sử dụng có trách nhiệm

> **Skill này chỉ dành cho nghiên cứu hợp pháp và điều tra bảo mật chuyên nghiệp.**

<table>
<tr>
<th>Được phép</th>
<th>Bị cấm</th>
</tr>
<tr>
<td valign="top">

- Kiểm chứng thông tin & xác minh nguồn tin báo chí
- Sàng lọc lý lịch nhân sự (có sự đồng ý)
- Nghiên cứu bảo mật doanh nghiệp & tình báo mối đe dọa
- Kiểm thử xâm nhập & kiểm toán bảo mật được ủy quyền
- Điều tra pháp lý/tuân thủ
- Giám sát danh tiếng cá nhân (tự tra cứu)

</td>
<td valign="top">

- Doxxing, quấy rối, hoặc theo dõi rình rập
- Giám sát trái phép
- Kỹ thuật xã hội hoặc gian lận
- Xâm phạm quyền riêng tư
- Hoạt động phạm pháp

</td>
</tr>
</table>

**Bạn chịu trách nhiệm cho mọi cách sử dụng skill này.** Hãy tuân thủ luật pháp, quy định địa phương và điều khoản dịch vụ của từng nền tảng. Luôn tôn trọng quyền riêng tư và ranh giới đồng thuận.

<br>

---

<br>

## Đóng góp

Chúng tôi hoan nghênh các đóng góp nghiên cứu, kỹ thuật mới và cải tiến quy trình.

<details>
<summary><b>Hướng dẫn đóng góp</b></summary>
<br>

**Thêm kỹ thuật:**
1. Tạo `techniques/fx-[name].md` với mô tả phương pháp, danh sách công cụ miễn phí, giới hạn

**Cải tiến quy trình:**
1. Ghi tài liệu trong `workflows/` kèm tiêu chí thành công

**Quy trình pull request:**
1. Fork và tạo nhánh tính năng: `git checkout -b feature/technique-name`
2. Ghi lại thay đổi trong SKILL.md và README.md
3. Kiểm thử trên ít nhất 3 mục tiêu thực tế
4. Gửi PR kèm mô tả

**Báo lỗi:** Mở issue kèm kết xuất lệnh, môi trường và loại mục tiêu.

</details>

<br>

---

<br>

## Giấy phép

**Giấy phép MIT** + Phụ lục Sử dụng có Đạo đức

Bạn được tự do sử dụng, chỉnh sửa và phân phối skill này theo giấy phép MIT, với điều kiện giữ nguyên ghi nhận tác giả gốc, tuân thủ các hướng dẫn sử dụng có đạo đức ở trên, và ghi rõ mọi bản phái sinh.

Xem [LICENSE](LICENSE) để đọc toàn văn.
Tài liệu của bên thứ ba, giấy phép của chúng và các thông báo bắt buộc được liệt kê trong [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

<br>

---

<br>

## 🙏 Lời cảm ơn & Ghi nhận

CTI Expert đứng trên vai của cộng đồng mã nguồn mở và các nhà cung cấp dữ liệu miễn phí vì lợi ích cộng đồng. Xin gửi lời cảm ơn to lớn đến mọi dự án, nhà cung cấp và API miễn phí dưới đây — skill này đơn giản là sẽ không tồn tại nếu thiếu công sức của các bạn. *(Việc liệt kê ở đây không hàm ý liên kết hay chứng thực; hãy luôn tôn trọng điều khoản dịch vụ của từng nhà cung cấp.)*

| Hạng mục | Dự án & dịch vụ miễn phí chúng tôi tri ân |
|----------|---------------------------------------------|
| **Tác nhân & runtime** | [Anthropic — Claude Code](https://claude.com/claude-code) · [Claude Agent SDK](https://github.com/anthropics/claude-agent-sdk-python) · [OpenAI — Codex](https://developers.openai.com/codex) · [Astral — uv](https://docs.astral.sh/uv/) · [Python](https://www.python.org) · [Node.js](https://nodejs.org) · [Bun](https://bun.sh) · [Rust](https://www.rust-lang.org) · [Pydantic](https://docs.pydantic.dev) · [Rich](https://github.com/Textualize/rich) · [python-socks](https://github.com/romis2012/python-socks) · [ipify](https://www.ipify.org) (kiểm tra IP egress phía sau `/cti-proxy`) · local model backends [Ollama](https://ollama.com) · [vLLM](https://github.com/vllm-project/vllm) · [LM Studio](https://lmstudio.ai) · các host tương thích OpenAI như [DeepSeek](https://www.deepseek.com) · [Moonshot AI](https://www.moonshot.cn) · các tác nhân mà `/cti` cũng đăng ký vào: [OpenCode](https://opencode.ai) · [Gemini CLI](https://github.com/google-gemini/gemini-cli) · [Qwen Code](https://github.com/QwenLM/qwen-code) · [Cursor](https://cursor.com) · [GitHub Copilot CLI](https://github.com/features/copilot/cli) · [Windsurf](https://windsurf.com) · [Factory Droid](https://factory.ai) · omp · pi · [Go](https://go.dev) · [Homebrew](https://brew.sh) |
| **Trình duyệt & thu thập web** | [Camofox — redf0x1](https://github.com/redf0x1/camofox-browser) · [Camoufox — daijro](https://github.com/daijro/camoufox) · [Requests](https://requests.readthedocs.io) · [FlareSolverr](https://github.com/FlareSolverr/FlareSolverr) · [cloudscraper](https://github.com/venomous/cloudscraper) · [Brotli](https://github.com/google/brotli) · [camofox-browser — jo-inc](https://github.com/jo-inc/camofox-browser) (trình duyệt MCP tùy chọn) |
| **Tên người dùng, con người & mạng xã hội** | [Maigret](https://github.com/soxoj/maigret) · [Sherlock](https://github.com/sherlock-project/sherlock) · [Blackbird](https://github.com/antoniaci/blackbird) · [instaloader](https://github.com/instaloader/instaloader) · [Osintgram](https://github.com/Datalux/Osintgram) · [toutatis](https://github.com/megadose/toutatis) · [ShareTrace](https://github.com/7onez/sharetrace) · [Telethon](https://github.com/LonamiWebs/Telethon) · [opentele2 — DedInc](https://github.com/DedInc/opentele2) · [GHunt — mxrch](https://github.com/mxrch/GHunt) · [Telegram API](https://core.telegram.org/api) · [TGStat](https://tgstat.com) · [Telemetr.io](https://telemetr.io) · [Keybase](https://keybase.io) · [Gravatar](https://gravatar.com) · [Disdex](https://disdex.io) · [CordCat](https://cord.cat) · [DisDog](https://dis.dog) · [Disboard](https://disboard.org) · [JAPI](https://docs.japi.rest/) · [Lanyard](https://github.com/Phineas/lanyard) · [FamilySearch](https://www.familysearch.org) · [FreeBMD](https://www.freebmd.org.uk) · [Filmot](https://filmot.com) (phụ đề & lịch sử kênh YouTube) · [Monid](https://github.com/monid-ai/monid) · [SocialListeningAPI](https://sociallisteningapi.com) · [PullPush](https://pullpush.io) · [THINKPOL](https://think-pol.com) · [reverse-api-engineer — kalil0321](https://github.com/kalil0321/reverse-api-engineer) (ý tưởng của `/api-map`; không sao chép mã) · [WhatsMyName — WebBreacher](https://github.com/WebBreacher/WhatsMyName) · [CreationDate — WizardLoop](https://github.com/WizardLoop/CreationDate) (MIT, dữ liệu tuổi tài khoản Telegram) · [TelegramDB](https://telegramdb.org) · [Lyzem](https://lyzem.com) · [Tokcount](https://tokcount.com) · [InstaHunt](https://instahunt.co) · [RedditMetis](https://redditmetis.com) · [Reddit Comment Search](https://www.redditcommentsearch.com) · [Reddit User Analyser](https://reddit-user-analyser.netlify.app) · [IDCrawl](https://www.idcrawl.com) · [Epieos](https://epieos.com) · [BillionGraves](https://billiongraves.com) · [Find a Grave](https://www.findagrave.com) |
| **Email & dữ liệu rò rỉ** | [Holehe](https://github.com/megadose/holehe) · [h8mail](https://github.com/khast3x/h8mail) · [theHarvester](https://github.com/laramies/theHarvester) · [Have I Been Pwned](https://haveibeenpwned.com) · [Hudson Rock](https://www.hudsonrock.com) · [Intelligence X](https://intelx.io) · [OSINT Industries](https://www.osint.industries) · [LeakCheck](https://leakcheck.io) · [Lunar Domain Exposure](https://lunarcyber.com) · [keys.openpgp.org](https://keys.openpgp.org) · [Ubuntu keyserver](https://keyserver.ubuntu.com) · [Proton OpenPGP keyserver](https://proton.me) · [XposedOrNot](https://xposedornot.com) (tên các vụ rò rỉ phía sau `/breach-names`) · [Guerrilla Mail](https://www.guerrillamail.com) · [Maildrop](https://maildrop.cc) (hộp thư tạm cho `/engage` đã xác nhận) · [EmailRep](https://emailrep.io) · [Hunter.io](https://hunter.io) · [MXToolbox](https://mxtoolbox.com) · [Kickbox](https://kickbox.com) · [IntelBase](https://intelbase.is) · [Reverse Contact](https://www.reversecontact.com) |
| **Tên miền, DNS, chứng chỉ & hạ tầng** | [Subfinder](https://github.com/projectdiscovery/subfinder) · [Amass](https://github.com/owasp-amass/amass) · [assetfinder](https://github.com/tomnomnom/assetfinder) · [findomain](https://github.com/Findomain/Findomain) · [httpx](https://github.com/projectdiscovery/httpx) · [GAU](https://github.com/lc/gau) · [crt.sh](https://crt.sh) · [Shodan](https://www.shodan.io) (search · [InternetDB](https://internetdb.shodan.io) · [CTL](https://ctl.shodan.io)) · [Censys](https://censys.io) · [Netlas](https://netlas.io) · [Validin](https://validin.com) · [SecurityTrails](https://securitytrails.com) · [DNSlytics](https://dnslytics.com) · [ZETAlytics / ZoneCruncher](https://zetalytics.com) · [SSLMate CertSpotter](https://sslmate.com/certspotter/) · [crt.name](https://crt.name) · [agniops](https://app.agniops.in) · [CIRCL Passive DNS / Passive SSL](https://www.circl.lu/services/) · [WhoisXML API](https://whoisxmlapi.com) · [Whoxy](https://www.whoxy.com) · [whoisdomain](https://github.com/mboot-github/WhoisDomain) · [IPinfo](https://ipinfo.io) · [ipwho.is](https://ipwho.is) · [ViewDNS](https://viewdns.info) · [HackerTarget](https://hackertarget.com) · [Tranco](https://tranco-list.eu) · [Mozilla Public Suffix List](https://publicsuffix.org) · [CertKit](https://certkit.io) · [CertIndex](https://ctindex.io) · [IANA RDAP bootstrap](https://data.iana.org/rdap/) · [Hurricane Electric BGP Toolkit](https://bgp.he.net) · [ip-api](https://ip-api.com) · [JARM — Salesforce](https://github.com/salesforce/jarm) · [mmh3](https://github.com/hajimes/mmh3) · [BIND `dig` — ISC](https://www.isc.org/bind/) · [Sysinternals Whois](https://learn.microsoft.com/sysinternals/downloads/whois) · [psycopg](https://www.psycopg.org) (dự phòng PostgreSQL của crt.sh) · [Cloudflare DNS over HTTPS](https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/) (resolver 1.1.1.1 cho kiểm tra mail và CNAME) · [NetAPI Top 1M](https://netapi.com) (`/traffic --netapi`) · [Majestic Million](https://majestic.com) · [Google Public DNS](https://dns.google) · [Cloudflare 1.1.1.1](https://one.one.one.one) (DNS-over-HTTPS khi dùng proxy) · [RDAP.org](https://rdap.org) · [ARIN](https://www.arin.net) · [RIPE NCC](https://www.ripe.net) · [VNNIC](https://vnnic.vn) · [bgp.tools](https://bgp.tools) · [who.is](https://who.is) · [mnemonic Passive DNS](https://www.mnemonic.no) · [Netcraft](https://www.netcraft.com) · [BuiltWith](https://builtwith.com) · [HypeStat](https://hypestat.com) · [StatsCrop](https://www.statscrop.com) · [web-check — Lissy93](https://github.com/Lissy93/web-check) · [SynapsInt](https://synapsint.com) |
| **Tình báo mối đe dọa & sandbox** | [ChongLuaDao](https://chongluadao.vn) (feed first-party, Shield & WHOIS) · [VirusTotal](https://www.virustotal.com) · [urlscan.io](https://urlscan.io) · [ScanMalware](https://scanmalware.com) · [Webamon](https://webamon.com) · [ANY.RUN](https://any.run) · [GreyNoise](https://www.greynoise.io) · [AbuseIPDB](https://www.abuseipdb.com) · [AlienVault OTX](https://otx.alienvault.com) · [abuse.ch](https://abuse.ch) (URLhaus · ThreatFox · MalwareBazaar · Feodo Tracker) · [CIRCL cve-search](https://www.circl.lu) · [NVD](https://nvd.nist.gov) · [ransomware.live](https://www.ransomware.live) · [MISP](https://www.misp-project.org) · [PublicWWW](https://publicwww.com) · [Spamhaus](https://www.spamhaus.org) · [OpenPhish](https://openphish.com) (tùy chọn) · [Tor Metrics — The Tor Project](https://metrics.torproject.org) (ExoneraTor & Onionoo phía sau `/tor-history`) · [PhishTank](https://phishtank.org) · [ScamAdviser](https://www.scamadviser.com) · [destroy.tools](https://destroy.tools) · [Fox-IT](https://www.fox-it.com) (nghiên cứu hash phiên bản NetScaler) · khuyến cáo bảo mật từ Cisco, Citrix, F5, Fortinet và Palo Alto Networks |
| **Máy tìm kiếm & quảng cáo** | [SerpApi](https://serpapi.com) · [Bright Data SERP API](https://brightdata.com) · [Brave Search](https://search.brave.com) · [DuckDuckGo](https://duckduckgo.com) · [grep.app](https://grep.app) · [Google Ads Transparency Center](https://adstransparency.google.com) · [Common Crawl](https://commoncrawl.org) · [Google sellers.json](https://iabtechlab.com/sellers-json/) (IAB Tech Lab) · [DorkSearch](https://dorksearch.com) · [Sogou](https://www.sogou.com) |
| **Bí mật, mã nguồn & lộ lọt** | [TruffleHog](https://github.com/trufflesecurity/trufflehog) · [Gitleaks](https://github.com/gitleaks/gitleaks) · [GitHub CLI](https://cli.github.com) · [GrayHatWarfare](https://grayhatwarfare.com) · [Docker Hub](https://hub.docker.com) · [GitHub Container Registry](https://ghcr.io) · [Quay.io](https://quay.io) · [Sourcegraph](https://sourcegraph.com) · [GitDorker — obheda12](https://github.com/obheda12/GitDorker) |
| **Điện thoại** | [PhoneInfoga](https://github.com/sundowndev/phoneinfoga) · FreeCNAM · WhoCalld · [NumVerify](https://numverify.com) · [Twilio Lookup](https://www.twilio.com) · [Moriarty Project — AzizKpln](https://github.com/AzizKpln/Moriarty-Project) · [receive-sms-free.cc](https://receive-sms-free.cc) · [receive-sms.cc](https://receive-sms.cc) (số công khai cho `/engage` đã xác nhận) |
| **Định vị & WiFi** | [OpenStreetMap](https://www.openstreetmap.org) · [what3words](https://what3words.com) · [Overpass Turbo](https://overpass-turbo.eu) · [WiGLE](https://wigle.net) · [MAC Vendors](https://macvendors.com) · [GeoSpy](https://geospy.web.app) · [EarthCam](https://www.earthcam.com) |
| **Hình ảnh, media & thị giác máy** | [ExifTool](https://exiftool.org) · [TinEye](https://tineye.com) · [FaceCheck.id](https://facecheck.id) · [FotoForensics](https://fotoforensics.com) · [picarta.ai](https://picarta.ai) · [Tesseract OCR](https://github.com/tesseract-ocr/tesseract) · [FFmpeg](https://ffmpeg.org) · [ImageMagick](https://imagemagick.org) · [RMBG](https://huggingface.co/briaai/RMBG-1.4) · [rmbg-cli — mrgoonie](https://github.com/mrgoonie/rmbg) · [multix CLI — mrgoonie](https://github.com/mrgoonie/multix-cli) · [Google Gemini](https://ai.google.dev) · [pyzbar](https://github.com/NaturalHistoryMuseum/pyzbar) / [ZBar](https://github.com/mchehab/zbar) · [whisper-ctranslate2](https://github.com/Softcatala/whisper-ctranslate2) · [Yandex Images](https://yandex.com/images) · [Bing Visual Search](https://www.bing.com/visualsearch) · [Google Lens](https://lens.google) · [PimEyes](https://pimeyes.com) · [python-qrcode](https://github.com/lincolnloop/python-qrcode) · [Face2social](https://face2social.com) · [Forensically — 29a.ch](https://29a.ch/photo-forensics/) · [Pic2Map](https://www.pic2map.com) · [Metadata Remover](https://metadataremover.ai) · [c2pa-rs / c2patool — Content Authenticity Initiative](https://github.com/contentauth/c2pa-rs) (kiểm tra chữ ký tùy chọn phía sau `/c2pa`) |
| **Blockchain** | [Blockchair](https://blockchair.com) · [Etherscan](https://etherscan.io) · [Blockscout](https://www.blockscout.com) · [litecoinspace.org](https://litecoinspace.org) · [Koios (Cardano)](https://www.koios.rest) · [Subscan](https://subscan.io) · [WalletExplorer](https://www.walletexplorer.com) · [Chainabuse](https://www.chainabuse.com) · [Blockstream Esplora](https://blockstream.info) · [Tronscan](https://tronscan.org) · [CoinGecko](https://www.coingecko.com) (quy đổi giá) · [SomeNano](https://somenano.com) (node Nano công khai) · [Nanexplorer](https://nanexplorer.com/nano) · [Breadcrumbs](https://www.breadcrumbs.app) · [Blockchain.com](https://www.blockchain.com/explorer) · [BscScan](https://bscscan.com) · [Polygonscan](https://polygonscan.com) · [Snowtrace](https://snowtrace.io) · [Solscan](https://solscan.io) · [Ransomwhere](https://ransomwhe.re) |
| **Trinh sát Trung Quốc / Hoa ngữ** | [ENScan_GO](https://github.com/wgpsec/ENScan_GO) · [Kunyu](https://github.com/knownsec/Kunyu) · [fofax](https://github.com/xiecat/fofax) · [PyDork](https://github.com/blacknon/pydork) · [MediaCrawler](https://github.com/NanmiCoder/MediaCrawler) · [pypinyin](https://github.com/mozillazg/python-pinyin) · [OpenCC](https://github.com/BYVoid/OpenCC) · [jieba](https://github.com/fxsjy/jieba) · [FOFA](https://fofa.info) · [Quake (360)](https://quake.360.net) · [ZoomEye](https://www.zoomeye.ai) · [Hunter.how](https://hunter.how) · [GSXT](https://www.gsxt.gov.cn) · [信用中国](https://www.creditchina.gov.cn) · [Cninfo](http://www.cninfo.com.cn) · [MIIT ICP register](https://beian.miit.gov.cn) · vvhan ICP mirror (`api.vvhan.com`, ngừng hoạt động từ 2026-11) · [Tianyancha](https://www.tianyancha.com) · [Qichacha](https://www.qcc.com) · [Baidu](https://www.baidu.com) |
| **Kênh thanh toán & hash** | [ISO 13616 / ISO 7064](https://www.iso.org) (IBAN + mod-97 standards) · [NAPAS / VietQR](https://vietqr.vn) · [name-that-hash](https://github.com/HashPals/Name-That-Hash) |
| **Đăng ký doanh nghiệp & ứng dụng** | [masothue.com](https://masothue.com) · [hsctvn.com](https://hsctvn.com) · [doanhnghiep.biz](https://doanhnghiep.biz) · [thuvienphapluat.vn](https://thuvienphapluat.vn) · [infocom.vn](https://infocom.vn) · [tratencongty.com](https://www.tratencongty.com) (tra cứu mã số thuế / đăng ký doanh nghiệp Việt Nam) · [GLEIF](https://www.gleif.org) · [UK Companies House](https://find-and-update.company-information.service.gov.uk) · [OpenCorporates](https://opencorporates.com) · [recherche-entreprises (France)](https://recherche-entreprises.api.gouv.fr) · [Brønnøysund Register Centre (Norway)](https://data.brreg.no) · [PRH (Finland)](https://avoindata.prh.fi) · [SEC EDGAR](https://www.sec.gov/edgar) · [Google Play](https://play.google.com) (tên pháp lý của nhà phát triển ứng dụng) · [Bundesanzeiger (Germany)](https://www.bundesanzeiger.de) · [BODACC (France)](https://www.bodacc.fr) · [FINRA BrokerCheck](https://brokercheck.finra.org) · [Apple App Store](https://apps.apple.com) |
| **Nghiệp vụ & phương pháp luận** | [Rexxfield](https://rexxfield.com) · [ParanoidLab](https://paranoidlab.com) · [Social Links](https://sociallinks.io) · [SOsintOps — Speculator Project](https://github.com/SOsintOps/Speculator-Project) · [Wukong](https://github.com/SOsintOps/Wukong) (China-layer tool survey & access-reality matrix) · [Exploratores](https://github.com/SOsintOps/Exploratores) (reversible-redaction and IBAN-analysis *techniques* — independently reimplemented from its published documentation; that project is AGPL-3.0 and **no code was copied**) · [APWG eCrime research](https://ecrimeresearch.org) (các bài báo năm 2026 đứng sau tám kỹ thuật) · [ISECOM](https://www.isecom.org) (khung mô hình hóa đối thủ của Pete Herzog, nền tảng của lớp phủ AAM) · [Bellingcat](https://www.bellingcat.com) (pivot theo ID analytics lịch sử và TikTok Timestamp) · [OSINT-BIBLE — AlexandreVandamme59](https://github.com/AlexandreVandamme59/OSINT-BIBLE) · [OPSEC — 0xbitx](https://github.com/0xbitx/OPSEC) · [OPSEC-OSINT-Tools — airborne-commando](https://github.com/airborne-commando/OPSEC-OSINT-Tools) (ba mục cuối chỉ lấy ý tưởng; **không sao chép văn bản hay mã**) |
| **Phân tích tệp nhị phân** | [REA — morluto](https://github.com/morluto/rea) (npm `rea-agents`, MIT; ghim 7.2.0, chỉ lệnh tĩnh — lớp phân tích tĩnh sâu phía sau `/binary`) · [Koodous](https://koodous.com) (tra cứu danh tiếng APK) |
| **Nội dung phát hiện & hunt (chỉ liên kết, không bao giờ sao chép)** | [Yamato Security](https://github.com/Yamato-Security): [Hayabusa](https://github.com/Yamato-Security/hayabusa) · [Takajō](https://github.com/Yamato-Security/takajo) · [Suzaku](https://github.com/Yamato-Security/suzaku) · [Senrigan](https://github.com/Yamato-Security/senrigan) (AGPL-3.0 — chỉ nêu tên và liên kết, không bao giờ đóng gói hay chạy) · [hayabusa-rules](https://github.com/Yamato-Security/hayabusa-rules) · [suzaku-rules](https://github.com/Yamato-Security/suzaku-rules) (Detection Rule License 1.1 — tác giả của từng rule được giữ trong `hunt_rules_yamato.json` và phải đi kèm mọi kết quả khớp được báo cáo) · [EventLog-Baseline-Guide](https://github.com/Yamato-Security/EventLog-Baseline-Guide) (MIT — được phỏng theo vào `telemetry_baselines.json`) · [SigmaHQ](https://github.com/SigmaHQ/sigma) (định dạng rule Sigma và các rule gốc trong hayabusa-rules) · [Packt — *Advanced Cyber Threat Intelligence and Hunting* companion repo](https://github.com/PacktPublishing/Advanced-Cyber-Threat-Intelligence-and-Hunting) (MIT, © 2026 Packt — phỏng theo các phương pháp chấm điểm actor, tier mức nghiêm trọng, ứng phó mối đe dọa mới nổi và hồ sơ actor; liên kết 67 truy vấn hunt) · [MITRE Cyber Analytics Repository](https://car.mitre.org) · [PEAK threat hunting — Splunk SURGe](https://www.splunk.com/en_us/blog/security/peak-threat-hunting-framework.html) · [IOK rules — phish.report](https://github.com/phish-report/IOK) (ODbL-1.0, chỉ tải khi bạn yêu cầu, không bao giờ đóng gói) |
| **Nghiên cứu & nghiệp vụ phân tích** | Richards J. Heuer Jr., [*Psychology of Intelligence Analysis*](https://www.cia.gov/resources/csi/books-monographs/psychology-of-intelligence-analysis-2/) (CIA CSI — ACH và kiểm tra thiên kiến) · Caltagirone, Pendergast & Betz, [*The Diamond Model of Intrusion Analysis*](https://www.activeresponse.org/wp-content/uploads/2013/07/diamond.pdf) · Strom et al., [*MITRE ATT&CK: Design and Philosophy*](https://attack.mitre.org/docs/ATTACK_Design_and_Philosophy_March_2020.pdf) · Daszczyszak et al., [*TTP-Based Hunting*](https://www.mitre.org/news-insights/publication/ttp-based-hunting) (MITRE) · David J. Bianco, [*The Pyramid of Pain*](https://detect-respond.blogspot.com/2013/03/the-pyramid-of-pain.html) · OHCHR & UC Berkeley Human Rights Center, [*Berkeley Protocol on Digital Open Source Investigations*](https://www.ohchr.org/sites/default/files/2024-01/OHCHR_BerkeleyProtocol.pdf) · bài báo: [EXPOSURE](https://www.ndss-symposium.org/ndss2011/exposure-finding-malicious-domains-using-passive-dns-analysis/) (Bilge et al.) · [Notos](https://www.usenix.org/conference/usenixsecurity10/building-dynamic-reputation-system-dns) và [Understanding the Mirai Botnet](https://www.usenix.org/conference/usenixsecurity17/technical-sessions/presentation/antonakakis) (Antonakakis et al.) · [FANCI](https://www.usenix.org/conference/usenixsecurity18/presentation/schuppen) (Schüppen et al.) · [đo lường chợ ẩn danh](https://www.usenix.org/conference/usenixsecurity15/technical-sessions/presentation/soska) (Soska & Christin) · [khai thác darknet/deepnet](https://arxiv.org/abs/1607.08583) (Nunes et al.) · [hệ thống đánh giá ở chợ ngầm](https://www.ndss-symposium.org/ndss-paper/understanding-and-analyzing-appraisal-systems-in-the-underground-marketplaces/) (Li & Liao) · [buôn bán tài khoản gian lận](https://www.usenix.org/conference/usenixsecurity13/technical-sessions/paper/thomas) (Thomas et al.) · [nhận dạng tác giả quy mô Internet](https://intelli-sec.cs.berkeley.edu/papers/sp12.pdf) (Narayanan et al.) · [phi ẩn danh hóa mạng xã hội](https://www.cs.utexas.edu/~shmat/shmat_oak09.pdf) (Narayanan & Shmatikov) · *How Unique and Traceable Are Usernames?* (Perito et al., PETS 2011) · [*A Fistful of Bitcoins*](https://cseweb.ucsd.edu/~smeiklejohn/files/imc13.pdf) (Meiklejohn et al.) · [theo dõi ransomware](https://research.google/pubs/tracking-ransomware-end-to-end/) (Huang et al.) · [tính ẩn danh trong Zcash](https://www.usenix.org/conference/usenixsecurity18/presentation/kappos) (Kappos et al.) · [*Dos and Don'ts of ML in Computer Security*](https://www.usenix.org/conference/usenixsecurity22/presentation/arp) (Arp et al.) · [CTIBench](https://proceedings.neurips.cc/paper_files/paper/2024/file/5acd3c628aa1819fbf07c39ef73e7285-Paper-Datasets_and_Benchmarks_Track.pdf) (Alam et al.) · [CTI2TTP](https://arxiv.org/abs/2605.25836v2) (Cheng et al., bản preprint) — trích dẫn đầy đủ và phần mỗi nguồn định hình: [`docs/research-sources.md`](docs/research-sources.md) · trích xuất bằng [book-to-skill — virgiliojr94](https://github.com/virgiliojr94/book-to-skill) (MIT) |
| **Theo dõi phương tiện** | [ADS-B Exchange](https://www.adsbexchange.com) · [Flightradar24](https://www.flightradar24.com) · [MarineTraffic](https://www.marinetraffic.com) · [VesselFinder](https://www.vesselfinder.com) · [FlightAware](https://www.flightaware.com) · [Icarus Flights](https://icarus.flights) · [LiveATC](https://www.liveatc.net) · [NICB VINCheck](https://www.nicb.org/vincheck) · [FAXVIN](https://www.faxvin.com) · [Plate Recognizer](https://platerecognizer.com) |
| **Darknet** | [Ahmia](https://ahmia.fi) · [OnionSearch](https://github.com/megadose/OnionSearch) · [ransomwatch](https://github.com/joshhighet/ransomwatch) · [OnionScan — s-rah](https://github.com/s-rah/onionscan) · [darknetlive](https://darknetlive.com) · [DDoSecrets](https://ddosecrets.org) |
| **Đám mây & tài liệu** | [MSFTRecon](https://github.com/Arcanum-Sec/msftrecon) · [Xeuledoc](https://github.com/Malfrats/xeuledoc) · [oletools](https://github.com/decalage2/oletools) · [poppler](https://poppler.freedesktop.org) · [qpdf](https://github.com/qpdf/qpdf) · [mat2](https://0xacab.org/jvoisin/mat2) · [The Sleuth Kit](https://www.sleuthkit.org) · [LiME](https://github.com/504ensicsLabs/LiME) (thu thập bộ nhớ Linux) |
| **Kho lưu trữ web** | [Internet Archive — Wayback](https://web.archive.org) · [archive.today](https://archive.today) · [Common Crawl](https://commoncrawl.org) · [Waymore](https://github.com/xnl-h4ck3r/waymore) · [wayback-google-analytics — Bellingcat](https://github.com/bellingcat/wayback-google-analytics) |
| **Báo cáo, sơ đồ & kết xuất** | [pandoc](https://pandoc.org) · [TeX Live / XeLaTeX](https://tug.org/texlive/) · [MiKTeX](https://miktex.org) · [LibreOffice](https://www.libreoffice.org) · [python-docx](https://github.com/python-openxml/python-docx) · [openpyxl](https://openpyxl.readthedocs.io) · [Matplotlib](https://matplotlib.org) · [NumPy](https://numpy.org) · [NetworkX](https://networkx.org) · [Graphviz](https://graphviz.org) · [Mermaid](https://mermaid.js.org) · [Pele — Obsidian](https://github.com/obsidianmd/pele) (trình kết xuất Mermaid → SVG) · [librsvg](https://gitlab.gnome.org/GNOME/librsvg) · [Cytoscape.js](https://js.cytoscape.org) + [fCoSE · cose-base · layout-base — iVis@Bilkent](https://github.com/iVis-at-Bilkent/cytoscape.js-fcose) (đồ thị mạng tương tác) · [PlantUML](https://plantuml.com) · [diagrams](https://diagrams.mingrammer.com) · [CairoSVG](https://cairosvg.org) · [Pillow](https://python-pillow.org) · [Noto fonts](https://fonts.google.com/noto) · [DejaVu fonts](https://dejavu-fonts.github.io) · [jq](https://jqlang.github.io/jq/) · [ASN](https://github.com/nitefood/asn) · [bao-cao-tieng-viet — tadyuh76](https://github.com/tadyuh76/bao-cao-tieng-viet) (skill đồng hành viết báo cáo tiếng Việt) |
| **Mã vendored & điều chỉnh (MIT / Apache-2.0)** | [Archify — tt-a1i](https://github.com/tt-a1i/archify) v3.3.4 (Apache-2.0, bộ kết xuất rút gọn cho sơ đồ Blueprint của báo cáo HTML; giữ NOTICE và giấy phép MIT trước đây) · [Diagram Design — Cathryn Lavery](https://github.com/cathrynlavery/diagram-design) (MIT, giữ lại hướng dẫn phong cách và công cụ kiểm tra; điều chỉnh quy tắc SVG thực thể / topology biên tập) · [Diagram AI Generator — carlosmgv02](https://github.com/carlosmgv02/diagram-ai-generator) (MIT, điều chỉnh cách tiếp cận sơ đồ kiến trúc cloud; chỉ ghi nhận, không đóng gói mã upstream) — phiên bản ghim, giấy phép và ghi chú rút gọn: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) · [DeadRecon — getdeadrecon](https://github.com/getdeadrecon/deadrecon) (MIT, bộ chặn chuyển hướng, DNS qua proxy và `/egress-report` được điều chỉnh từ dự án này) |
| **Tiêu chuẩn & khuôn khổ** | [OWASP](https://owasp.org) · [MITRE ATT&CK](https://attack.mitre.org) · [STIX 2.1 (OASIS)](https://oasis-open.github.io/cti-documentation/) · [ICD 203 — Analytic Standards (ODNI)](https://www.dni.gov/files/documents/ICD/ICD-203.pdf) · Admiralty / NATO source-reliability code · [FIRST TLP 2.0](https://www.first.org/tlp/) · [FIRST CVSS v3.1](https://www.first.org/cvss/v3.1/specification-document) · [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) · [NIST SP 800-61](https://csrc.nist.gov/pubs/sp/800/61/r2/final) · [CWE](https://cwe.mitre.org) · [Sigma specification](https://sigmahq.io) · [Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License) · [AWS Threat Technique Catalog](https://aws-samples.github.io/threat-technique-catalog-for-aws/) · [C2PA Content Credentials](https://c2pa.org) · [IPTC digital source types](https://iptc.org) |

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

<br>

---

<br>

<div align="center">

### Được làm bằng tâm huyết bởi [Hieu Ngo](https://www.linkedin.com/in/hieu-minh-ngo-hieupc/)

<p>
  <a href="https://www.linkedin.com/in/hieu-minh-ngo-hieupc/"><img src="https://img.shields.io/badge/LinkedIn-Hieu_Ngo-0A66C2?style=for-the-badge&logo=linkedin&logoColor=white" alt="LinkedIn"></a>&nbsp;
  <a href="mailto:hieu.ngo@chongluadao.vn"><img src="https://img.shields.io/badge/Email-hieu.ngo%40chongluadao.vn-0080ff?style=for-the-badge&logo=gmail&logoColor=white" alt="Email"></a>&nbsp;
  <a href="https://chongluadao.vn"><img src="https://img.shields.io/badge/Web-chongluadao.vn-00c853?style=for-the-badge&logo=googlechrome&logoColor=white" alt="Website"></a>&nbsp;
  <a href="https://github.com/7onez"><img src="https://img.shields.io/badge/GitHub-7onez-181717?style=for-the-badge&logo=github&logoColor=white" alt="GitHub"></a>&nbsp;
  <a href="https://github.com/Zeroska"><img src="https://img.shields.io/badge/Contributor-Zeroska-6f42c1?style=for-the-badge&logo=github&logoColor=white" alt="Contributor: Zeroska"></a>
</p>

<sub>Nếu công cụ này giúp ích cho công việc của bạn, hãy cân nhắc tặng nó một ngôi sao. Điều đó giúp người khác tìm thấy nó.</sub>

</div>
