# Hướng dẫn đầy đủ CTI Expert

[English](guide.md) | **Tiếng Việt** | [中文](guide.zh-CN.md)

Tài liệu tra cứu đầy đủ: cách cài trên từng hệ điều hành, toàn bộ lệnh, kỹ thuật, định dạng báo cáo, và những gì plugin chạy, gửi và tải. Nếu mới bắt đầu, hãy đọc [README](../README.vi.md) trước.

## Mục lục

- [CTI Expert là gì?](#cti-expert-là-gì)
- [Cài đặt](#cài-đặt)
- [Bắt đầu nhanh](#bắt-đầu-nhanh)
- [Thực hành tốt nhất](#thực-hành-tốt-nhất)
- [Tính năng](#tính-năng)
- [Vòng đời vụ việc AEAD](#vòng-đời-vụ-việc-aead)
- [Tham chiếu lệnh](#tham-chiếu-lệnh)
- [Cấp độ kỹ năng](#cấp-độ-kỹ-năng)
- [Danh mục kỹ thuật](#danh-mục-kỹ-thuật)
- [Định dạng báo cáo](#định-dạng-báo-cáo)
- [Kiến trúc](#kiến-trúc)
- [Quy trình chuyên nghiệp](#quy-trình-chuyên-nghiệp)
- [Công bố plugin — nó chạy, gửi và tải những gì](#công-bố-plugin--nó-chạy-gửi-và-tải-những-gì)
- [Đạo đức & Sử dụng có trách nhiệm](#đạo-đức--sử-dụng-có-trách-nhiệm)
- [Đóng góp](#đóng-góp)

## CTI Expert là gì?

Một **kỹ năng (skill) của Claude Code** biến Claude thành một nhà phân tích tình báo mối đe dọa mạng và tình báo nguồn mở lành nghề. Nó chạy thu thập tình báo có cấu trúc với **120+ lệnh** trải trên **60 kỹ thuật** — không cần API key cho chức năng cốt lõi. Để khai thác tối đa, hãy thêm API key **miễn phí *hoặc* trả phí** của riêng bạn vào tệp `.env` của skill — mỗi key được **tự động phát hiện** và mở khóa quyền truy cập cấp cao hơn (ví dụ Wigle, VirusTotal, URLScan.io, Shodan, Censys, SecurityTrails, WhoisXML).

> [!TIP]
> **Không cần key theo mặc định, mạnh hơn khi có key của bạn.** Mọi kỹ thuật cốt lõi đều chạy được với zero API key. Thêm bất kỳ key miễn phí hay trả phí nào vào `.env` (hoặc chạy `/apikeys set <service> <KEY>`) và skill tự phát hiện, mở khóa các pivot cấp cao hơn: reverse favicon→host, passive DNS, tra cứu chứng chỉ, phát hiện tên miền anh em. Key thiếu hoặc sai không bao giờ làm hỏng một lượt chạy — nó chỉ hạ xuống thành một ghi chú. Hướng dẫn thiết lập: [handbook/api-keys.md](../handbook/api-keys.md).

> [!TIP]
> **Một skill, hai lớp.** cti-expert là *bộ thu thập diện rộng* — tấm lưới lớn (`/sweep`, `/webpivot`, `/subdomain`, `/username`, `/email-deep`…). Tích hợp sẵn trong repo là một *pipeline chuyên sâu* (`intel_engine/`) biến dữ liệu thô thành một vụ việc thực thụ: cơ sở tri thức bền vững, case có phiên bản, tương quan chéo giữa các case, và đánh giá được hiệu chuẩn. Luồng đọc như một câu văn — **thu thập diện rộng → "đã gặp nhà vận hành này chưa?" → phân cụm → lọc dương tính giả → đánh giá.** Không cần thiết lập bên ngoài: backend tự phân giải về `SELF`, và **kể từ v2.9 trình cài đặt đóng gói sẵn (`scripts/install.{sh,ps1}`) tự động cấp phát tầng chuyên sâu** (hoặc cài bằng tay: `uv venv && uv pip install -r requirements.txt`). Kiến trúc: [connectors/intel-backend.md](../connectors/intel-backend.md).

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

## Cài đặt

### Cài bằng một lệnh (khuyến nghị)

macOS, Linux và WSL:

```bash
curl -fsSL https://raw.githubusercontent.com/7onez/cti-expert/main/get.sh | bash
```

Windows PowerShell:

```powershell
irm https://raw.githubusercontent.com/7onez/cti-expert/main/get.ps1 | iex
```

Trình cài đặt làm theo thứ tự sau:

1. Kiểm tra dung lượng trống, rồi hỏi bạn trước khi cài Claude Code hoặc Homebrew (trên máy Mac). Nếu máy chưa có Git, trình cài đặt tự cài.
2. Tải CTI Expert về `~/.claude/skills/cti-expert` (trên Windows là `%USERPROFILE%\.claude\skills\cti-expert`).
3. Cài các công cụ và gói Python bằng `scripts/install.sh` hoặc `scripts\install.ps1`. Trên macOS và Linux, máy có thể hỏi mật khẩu của bạn một lần.
4. Chạy `scripts/register.sh` để thêm các lệnh `/cti` vào Claude Code và mọi tác nhân lập trình khác tìm thấy trên máy.

Khởi động lại tác nhân lập trình rồi gõ `/cti example.com`.

- **Cập nhật:** CTI Expert tự cập nhật trong nền mỗi ngày một lần. Muốn cập nhật ngay, chạy lại đúng lệnh trên. Vụ việc, ghi chú và API key của bạn được giữ nguyên. Nếu bản mới thay đổi một tệp mà bạn đã tự sửa, bản đang có được giữ nguyên.
- **Cài thêm công cụ tùy chọn** (xem [Tùy chọn trình cài đặt](#tùy-chọn-trình-cài-đặt)):

  ```bash
  curl -fsSL https://raw.githubusercontent.com/7onez/cti-expert/main/get.sh | bash -s -- --all
  ```

  ```powershell
  & ([scriptblock]::Create((irm https://raw.githubusercontent.com/7onez/cti-expert/main/get.ps1))) -All
  ```
- **Windows có WSL:** lệnh đầu tiên chạy trong WSL chỉ phục vụ các tác nhân chạy bên trong WSL. Nếu bạn dùng Claude Code ngay trên Windows, hãy dùng PowerShell.
- **Đọc trước khi chạy:** [`get.sh`](../get.sh) và [`get.ps1`](../get.ps1).

Phần còn lại của chương này nói về plugin, cách cài thủ công, các tùy chọn và những tác nhân lập trình khác.

### Lựa chọn A &mdash; Cài như một plugin Claude Code

Repository chính là marketplace plugin của nó (`.claude-plugin/marketplace.json`):

```bash
claude plugin marketplace add 7onez/cti-expert
claude plugin install cti-expert@7onez
# trong một phiên: /plugin marketplace add 7onez/cti-expert, rồi /plugin install cti-expert@7onez
```

Lệnh này cài skill, chín lệnh `/cti*`, các hook an toàn và MCP server `intel` thành một khối. Claude Code tự cập nhật plugin khi bạn bật tính năng này: gõ `/plugin`, mở mục **Marketplaces**, chọn `7onez` rồi bật auto-update. Muốn cập nhật ngay, chạy `claude plugin update cti-expert@7onez`. Dependency Python của engine không thuộc plugin, nên hãy chạy `bash scripts/install.sh` một lần từ một bản clone (Lựa chọn B bên dưới). Nó dựng `~/.claude/skills/.venv`, thứ MCP server của plugin sử dụng; sau đó việc cập nhật tự động lo phần còn lại. Xem [Công bố plugin](#công-bố-plugin--nó-chạy-gửi-và-tải-những-gì) để biết mọi thứ plugin chạy và liên hệ.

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

Một bản clone (do lệnh cài đặt tạo, hoặc tự clone theo Lựa chọn B) không bao giờ bị liên kết lại: kho dữ liệu của nó ở lại trong checkout và `git pull` không đụng tới chúng.

### Lựa chọn B &mdash; Cài thủ công từng bước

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

### Bước 1 &mdash; Cài đặt Claude Code CLI

```bash
curl -fsSL https://claude.ai/install.sh | bash    # macOS, Linux, WSL
```

```powershell
irm https://claude.ai/install.ps1 | iex           # Windows PowerShell
```

> Tài liệu đầy đủ: [code.claude.com/docs/en/setup](https://code.claude.com/docs/en/setup)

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
| *(không có)* | Python packages, whois, dig, asn, jq, exiftool, maigret, sherlock, holehe, h8mail, theHarvester, waymore, xeuledoc, agentflow, trình duyệt Camofox (gói npm `camofox-browser` + engine Camoufox mà nó tải về; tắt bằng `NO_CAMOFOX=1`) | tối đa 12 GB trên máy mới, trong đó 2,5 GB cho trình duyệt |
| `--go` | subfinder, amass, gau, gitleaks, httpx, trufflehog, phoneinfoga | +150 MB |
| `--telegram` | telethon, opentele2, qrcode[pil], python-socks[asyncio] vào venv (sau đó, trong terminal của bạn với một tài khoản nghiên cứu riêng: `python3 scripts/backend/intel.py telegram login --qr --profile desktop`; TELEGRAM_API_ID/HASH không bắt buộc với opentele2; trái điều khoản API của Telegram) | +10 MB |
| `--ghunt` | GHunt dạng CLI cô lập (sau đó `ghunt login` với một tài khoản Google nghiên cứu) | +30 MB |
| `--all` | Tất cả (tắt từng thành phần: `NO_CAMOFOX=1`, `NO_TELEGRAM=1`, `NO_GHUNT=1`) | tổng các dung lượng ở trên |

> **Các bản cập nhật thường kỳ chạy tự động.** Sau lần cài đầu tiên, mỗi ngày một lần (6 giờ sau một lần thất bại) phiên khởi động, bộ điều phối hoặc MCP server bắt đầu một lần cập nhật ở chế độ nền. Lần cập nhật này tải bản CTI Expert mới nhất, trừ khi bản đó thay đổi một tệp bạn đã tự sửa, và quay lại bản trước nếu bản mới không khởi động được. Sau đó nó chạy lại trình cài đặt với các nhóm máy này đang dùng, rồi chạy smoke test khi có `scripts/smoke-test.sh` và Bash. Tác nhân đang mở sẽ dùng bản mới sau khi khởi động lại. Một lần chạy thất bại hoặc bị bỏ qua được báo ở lần khởi động phiên kế tiếp; hãy chạy trình cài đặt bằng tay để sửa lỗi được nêu. `python3 scripts/autoupdate.py status` cho biết lần chạy trước và kế tiếp, `python3 scripts/autoupdate.py now` chạy một lần ở tiền cảnh, và `CTI_AUTOUPDATE=0` để tắt.

### Bước 3 &mdash; Đăng ký các lệnh với Claude Code và mọi tác nhân khác

`install.sh` cài các *công cụ* OSINT. Bước một lần này gắn **skill, 9 lệnh slash `/cti*`, và các công cụ MCP** vào Claude Code để chúng hoạt động ngay từ một prompt lạnh trong bất kỳ dự án nào — nó tạo symlink `commands/*.md` vào `~/.claude/commands/` và ghi tệp `.mcp.json` riêng cho từng máy. Sau đó nó đăng ký `/cti` với mọi tác nhân lập trình khác phát hiện được trên máy (xem [Dùng trong các tác nhân khác](#dùng-trong-các-tác-nhân-khác-codex--chatgpt--cursor--gemini--omp--pi-)). Bước này idempotent, nên chạy lại sau một `git pull` là an toàn.

```bash
# Register the skill + 9 commands + write the per-machine .mcp.json + other detected agents
bash ~/.claude/skills/cti-expert/scripts/register.sh

# Recommended: install the built-in deep-pipeline (intel_engine) deps once
cd ~/.claude/skills/cti-expert && uv venv && uv pip install -r requirements.txt
```

> **Windows (PowerShell bản địa):** hãy chạy `register.sh` từ **Git Bash** — `~` của Git Bash chính là `%USERPROFILE%`, nơi các tác nhân chạy bản địa trên Windows (Claude Code, Codex, Cursor, Gemini …) đọc cấu hình. **Không dùng WSL:** trong WSL, `~` là thư mục home của Linux, nên chạy trong WSL chỉ đăng ký cho các tác nhân cũng chạy bên trong WSL. Mặc định `ln -s` của Git Bash âm thầm sao chép tệp, nên `register.sh` yêu cầu symlink Windows thật (cần **Developer Mode** hoặc shell quản trị) và, nếu Windows từ chối, sẽ ghi stub con trỏ thay thế — cách nào thì các lệnh cũng theo kịp `git pull`; bật Developer Mode rồi chạy lại để nâng stub thành liên kết. Stub và các tác nhân khác cần Python 3.10+ — `.venv` của repo, `.venv` dùng chung do trình cài đặt tạo (`~/.claude/skills/.venv`), `python3`, `python` hoặc trình khởi chạy `py`, thử theo thứ tự đó; nếu không cái nào chạy được, `register.sh` in **Registration INCOMPLETE** và thoát với mã 1 thay vì báo thành công. Riêng bước đăng ký các tác nhân khác cũng chạy trực tiếp được bằng `py scripts\register_agents.py`. Sau đó, trên mọi nền tảng, hãy **khởi động lại từng tác nhân** để skill và các lệnh được nạp lúc khởi động.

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

### Kiểm tra cài đặt

```bash
claude              # open Claude Code CLI, then type:
/cti-status         # health check — backend tier, MCP tools, API-credit balances
/cti example.com    # …or just start investigating
```

> `/cti-status` xác nhận backend, các công cụ MCP và số dư tín dụng API chỉ trong một lượt. Nếu các lệnh `/cti*` không được nhận diện, hãy chạy lại **Bước 3** (`register.sh`) rồi khởi động lại tác nhân; `python3 scripts/register_agents.py --list` cho biết tác nhân nào được phát hiện và lệnh của từng tác nhân nằm ở đâu. Trong Codex, lệnh là `$cti`. Bạn cũng có thể gõ `/cti-expert` (Claude Code) để nạp skill trực tiếp, sau đó mô tả mục tiêu của bạn bằng lời thường.

### Dùng trong các tác nhân khác (Codex · ChatGPT · Cursor · Gemini · omp · pi …)

CTI Expert có tính di động: phần logic phân tích là Markdown thuần và các script là Python/shell tự nhận diện hệ điều hành, nên nó chạy được trên mọi tác nhân lập trình hiểu [`AGENTS.md`](../AGENTS.md), chứ không chỉ Claude Code. [`scripts/register_agents.py`](../scripts/register_agents.py) (được `register.sh` gọi) đăng ký `/cti` với mọi tác nhân nó phát hiện được:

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
- **[`AGENTS.md`](../AGENTS.md)** là hợp đồng runtime đa tác nhân (phát hiện OS, uv, đường dẫn). Codex tự nối nó từ gốc repo; bạn cũng có thể tham chiếu từ `~/.codex/AGENTS.md`.
- **Công cụ MCP** cho Codex và omp: `python3 scripts/backend/intel.py mcp --host codex|omp|all --write`. Không có chúng, mọi lệnh vẫn chạy qua CLI dispatcher (Tier 2).
- **ChatGPT trên web (không thực thi mã):** không có cơ chế đăng ký lệnh slash; phần suy luận, sinh truy vấn và soạn thảo báo cáo đều chạy được (nạp `SKILL.md`/`AGENTS.md` làm chỉ dẫn hoặc kiến thức Custom-GPT); chỉ các bước cục bộ (dựng DOCX, chạy công cụ CLI) mới cần một môi trường có khả năng thực thi mã.

> Đường dẫn được phân giải tương đối với thư mục skill (thư mục chứa `SKILL.md`), nên không có gì giả định vị trí `~/.claude/skills/` riêng của Claude.

### Lựa chọn khác &mdash; Claude Code Desktop (macOS / Windows)

> Tải về: [claude.ai/download](https://claude.ai/download) &mdash; hỗ trợ **macOS** và **Windows**

1. **Cài Claude Code Desktop** &mdash; Tải từ [claude.ai/download](https://claude.ai/download) và cài ứng dụng
2. **Mở terminal** &mdash; Trên macOS, nhấn **Cmd + Space** rồi gõ `Terminal`. Trên Windows, mở menu **Start** rồi gõ `PowerShell`
3. **Chạy trình cài đặt** &mdash; Dán [lệnh cài đặt](#cài-bằng-một-lệnh-khuyến-nghị) dành cho hệ điều hành của bạn và chờ khoảng 15 phút
4. **Khởi động lại Claude Code Desktop** &mdash; Đóng và mở lại ứng dụng
5. **Xác nhận** &mdash; Gõ `/cti-status` trong khung chat để xác nhận skill và các lệnh đã được nạp (hoặc `/cti-expert` để nạp skill trực tiếp)

<details>
<summary><b>Yêu cầu hệ thống</b></summary>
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
| git | Bất kỳ | Tải và cập nhật CTI Expert; lệnh cài đặt tự thêm Git khi máy chưa có |

</details>

## Bắt đầu nhanh

> [!TIP]
> **Mới dùng, hay trên một VPS sạch?** Các bước dưới đây đưa bạn từ một máy trống tới một vụ việc hoàn chỉnh. Cài đặt mất khoảng 15 phút. Không cần API key cho phần cốt lõi.

```bash
# 1 — cài mọi thứ (macOS, Linux, WSL), rồi KHỞI ĐỘNG LẠI tác nhân lập trình
curl -fsSL https://raw.githubusercontent.com/7onez/cti-expert/main/get.sh | bash
#     (Windows PowerShell: irm https://raw.githubusercontent.com/7onez/cti-expert/main/get.ps1 | iex)
# 2 — điều tra bất cứ thứ gì (không key, chạy đến khi khép kín). Trong Codex, lệnh là $cti.
/cti example.com
# 3 — tùy chọn: mở khóa reverse pivot + thị giác ảnh (đã có fallback không key)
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

### Sơ đồ quy trình

**Luồng công cụ &amp; skill đầu-cuối** — một lệnh gọi `/cti` chạy recall, tiếp nhận (intake), tái sử dụng Quarry (tùy chọn), thu thập, vòng làm giàu đa kiểu (mặc định tự duyệt pivot tính phí; `--review` để duyệt theo từng vòng), đánh giá và bàn giao qua cả hai lớp: 9 lệnh đã đăng ký và 60 kỹ thuật ở Lớp 1, cùng 117 `@tool` của harness trên `intel_engine` được vendor (backend claude, codex, omp hoặc bất kỳ backend tương thích OpenAI nào):

<div align="center">
<img src="../assets/workflow-skills.svg" alt="Luồng công cụ và skill đầu-cuối của cti-expert — sơ đồ tuần tự qua cả hai lớp" width="900">
</div>

**Pipeline `/cti` · `/case` đầy đủ (AEAD)** — một vòng lặp đệ quy Acquire → Enrich → Assess → Deliver: mọi collector ghi lại kết quả theo từng lớp (một lớp thất bại có thể chạy lại, không bao giờ bị coi là "rỗng"), các pivot miễn phí có từ 25 hit trở xuống tự chạy, các pivot tính phí hoặc quá khổ đi qua `proposal.json` — tự duyệt ở chế độ AUTO mặc định, chờ phê duyệt khi dùng `--review` — và chỉ những kết quả liên kết chủ sở hữu mới trở thành seed mới:

<div align="center">
<img src="../assets/workflow-case.svg" alt="Pipeline /case của cti-expert (AEAD)" width="820">
</div>

**Luồng `/webpivot` + tương quan + API key premium** — một nền tảng không cần key luôn chạy, cộng thêm ChongLuaDao, Validin và Webamon dùng key miễn phí; các engine tính phí chỉ tham gia khi key của chúng được đặt và `--free-only` / `no_spend` đang tắt; ngưỡng sử dụng chỉ cảnh báo chứ không bao giờ chặn, nên HTTP 402/429 của nhà cung cấp là giới hạn duy nhất:

<div align="center">
<img src="../assets/workflow-apikeys.svg" alt="Quy trình /webpivot + tương quan + API key của cti-expert" width="820">
</div>

<sub>Nguồn: <a href="../workflow-skills.puml"><code>workflow-skills.puml</code></a> · <a href="../workflow-case.puml"><code>workflow-case.puml</code></a> · <a href="../workflow-apikeys.puml"><code>workflow-apikeys.puml</code></a> — render bằng <a href="https://plantuml.com">PlantUML</a> ra <b>SVG</b> trong <a href="../assets/"><code>assets/</code></a> (vector, nét ở mọi mức phóng to và không cần Git-LFS). Render lại sau khi sửa nguồn:</sub>

```bash
plantuml -tsvg -o assets workflow-case.puml workflow-apikeys.puml workflow-skills.puml
# thêm -tpng nếu cần bản raster cho slide
```

<sub>Xem thêm <a href="../handbook/api-keys.md">hướng dẫn API key &amp; webpivot</a>.</sub>

## Tham chiếu lệnh

> Các bảng dưới đây là **lệnh quy ước** — toàn bộ vốn từ vựng kỹ thuật, dùng được sau khi skill đã nạp (qua `/cti` hoặc `/cti-expert`). 9 lệnh vào đã đăng ký (`/cti`, `/cti-recall`, `/cti-case`…) nằm ở [Bắt đầu nhanh](#bắt-đầu-nhanh) phía trên. Để có tham chiếu chuẩn xác nhất, xem **[SKILL.md](../SKILL.md)**.

<details>
<summary><b>Acquire</b> — Các lệnh thu thập dữ liệu</summary>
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
| Lệnh | Mục đích |
|---------|---------|
| `/report` | Báo cáo kỹ thuật INTSUM |
| `/report brief` | Bản tóm tắt điều hành |
| `/brief` | Bản tóm tắt bằng ngôn ngữ phổ thông |
| `/workspace save` | Lưu bền trạng thái workspace vụ việc (tiếp tục sau) |

</details>

<details>
<summary><b>Pivot & Tương quan hạ tầng web</b> — phân tích hạ tầng & cùng nhà vận hành</summary>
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
| Lệnh | Mục đích |
|---------|---------|
| `/redact [file]` | Biến thể báo cáo chia sẻ được — placeholder ổn định `[EMAIL_1]` + bản đồ JSON đảo ngược được (`.md`/`.json`/`.csv`). Opt-in; bộ xuất mặc định vẫn không bị che |
| `/hash-id [hash]` | Nhận diện thuật toán của một hash trước khi tra cứu — hash tệp hay dữ liệu đăng nhập |

</details>

<details>
<summary><b>Pipeline chuyên sâu &amp; Cơ sở tri thức</b> — tích hợp sẵn (vendored <code>intel_engine</code>)</summary>
Tích hợp sẵn trong skill dưới `intel_engine/` (`intel_engine/harness/`, `tools/`, `knowledge/`, `cases/`). `/backend` phân giải về SELF — không cần thiết lập. Cài phụ thuộc lớp sâu một lần: `uv venv && uv pip install -r requirements.txt`. Xem [connectors/intel-backend.md](../connectors/intel-backend.md).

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

## Danh mục kỹ thuật

<details>
<summary><b>60 kỹ thuật</b> — nhấn để mở toàn bộ danh mục</summary>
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

## Định dạng báo cáo

Bạn không bao giờ phải yêu cầu kết xuất. Mọi lệnh `/report`, `/brief` và `/case` đều tự ghi ra trọn bộ — một trang web tương tác để khám phá vụ việc, cộng với các tệp máy đọc được cho công cụ và bằng chứng. Cần chia sẻ báo cáo ra ngoài đội của bạn? Thêm `--redact` và PII sẽ được thay bằng placeholder ổn định (và có thể đảo ngược lại sau).

<table>
<tr>
<td width="50%" valign="top">

### 🌐 Báo cáo HTML tương tác — *bản bạn sẽ thực sự đọc*

Một tệp duy nhất, tự chứa — không cần internet, không cần máy chủ, mở được trên mọi trình duyệt.

- **Tổng quan** — bản tóm tắt, các mối liên kết của vụ việc, sự kiện theo thời gian, phát hiện theo mức độ nghiêm trọng và độ tin cậy
- **Sơ đồ liên kết** — kéo, thu phóng, trỏ chuột vào một mục để làm sáng các liên kết của mục đó, nhấn để xem chi tiết
- **Hạ tầng & dòng thời gian** — bản đồ hạ tầng và mọi sự kiện có ngày tháng
- **Chỉ báo** — mọi IOC, liên hệ, handle và ví, sẵn sàng để sao chép
- **Điều hướng** — tìm kiếm, nền sáng và nền tối, in ra PDF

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

## Kiến trúc

<details>
<summary><b>Cấu trúc dự án</b> — nhấn để mở rộng</summary>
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
│   ├── autoupdate.py           Background update of the skill and its tools when due (daily; CTI_AUTOUPDATE=0 off)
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

## Quy trình chuyên nghiệp

| Quy trình | Đối tượng | Tệp |
|----------|----------|------|
| **Xác minh nguồn tin báo chí** | Phóng viên, người kiểm chứng | `workflows/wf-journalist.md` |
| **Sàng lọc nhân sự** | Chuyên viên nhân sự, nhà tuyển dụng | `workflows/wf-hr-screening.md` |
| **Tình báo mối đe dọa mạng** | Nhà phân tích bảo mật, đội IR | `workflows/wf-threat-analyst.md` |
| **Ứng phó mối đe dọa mới nổi** | Nhà phân tích CTI trả lời một trigger CVE, advisory, chiến dịch hoặc actor | `workflows/wf-emerging-threat.md` |
| **Thám tử tư** | Thám tử có giấy phép, đội pháp chế | `workflows/wf-private-investigator.md` |

> Kích hoạt bằng `/flow [type]` để có lời nhắc hướng dẫn tương tác.

## Công bố plugin — nó chạy, gửi và tải những gì

Cài CTI Expert như một plugin (hoặc clone nó) mang lại cho Claude Code những thứ sau. Không gì ở đây chạy cho tới khi bạn gọi một lệnh, bắt đầu một phiên hoặc phê duyệt một lệnh gọi công cụ — trừ việc cập nhật tự động, được khởi động ở chế độ nền mỗi ngày một lần bởi lúc bắt đầu phiên, một lệnh hoặc MCP server (xem bên dưới; `CTI_AUTOUPDATE=0` để tắt).

**Tiến trình cục bộ nó khởi động**

- **Hook** (`hooks/hooks.json`, đều là `python3`):
  - `leakguard.py` — trước `Write` / `Edit` / `NotebookEdit`, chặn một lần ghi sẽ đưa dữ liệu vụ việc (e-mail kẻ vận hành, tên miền vụ việc, ID vụ việc) vào một tệp được theo dõi.
  - `actionguard.py` — trước `Bash` và các lệnh gọi MCP tool, hỏi xác nhận cho hành động ra ngoài (kích nổ trong sandbox, tạo tài khoản, xuất bản MISP).
  - `sessionguard.py` — khi bắt đầu phiên, báo backend tier nào khả dụng, số MCP tool có thay đổi không, kết quả lần cập nhật tự động gần nhất, và khởi động một lần cập nhật khi đến hạn. Nó ghi `intel_engine/MEMORY/hook_state.json`.
- **MCP server** `intel` — `intel_engine/harness/mcp-server`, một shim bash chạy `mcp_server.py` (stdio JSON-RPC) dưới venv của skill. Nó chỉ chạy cục bộ.
- **Script** dưới `scripts/` và `intel_engine/` mà skill bảo Claude chạy (thu thập, cơ sở tri thức, kết xuất báo cáo). `scripts/install.sh` cài gói Python bằng uv và pip, trình duyệt Camofox từ npm, và có thể thêm các binary tùy chọn (pandoc, Graphviz, Node.js). Nó chạy khi bạn chạy nó, và qua việc cập nhật tự động.
- **Cập nhật tự động** — `scripts/autoupdate.py`, được kiểm tra bởi hook SessionStart, bộ điều phối `scripts/backend/intel.py` và MCP server. Khi đến hạn (24 giờ sau lần chạy tốt gần nhất, 6 giờ sau lần thất bại) nó đưa bản Git của CTI Expert lên phiên bản mới nhất của nhánh `main`, chạy lại trình cài đặt với các nhóm tùy chọn máy này đang dùng, chạy `scripts/register.sh` khi các lệnh có thay đổi, rồi `scripts/smoke-test.sh` khi có script đó và Bash, ở chế độ nền với mức ưu tiên thấp, giới hạn 3 giờ. Nó không bao giờ ghi đè tệp bạn đã tự sửa, và quay lại bản trước nếu bản mới không khởi động được. Với bản cài dạng plugin, Claude Code tự cập nhật mã. Log trong `intel_engine/MEMORY/autoupdate/`, trạng thái trong `intel_engine/MEMORY/autoupdate.json`; `CTI_AUTOUPDATE=0` để tắt.

**Đích mạng — chỉ cho mục tiêu bạn đưa vào**

- **Chính mục tiêu** — các trang, bản ghi DNS và chứng chỉ TLS của tên miền, URL hoặc IP đang điều tra. Một mục tiêu thù địch chỉ được tải theo cách thụ động hoặc qua proxy bạn đã cấu hình.
- **Nguồn công khai không cần key** — certificate transparency (crt.sh), RDAP/WHOIS (endpoint WHOIS của ChongLuaDao cho `.vn`), Internet Archive Wayback Machine, passive DNS (CIRCL, HackerTarget), AlienVault OTX, tìm kiếm urlscan.io, CIRCL cve-search và NVD, Shodan InternetDB, GLEIF, Tranco, tìm kiếm mã nguồn trang của ScanMalware (`CTI_SCANMALWARE=0` để tắt), kho lưu trữ Reddit PullPush (`CTI_PULLPUSH=0` để tắt), abuse.ch Feodo Tracker, Tor Metrics (ExoneraTor, Onionoo), keyserver PGP, các blockchain explorer công khai, các container registry công khai, và các công cụ tìm kiếm mà `search_pivot` truy vấn. Khi có cấu hình proxy, tra cứu DNS đi qua proxy đến DNS-over-HTTPS của Google và Cloudflare. Chỉ hỏi khi bạn yêu cầu: XposedOrNot (`/breach-names`), NetAPI Top 1M (`/traffic --netapi`) và OpenPhish (`CTI_OPENPHISH_OPT_IN=1`).
- **Nhà cung cấp cần key — chỉ khi bạn thêm key vào `.env`**. Mỗi bên chỉ nhận selector bạn đang pivot. [`scripts/apikeys/registry.json`](../scripts/apikeys/registry.json) ánh xạ key với thứ chúng mở khóa. Gồm ANY.RUN, Censys, Cert Spotter, ChongLuaDao, UK Companies House, DNSlytics, Filmot, FOFA, GrayHatWarfare, Hudson Rock, Hunter.how, Intelligence X, IPinfo, Monid (chuyển nội dung tìm kiếm tới nhà cung cấp đứng sau từng endpoint), Netlas, OpenCorporates, OSINT Industries, CIRCL Passive DNS, PublicWWW, Quake, Quarry, SecurityTrails, SerpApi, Shodan, SocialListeningAPI, Spamhaus (danh sách chặn qua HTTPS và Intelligence API), Telegram (tài khoản nghiên cứu của chính bạn), THINKPOL, urlscan.io, Validin, VirusTotal, AbuseIPDB, Webamon, WhoisXML, WiGLE và ZoomEye. `--free-only` (hoặc `no_spend` trong phạm vi vụ việc) tắt mọi lệnh gọi tính phí.
- **Nguồn cập nhật — chỉ qua trình cài đặt** (của bạn hoặc của việc cập nhật tự động): kho mã nguồn này trên GitHub, PyPI, npm, nodejs.org, go.dev và Go module proxy, cùng GitHub releases; mỗi archive tải về đều được kiểm tra với checksum upstream công bố.
- **Hành động ra ngoài có cổng chặn** — kích nổ mẫu trong ANY.RUN hoặc Webamon, tạo tài khoản trên mục tiêu (`engage_account`, có thể dùng dịch vụ email tạm hoặc SMS công khai), và đẩy hoặc xuất bản lên MISP. Mỗi công cụ từ chối nếu không có xác nhận rõ ràng, và `actionguard.py` hỏi lại lần nữa.

**Những gì nó không bao giờ làm**: không telemetry, không analytics, và không gửi gì cho tác giả. API key được đọc từ môi trường của bạn hoặc `.env` bị gitignore và chỉ đi tới đúng nhà cung cấp của nó. Dữ liệu vụ việc ở lại trên đĩa: trong bản clone dưới `intel_engine/cases/`, `intel_engine/knowledge/` và `intel_engine/MEMORY/`, đều bị gitignore; trong bản cài plugin dưới data root `~/.config/cti-expert/` (hoặc `$CTI_DATA_HOME`), được liên kết từ các đường dẫn đó.

> [!IMPORTANT]
> **ANY.RUN: tra cứu chỉ-đọc; tự động nộp file khi chạy case có key.** `/cti` tải APK/installer tìm được vào `cases/<case>/bin/` và phân tích tĩnh; khi có `ANYRUN_API_KEY` và lượt chạy cho phép chi phí, file hoàn chỉnh được nộp lên sandbox. **Ở chế độ tự động mặc định, task này là công khai: ai cũng xem được file và không thể thu hồi.** Khi dùng `--review`, file được nộp ở chế độ riêng tư. `--free-only`, `no_spend`, `loop` mặc định (trừ `--full`) và chế độ không liên hệ trực tiếp đều chặn việc nộp. Khi dùng `--review` mà gói không cho phép task riêng tư, hệ thống từ chối trừ khi `ANYRUN_ALLOW_PUBLIC=1`. Lệnh `anyrun_submit` gọi trực tiếp vẫn cần xác nhận từng lần và `HARNESS_ALLOW_SUBMIT=1`. Xem [`SKILL.md`](../SKILL.md).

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

## Đóng góp

Chúng tôi hoan nghênh các đóng góp nghiên cứu, kỹ thuật mới và cải tiến quy trình.

<details>
<summary><b>Hướng dẫn đóng góp</b></summary>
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
