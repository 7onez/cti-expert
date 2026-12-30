<#
CTI Expert - all-in-one PowerShell tool installer
Usage: powershell -ExecutionPolicy Bypass -File .\scripts\install.ps1 [-Go] [-Telegram] [-GHunt] [-CamofoxMcp] [-All] [-KeepVenv] [-Help]
  (default) Everything below except the opt-in groups, including Camofox - the one browser
            engine (npm camofox-browser, pinned in intel_engine\WebPivot\references\
            camofox.json; its install script downloads the Camoufox Firefox engine) behind
            every DOM render, evidence screenshot, Cloudflare escalation and engage session
  -Go        Install Go-based tools (installs the latest stable Go - winget GoLang.Go, else
             the sha256-verified go.dev zip - when `go` is missing or older than 1.21)
  -Telegram  Install the Telegram stack into the skill venv (telethon, opentele2,
             qrcode[pil], python-socks[asyncio]) - research account only
  -GHunt     Install GHunt as an isolated CLI (uv tool / pipx)
  -CamofoxMcp  Install the jo-inc camofox-browser MCP browser (npm @askjo/camofox-browser,
             pinned in camofox.json `interactive_mcp`) under %USERPROFILE%\.camofox-jo, isolated
             from the engine; register it with `intel.py mcp --camofox --write`
  -All       -Go + -Telegram + -GHunt + -CamofoxMcp
  -KeepVenv  Never rebuild an existing skill venv that is below Python 3.12 (same as
             $env:CTI_KEEP_VENV=1); the install continues on it with a warning
  -Help      Show this help and exit without installing

Opt-outs (env): NO_CAMOFOX=1 NO_TELEGRAM=1 NO_GHUNT=1 CTI_KEEP_VENV=1

Shared venv: %USERPROFILE%\.claude\skills\.venv is shared with other skills. When it is below
Python 3.12 the installer builds a replacement BESIDE it on a uv-provided CPython, carries every
non-CTI package over, verifies it, and only then swaps the two directories by rename; the old
venv is kept as .venv.py<old>-<UTC>.bak (restore command printed). Any failure before the swap
leaves the old venv untouched and in use.

Runtimes it manages: Node.js latest LTS (winget OpenJS.NodeJS.LTS, else the nodejs.org zip
verified against SHASUMS256.txt into %LOCALAPPDATA%\Programs\cti-expert-node) when `node` is
missing or below the floor its consumers declare; Go for -Go. A Node/Go that already meets the
floor is left alone; the managed copies are upgraded in place on re-run.

Package engine: uv-first. Bootstraps Astral's uv (winget / official installer / pip),
creates the venv with `uv venv`, installs libs with `uv pip` and CLI tools with `uv tool`.
Falls back to py/python venv + pip/pipx when uv cannot be installed.
Supported platforms: Windows PowerShell 5.1+ and PowerShell 7+.
#>

[CmdletBinding()]
param(
    [switch]$Go,
    [switch]$Telegram,
    [switch]$GHunt,
    [switch]$CamofoxMcp,
    [switch]$All,
    [switch]$KeepVenv,
    [switch]$Help
)

if ($Help) {
    $helpLines = @(Get-Content -LiteralPath $PSCommandPath)
    $helpEnd = [Array]::IndexOf($helpLines, '#>')
    $helpLines[1..($helpEnd - 1)] | ForEach-Object { Write-Host $_ }
    exit 0
}

Set-StrictMode -Version Latest
# Intentionally NOT 'Stop'. In Windows PowerShell 5.1, $ErrorActionPreference='Stop'
# turns ANY native-command stderr write into a terminating NativeCommandError -- even
# when redirected (*>$null / 2>&1 | Out-Null all still throw) -- which aborts the script
# on tools that legitimately use stderr (pip/uv/git/go progress, python import probes).
# PowerShell 7 dropped that behavior. This script gates every native call on
# $LASTEXITCODE and throws explicitly, so 'Continue' is both sufficient and correct;
# cmdlets whose silent failure would mislog as success pass -ErrorAction Stop locally.
$ErrorActionPreference = "Continue"

if ($All) {
    $Go = $true
    $Telegram = $true
    $GHunt = $true
    $CamofoxMcp = $true
}

$SkillDir = (Resolve-Path (Join-Path $PSScriptRoot ".."))
$SkillRoot = Join-Path $env:USERPROFILE ".claude\skills"
$VenvDir = Join-Path $SkillRoot ".venv"
$VenvScripts = Join-Path $VenvDir "Scripts"
$VenvPython = Join-Path $VenvScripts "python.exe"
$VenvPip = Join-Path $VenvScripts "pip.exe"
# Vendor checkouts live in the skill's own (gitignored) vendor\ - wherever the skill is.
$VendorDir = Join-Path $SkillDir "vendor"

$script:Installed = 0
$script:Skipped = 0
$script:Failed = 0
$script:Failures = @()

function Write-Section {
    param([string]$Name)
    Write-Host ""
    Write-Host "> $Name" -ForegroundColor Cyan
}

function Log-Ok {
    param([string]$Message)
    Write-Host "  OK  $Message" -ForegroundColor Green
    $script:Installed++
}

function Log-Skip {
    param([string]$Message)
    Write-Host "  --  $Message (no update applied)" -ForegroundColor Yellow
    $script:Skipped++
}

function Log-Fail {
    param([string]$Message, [string]$Reason)
    Write-Host "  XX  $Message - $Reason" -ForegroundColor Red
    $script:Failed++
    $script:Failures += "$Message - $Reason" -replace '"', "'"
}

function Test-Command {
    param([string]$Name)
    return $null -ne (Get-Command $Name -ErrorAction SilentlyContinue)
}

# winget/choco/scoop update the PERSISTED PATH, not the current process. Refresh $env:PATH from
# the machine+user registry so a just-installed command is discoverable in THIS session. Every
# folder is kept once: this runs after each package, and a PATH that grows each time breaks cmd.exe
# at 8,191 characters and Windows itself at 32,767.
function Update-SessionPath {
    $machine = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    $user = [Environment]::GetEnvironmentVariable('Path', 'User')
    $seen = @{}
    $folders = foreach ($folder in "$machine;$user;$env:PATH" -split ';') {
        $key = $folder.Trim().TrimEnd('\')
        if ($key -and !$seen.ContainsKey($key)) { $seen[$key] = $true; $folder }
    }
    $env:PATH = $folders -join ';'
}

# Return an absolute java.exe path, or $null. Prefers PATH, then a Temurin install under
# Program Files (winget drops it there but may not have refreshed PATH yet this session).
function Resolve-JavaExe {
    $cmd = Get-Command java -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    foreach ($root in @($env:ProgramW6432, ${env:ProgramFiles}, ${env:ProgramFiles(x86)})) {
        if (-not $root) { continue }
        $base = Join-Path $root "Eclipse Adoptium"
        if (Test-Path $base) {
            $j = Get-ChildItem -Path $base -Recurse -Filter java.exe -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($j) { return $j.FullName }
        }
    }
    return $null
}

# Detect OS architecture robustly. RuntimeInformation.OSArchitecture is absent on
# some Windows PowerShell 5.1 / .NET Framework configs, where accessing it under
# Set-StrictMode throws PropertyNotFoundStrict; fall back to PROCESSOR_ARCHITECTURE.
function Get-OSArchitecture {
    try {
        $osArch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture
        if ($osArch) { return "$osArch" }
    }
    catch { }
    $procArch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
    switch ("$procArch".ToUpperInvariant()) {
        "AMD64" { return "X64" }
        "ARM64" { return "Arm64" }
        "X86"   { return "X86" }
        default { if ($procArch) { return "$procArch" } else { return "Unknown" } }
    }
}

function Test-PythonImport {
    param([string]$ImportName)
    if (!(Test-Path $VenvPython)) { return $false }
    & $VenvPython -c "import $ImportName" *> $null
    return $LASTEXITCODE -eq 0
}

function Invoke-Step {
    param(
        [string]$Name,
        [scriptblock]$Action
    )

    try {
        & $Action
        return $true
    }
    catch {
        Log-Fail $Name $_.Exception.Message
        return $false
    }
}

# Install Python packages into the skill venv. uv-first (a uv-created venv has no
# pip, so we target it via `uv pip --python`); fall back to the venv's own pip.
# Leaves $LASTEXITCODE set for the caller to check.
function Invoke-VenvPip {
    param([Parameter(ValueFromRemainingArguments = $true)] [string[]]$PipArgs)
    if (Test-Command "uv") {
        & uv pip install --python $VenvPython @PipArgs
    }
    else {
        & $VenvPython -m pip install @PipArgs
    }
}

# Bootstrap uv itself — the one dependency the uv-first path needs.
function Install-Uv {
    if (Test-Command "uv") { Log-Ok "uv present: $(uv --version)"; return }
    if (Test-Command "winget") {
        winget install --id astral-sh.uv --exact --accept-package-agreements --accept-source-agreements 2>&1 | Out-Host
    }
    if (!(Test-Command "uv")) {
        try { Invoke-RestMethod https://astral.sh/uv/install.ps1 | Invoke-Expression } catch {}
        $uvBin = Join-Path $env:USERPROFILE ".local\bin"
        if ((Test-Path (Join-Path $uvBin "uv.exe")) -and ($env:PATH -notlike "*$uvBin*")) {
            $env:PATH = "$uvBin;$env:PATH"
        }
    }
    if ((!(Test-Command "uv")) -and (Get-Command "py" -ErrorAction SilentlyContinue)) {
        py -m pip install --user uv *> $null
    }
    if (Test-Command "uv") { Log-Ok "uv installed" }
    else { Log-Skip "uv (install manually from https://astral.sh/uv; using pip/venv fallback)" }
}

# sha256 of a file, lowercase hex.
function Get-Sha256Hex {
    param([string]$Path)
    return (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant()
}

# Put $Dir on the persisted user PATH (future shells) and this session's PATH.
function Add-UserPath {
    param([string]$Dir)
    $userPath = [Environment]::GetEnvironmentVariable("PATH", "User")
    if ("$userPath" -notlike "*$Dir*") {
        [Environment]::SetEnvironmentVariable("PATH", (@($Dir, $userPath) | Where-Object { $_ }) -join ';', "User")
    }
    if ($env:PATH -notlike "*$Dir*") { $env:PATH = "$Dir;$env:PATH" }
}

# Clone $Repo into $Dir, or bring an existing checkout to the remote's current HEAD. fetch +
# hard reset (not `pull`): these are disposable vendor checkouts, and a pull refuses on any
# local edit or rewritten upstream history and then leaves the tool stale. A moved upstream
# is followed by repointing origin.
function Sync-GitRepo {
    param([string]$Dir, [string]$Repo)
    if (Test-Path (Join-Path $Dir ".git")) {
        $origin = (git -C $Dir remote get-url origin 2>$null)
        if ($origin -ne $Repo) { git -C $Dir remote set-url origin $Repo }
        git -C $Dir fetch --quiet --depth 1 origin HEAD
        if ($LASTEXITCODE -ne 0) { throw "git fetch failed" }
        git -C $Dir reset --quiet --hard FETCH_HEAD
        if ($LASTEXITCODE -ne 0) { throw "git reset failed" }
    }
    else {
        if (Test-Path $Dir) { Remove-Item -Recurse -Force $Dir }
        New-Item -ItemType Directory -Force -Path (Split-Path $Dir -Parent) | Out-Null
        git clone --quiet --depth 1 $Repo $Dir
        if ($LASTEXITCODE -ne 0) { throw "git clone failed" }
    }
}

# Global npm install of package spec $Spec (name@latest, or a pinned name@version). npm 11.x/12.x carry an install-script
# allowlist (`allow-scripts`) and npm 12 blocks every install script not on it; $AllowScripts
# names exactly the packages whose script the tool needs (comma-separated) - never an
# allow-all. Older npm has no such setting and runs scripts anyway, so the flag is only passed
# where this npm knows it. Leaves $LASTEXITCODE set.
function Invoke-NpmGlobal {
    param([string]$Spec, [string]$AllowScripts = "")
    $npmArgs = @("install", "-g")
    if ($AllowScripts) {
        $cfg = (npm config ls -l 2>$null | Out-String)
        if ($cfg -match '(?m)^allow-scripts ') { $npmArgs += "--allow-scripts=$AllowScripts" }
    }
    & npm @npmArgs $Spec 2>&1 | Out-Null
}

function Test-NpmGlobal {
    param([string]$Package)
    npm ls -g --depth=0 $Package *> $null
    return $LASTEXITCODE -eq 0
}

# Node.js floor, set by the strictest consumer: rea-agents 7.2.0 (optional REA layer,
# intel_engine\BinaryPivot\references\rea.json) declares engines
# "^22.23.4 || ^24.22.1 || >=26.12.1"; Camofox needs >=22, Pele >=20, Archify >=18.
# One entry per accepted major line; the last entry also admits every later major.
$NodeFloors = @("22.23.4", "24.22.1", "26.12.1")
$NodeManagedDir = Join-Path $env:LOCALAPPDATA "Programs\cti-expert-node"

function Test-NodeFloor {
    param([string]$Version)
    $v = $null
    if (-not [version]::TryParse($Version, [ref]$v)) { return $false }
    if ($v -ge [version]$NodeFloors[-1]) { return $true }
    foreach ($f in $NodeFloors) {
        $fv = [version]$f
        if ($fv.Major -eq $v.Major -and $v -ge $fv) { return $true }
    }
    return $false
}

function Get-NodeVersion {
    if (!(Test-Command "node")) { return "" }
    $raw = (& node --version 2>$null | Select-Object -First 1)
    if ($LASTEXITCODE -ne 0 -or !$raw) { return "" }
    return ([string]$raw).Trim().TrimStart('v')
}

# Latest Node LTS zip from nodejs.org, verified against the release's SHASUMS256.txt, unpacked
# into $NodeManagedDir (on the user PATH; `npm -g` installs land there too). $Have = the
# version already there (no download when it is the latest). Returns the latest version.
function Install-NodeOfficial {
    param([string]$Have = "")
    $arch = if ((Get-OSArchitecture) -match "Arm64") { "arm64" } else { "x64" }
    # Invoke-RestMethod emits a JSON array as ONE object; piping the variable enumerates it.
    $index = Invoke-RestMethod -UseBasicParsing -Uri "https://nodejs.org/dist/index.json"
    $rel = $index | Where-Object { $_.lts } | Select-Object -First 1
    if (!$rel) { throw "nodejs.org index lists no LTS release" }
    $ver = [string]$rel.version
    if ($ver.TrimStart('v') -eq $Have) { return $Have }
    $name = "node-$ver-win-$arch.zip"
    $sums = (Invoke-WebRequest -UseBasicParsing -Uri "https://nodejs.org/dist/$ver/SHASUMS256.txt").Content
    if ($sums -is [byte[]]) { $sums = [System.Text.Encoding]::UTF8.GetString($sums) }
    $line = ($sums -split "`n") | Where-Object { $_ -match "\s$([regex]::Escape($name))\s*$" } | Select-Object -First 1
    if (!$line) { throw "SHASUMS256.txt for $ver has no entry for $name" }
    $want = ($line.Trim() -split '\s+')[0].ToLowerInvariant()
    $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("node-" + [guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Force -Path $tmp | Out-Null
    try {
        $zip = Join-Path $tmp $name
        Invoke-WebRequest -UseBasicParsing -Uri "https://nodejs.org/dist/$ver/$name" -OutFile $zip
        $got = Get-Sha256Hex $zip
        if ($got -ne $want) { throw "sha256 mismatch for $name (got $got, published $want) - NOT installed" }
        Expand-Archive -Path $zip -DestinationPath $tmp -Force
        if (Test-Path $NodeManagedDir) { Remove-Item -Recurse -Force $NodeManagedDir -ErrorAction Stop }
        New-Item -ItemType Directory -Force -Path (Split-Path $NodeManagedDir -Parent) | Out-Null
        Move-Item -Path (Join-Path $tmp "node-$ver-win-$arch") -Destination $NodeManagedDir -ErrorAction Stop
        Add-UserPath $NodeManagedDir
    }
    finally { Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue }
    return $ver.TrimStart('v')
}

# Make `node` meet the floor: keep a Node that does, else winget OpenJS.NodeJS.LTS (install or
# upgrade), else the verified nodejs.org zip. The managed zip copy is kept at the latest LTS.
function Install-Node {
    $have = Get-NodeVersion
    $src = if ($have) { (Get-Command node).Source } else { "" }
    $managed = $src -and $src.StartsWith($NodeManagedDir, [System.StringComparison]::OrdinalIgnoreCase)
    if ($have -and -not $managed -and (Test-NodeFloor $have)) { Log-Ok "node v$have (present at $src; meets the floor $($NodeFloors -join ', '))"; return }
    if (-not $managed -and (Test-Command "winget")) {
        if ($have) { winget upgrade --id OpenJS.NodeJS.LTS --exact --accept-package-agreements --accept-source-agreements 2>&1 | Out-Null }
        if (-not $have -or $LASTEXITCODE -ne 0) { winget install --id OpenJS.NodeJS.LTS --exact --accept-package-agreements --accept-source-agreements 2>&1 | Out-Null }
        Update-SessionPath
        $now = Get-NodeVersion
        if ($now -and (Test-NodeFloor $now)) {
            if ($have -and $have -ne $now) { Log-Ok "node v$have -> v$now (winget OpenJS.NodeJS.LTS)" } else { Log-Ok "node v$now (winget OpenJS.NodeJS.LTS)" }
            return
        }
    }
    Invoke-Step "node" {
        $latest = Install-NodeOfficial -Have $(if ($managed) { $have } else { "" })
        if ($managed -and $have -eq $latest) { Log-Ok "node v$latest (latest LTS, $NodeManagedDir)" }
        elseif ($have) { Log-Ok "node v$have -> v$latest (nodejs.org, SHASUMS256 verified)" }
        else { Log-Ok "node v$latest (nodejs.org -> $NodeManagedDir, SHASUMS256 verified)" }
        $active = (Get-Command node -ErrorAction SilentlyContinue).Source
        if ($active -and -not $active.StartsWith($NodeManagedDir, [System.StringComparison]::OrdinalIgnoreCase)) {
            Write-Host "  !!  PATH resolves node to $active - put $NodeManagedDir first" -ForegroundColor Yellow
        }
    } | Out-Null
}

# Go: 1.21 is the oldest go that honours GOTOOLCHAIN=auto; from there each module's go line
# (httpx 1.27.4, amass 1.27.3, subfinder 1.26.10 ...) pulls the matching toolchain itself.
$GoFloor = [version]"1.21"
$GoManagedDir = Join-Path $env:LOCALAPPDATA "Programs\cti-expert-go"

function Get-GoVersion {
    if (!(Test-Command "go")) { return "" }
    $saved = $env:GOTOOLCHAIN; $env:GOTOOLCHAIN = "local"   # the installed toolchain, not a go.mod switch
    $raw = (& go version 2>$null | Select-Object -First 1)
    $env:GOTOOLCHAIN = $saved
    return ([regex]::Match([string]$raw, '\d+\.\d+(\.\d+)?')).Value
}

# Latest stable Go zip from go.dev (sha256 from go.dev/dl/?mode=json) into $GoManagedDir.
function Install-GoOfficial {
    param([string]$Have = "")
    $arch = if ((Get-OSArchitecture) -match "Arm64") { "arm64" } else { "amd64" }
    $releases = Invoke-RestMethod -UseBasicParsing -Uri "https://go.dev/dl/?mode=json"
    $rel = $releases | Where-Object { $_.stable } | Select-Object -First 1
    $file = $rel.files | Where-Object { $_.os -eq "windows" -and $_.arch -eq $arch -and $_.kind -eq "archive" } | Select-Object -First 1
    if (!$file) { throw "go.dev lists no windows-$arch archive" }
    $ver = ([string]$rel.version) -replace '^go', ''
    if ($ver -eq $Have) { return $Have }
    $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("go-" + [guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Force -Path $tmp | Out-Null
    try {
        $zip = Join-Path $tmp $file.filename
        Invoke-WebRequest -UseBasicParsing -Uri ("https://go.dev/dl/" + $file.filename) -OutFile $zip
        $got = Get-Sha256Hex $zip
        if ($got -ne $file.sha256) { throw "sha256 mismatch for $($file.filename) (got $got) - NOT installed" }
        Expand-Archive -Path $zip -DestinationPath $tmp -Force
        if (Test-Path $GoManagedDir) { Remove-Item -Recurse -Force $GoManagedDir -ErrorAction Stop }
        New-Item -ItemType Directory -Force -Path (Split-Path $GoManagedDir -Parent) | Out-Null
        Move-Item -Path (Join-Path $tmp "go") -Destination $GoManagedDir -ErrorAction Stop
        Add-UserPath (Join-Path $GoManagedDir "bin")
    }
    finally { Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue }
    return $ver
}

# Make `go` usable (>= 1.21): keep a found one, else winget GoLang.Go, else the go.dev zip.
# Returns $true when a usable go is on PATH.
function Install-GoToolchain {
    $have = Get-GoVersion
    $src = if ($have) { (Get-Command go).Source } else { "" }
    $managed = $src -and $src.StartsWith($GoManagedDir, [System.StringComparison]::OrdinalIgnoreCase)
    if ($have -and -not $managed -and ([version]$have -ge $GoFloor)) { Log-Ok "go $have (present at $src; GOTOOLCHAIN=auto fetches newer toolchains a module asks for)"; return $true }
    if (-not $managed -and (Test-Command "winget")) {
        if ($have) { winget upgrade --id GoLang.Go --exact --accept-package-agreements --accept-source-agreements 2>&1 | Out-Null }
        if (-not $have -or $LASTEXITCODE -ne 0) { winget install --id GoLang.Go --exact --accept-package-agreements --accept-source-agreements 2>&1 | Out-Null }
        Update-SessionPath
        $now = Get-GoVersion
        if ($now -and ([version]$now -ge $GoFloor)) { Log-Ok "go $now (winget GoLang.Go)"; return $true }
    }
    $ok = Invoke-Step "Go" {
        $latest = Install-GoOfficial -Have $(if ($managed) { $have } else { "" })
        if ($managed -and $have -eq $latest) { Log-Ok "go $latest (latest stable, $GoManagedDir)" }
        else { Log-Ok "go $latest (go.dev -> $GoManagedDir, sha256 verified)" }
    }
    return ($ok -and [bool](Get-GoVersion))
}

# Version the `camofox` CLI on PATH reports ("" when it is absent).
function Get-CamofoxVersion {
    if (!(Test-Command "camofox")) { return "" }
    $raw = (& camofox --version 2>$null | Select-Object -First 1)
    if ("$raw" -match '(\d+\.\d+\.\d+)') { return $Matches[1] }
    return ""
}

# The folder that holds $Command.exe, for a package whose setup does not touch PATH (LibreOffice,
# Graphviz, Tesseract, QPDF, BIND ...). $Folder is what the package calls its folder under Program
# Files or the per-user program folders; winget unpacks portable packages under its own.
function Find-CommandDir {
    param([string]$Command, [string]$WingetId, [string]$Folder)
    $places = @()
    if ($Folder) {
        foreach ($root in @($env:ProgramW6432, $env:ProgramFiles, ${env:ProgramFiles(x86)}, (Join-Path $env:LOCALAPPDATA "Programs"), $env:LOCALAPPDATA)) {
            if ($root) { $places += , @($root, "$Folder*") }
        }
    }
    foreach ($root in @((Join-Path $env:LOCALAPPDATA "Microsoft\WinGet\Packages"), (Join-Path $env:ProgramFiles "WinGet\Packages"))) {
        $places += , @($root, "$WingetId*")
    }
    foreach ($place in $places) {
        foreach ($dir in @(Get-ChildItem -LiteralPath $place[0] -Directory -Filter $place[1] -ErrorAction SilentlyContinue)) {
            $exe = Get-ChildItem -LiteralPath $dir.FullName -Recurse -File -Filter "$Command.exe" -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($exe) { return $exe.DirectoryName }
        }
    }
    return $null
}

# Is $Command ready to use? Reads PATH again (a setup changes the stored one, not this session's),
# then looks for the program and adds its folder.
function Resolve-InstalledCommand {
    param([string]$Command, [string]$WingetId, [string]$Folder)
    if (Test-Command $Command) { return $true }
    Update-SessionPath
    if (Test-Command $Command) { return $true }
    $dir = Find-CommandDir $Command $WingetId $Folder
    if ($dir) { Add-UserPath $dir }
    return (Test-Command $Command)
}

function Install-WingetPackage {
    param(
        [string]$Name,
        [string]$Command,
        [string]$WingetId,
        [string]$Folder = ""
    )

    if (!(Test-Command "winget")) {
        Log-Fail $Name "winget not found; install manually or add Git Bash/WSL for the Bash installer"
        return
    }

    $commandAvailableBefore = Resolve-InstalledCommand $Command $WingetId $Folder
    Invoke-Step $Name {
        if ($commandAvailableBefore) {
            $upgradeOutput = winget upgrade --id $WingetId --exact --accept-package-agreements --accept-source-agreements 2>&1 | Out-String
            $upgradeExitCode = $LASTEXITCODE
            if ($upgradeExitCode -eq 0) {
                if ($upgradeOutput -notmatch "No available upgrade found|No newer package versions are available") {
                    $upgradeOutput | Write-Host
                }
                Log-Ok "$Name updated"
            }
            elseif ($upgradeOutput -match "No installed package found matching input criteria") {
                Write-Host "  --  $Name command exists but is not registered under winget id '$WingetId'; treating it as externally managed" -ForegroundColor Yellow
                $script:Skipped++
            }
            elseif ($upgradeOutput -match "No available upgrade found|No newer package versions are available") {
                Write-Host "  --  $Name is already current" -ForegroundColor Yellow
                $script:Skipped++
            }
            else {
                $upgradeOutput | Write-Host
                Write-Host "  --  $Name checked for updates; no winget update applied" -ForegroundColor Yellow
                $script:Skipped++
            }
        }
        else {
            winget install --id $WingetId --exact --accept-package-agreements --accept-source-agreements | Out-Host
            if (Resolve-InstalledCommand $Command $WingetId $Folder) {
                Log-Ok $Name
            }
            else {
                throw "winget finished, but there is no '$Command' command"
            }
        }
    } | Out-Null
}

function Install-PipPackage {
    param(
        [string]$Package,
        [string]$ImportName = ""
    )

    $checkName = if ($ImportName) { $ImportName } else { ($Package -replace "-", "_") -replace "\[.*$", "" }
    $alreadyInstalled = Test-PythonImport $checkName

    Invoke-Step $Package {
        Invoke-VenvPip --quiet --upgrade $Package
        if ($LASTEXITCODE -ne 0) { throw "install (uv pip / pip) --upgrade failed" }
        if ($alreadyInstalled) { Log-Ok "$Package updated" } else { Log-Ok $Package }
    } | Out-Null
}

function Install-Blackbird {
    $alreadyInstalled = Test-PythonImport "blackbird"
    # Upstream moved from p1ngul1n0/blackbird; GitHub redirects the old URL, but follow it.
    $blackbirdRepo = "https://github.com/antoniaci/blackbird.git"
    $blackbirdDir = Join-Path $VendorDir "blackbird"
    Invoke-Step "blackbird" {
        Sync-GitRepo $blackbirdDir $blackbirdRepo
        # requirements.txt pins every package exactly (==). Installed as-is into the SHARED skill
        # venv those pins downgrade what the harness and report layers need (requests, urllib3,
        # rich, pillow ...), and the pinned aiohttp/pillow have no CPython 3.14 wheels. Install
        # the pins as floors from a temp copy - the checkout stays pristine (mirrors install.sh).
        $blackbirdReq = Join-Path $blackbirdDir "requirements.txt"
        if (!(Test-Path $blackbirdReq)) { throw "requirements.txt missing from the checkout" }
        $relaxedReq = Join-Path ([System.IO.Path]::GetTempPath()) ("blackbird-req-" + [guid]::NewGuid().ToString("N") + ".txt")
        try {
            (Get-Content $blackbirdReq) -replace '^([A-Za-z0-9_.-]+(\[[^\]]*\])?)==', '$1>=' | Set-Content -Path $relaxedReq -Encoding ASCII
            Invoke-VenvPip --quiet --upgrade -r $relaxedReq
            if ($LASTEXITCODE -ne 0) { throw "install -r blackbird requirements failed" }
        }
        finally { Remove-Item -Force $relaxedReq -ErrorAction SilentlyContinue }
        $sitePackages = & $VenvPython -c "import site; print(site.getsitepackages()[0])"
        Set-Content -Path (Join-Path $sitePackages "blackbird.pth") -Value $blackbirdDir -Encoding ASCII -ErrorAction Stop
        if ($alreadyInstalled) { Log-Ok "blackbird updated from source" } else { Log-Ok "blackbird (source checkout)" }
    } | Out-Null
}

function Install-AgentFlow {
    $alreadyInstalled = Test-PythonImport "agentflow"
    Invoke-Step "agentflow" {
        Invoke-VenvPip --quiet --upgrade --no-deps agentflow
        if ($LASTEXITCODE -ne 0) { throw "install --upgrade --no-deps agentflow failed" }
        if ($alreadyInstalled) { Log-Ok "agentflow updated" } else { Log-Ok "agentflow" }
    } | Out-Null
}

# Runs an installer and, if it fails, once more after a pause: on Windows a virus scanner often
# locks a file that was just written, and the next try goes through. Returns what the last try
# printed; $LASTEXITCODE says how it went.
function Invoke-TwoTries {
    param([scriptblock]$Command)
    foreach ($wait in 5, 0) {
        $out = & $Command 2>&1 | ForEach-Object { "$_".TrimEnd() } | Where-Object { $_ -and $_ -notmatch 'RemoteException$' }   # an empty error line reads as that name
        if ($LASTEXITCODE -eq 0) { break }
        if ($wait) { Start-Sleep -Seconds $wait }
    }
    return $out
}

# The line of a failed install that says why, with the lines around it on screen for a bug report.
function Get-Reason {
    param([string[]]$Out)
    $Out | Select-Object -Last 25 | ForEach-Object { Write-Host "      $_" -ForegroundColor DarkGray }
    foreach ($sign in '\bError: ', '^\s*npm (ERR!|error)\b', '\S') {
        $why = $Out | Where-Object { $_ -match $sign } | Select-Object -First 1
        if ($why) { return $why.Trim() }
    }
    return "no reason given"
}

function Install-PipxPackage {
    param(
        [string]$Package,
        [string]$Command,
        # $Package may be any spec uv/pipx accepts, including a `git+https://...`
        # URL, so $Label supplies a readable name for the log line.
        [string]$Label = $Package,
        # The Python version uv builds the tool with; empty = uv's choice.
        [string]$Python = ""
    )

    # uv-first: `uv tool` is the pipx replacement.
    if (Test-Command "uv") {
        $already = Test-Command $Command
        Invoke-Step $Label {
            $ok = $false
            if ($already) { uv tool upgrade $Package *> $null; if ($LASTEXITCODE -eq 0) { $ok = $true } }
            if (-not $ok) {
                # --force overwrites a stale shim left by a prior pip/pipx install
                # (uv refuses otherwise: "Executables already exist ... use --force").
                $pin = @(if ($Python) { "--python", $Python })
                $out = Invoke-TwoTries { uv tool install --force @pin $Package }
                if ($LASTEXITCODE -ne 0) { throw "uv tool install failed: $(Get-Reason $out)" }
            }
            if ($already) { Log-Ok "$Label updated (uv tool)" } else { Log-Ok "$Label (uv tool)" }
        } | Out-Null
        return
    }

    if (!(Test-Command "pipx")) {
        Invoke-Step "pipx" {
            & $VenvPython -m pip install --quiet --upgrade pipx
            if ($LASTEXITCODE -ne 0) { throw "pipx install failed" }
            Log-Ok "pipx"
        } | Out-Null
    }

    $pipxList = pipx list --short 2>$null
    $packageInstalled = $LASTEXITCODE -eq 0 -and ($pipxList | Where-Object { $_ -match "^$([regex]::Escape($Package))(?:\s|$)" })
    Invoke-Step $Label {
        if ($packageInstalled) {
            pipx upgrade $Package | Out-Host
            if ($LASTEXITCODE -eq 0) {
                Log-Ok "$Label updated"
            }
            else {
                Write-Host "  --  $Label checked for updates; no pipx update applied" -ForegroundColor Yellow
                $script:Skipped++
            }
        }
        else {
            if (Test-Command $Command) {
                Write-Host "  !!  Found stale '$Command' shim without pipx venv; reinstalling $Label" -ForegroundColor Yellow
            }
            pipx install --force $Package | Out-Host
            if ($LASTEXITCODE -ne 0) { throw "pipx install failed" }
            Log-Ok $Label
        }
    } | Out-Null
}

function Install-GoTool {
    param(
        [string]$Name,
        [string]$Command,
        [string]$Module
    )

    $alreadyInstalled = Test-Command $Command
    Invoke-Step $Name {
        # GOTOOLCHAIN=auto: a module whose go line is newer than the installed go builds with
        # the toolchain it names (downloaded and checksum-verified by the go command).
        $saved = $env:GOTOOLCHAIN; $env:GOTOOLCHAIN = "auto"
        try { go install $Module } finally { $env:GOTOOLCHAIN = $saved }
        if ($LASTEXITCODE -ne 0) { throw "go install failed" }
        if ($alreadyInstalled) { Log-Ok "$Name updated" } else { Log-Ok $Name }
    } | Out-Null
}

# An older copy of the same tool earlier on PATH silently wins over the one just
# installed, so the upgrade has no visible effect. Say so rather than reporting a
# success the shell will not honour.
function Write-ShadowWarning {
    param([string]$Command, [string]$InstallDir)

    $active = (Get-Command $Command -ErrorAction SilentlyContinue).Source
    if (!$active) { return }
    $expected = Join-Path $InstallDir $Command
    if ($active -ieq $expected -or $active -ieq "$expected.exe") { return }
    Write-Host "  !!  PATH resolves $Command to $active - shadows $expected" -ForegroundColor Yellow
}

function Install-GitHubReleaseBinary {
    param(
        [string]$Name,
        [string]$Command,
        [string]$Repo,
        [string]$AssetPattern,
        [string]$InstallDir,
        # Tools differ: TruffleHog answers `--version`, PhoneInfoga `version`.
        [string]$VersionArgs = "--version"
    )

    $alreadyInstalled = Test-Command $Command
    Invoke-Step $Name {
        New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
        $release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers @{ "User-Agent" = "cti-expert-installer" }

        # Compare installed vs latest before downloading tens of MB. Skipping purely
        # because the command exists would pin the box to whatever stale copy is on
        # PATH and make the tool un-upgradable.
        $latestVersion = ([regex]::Match([string]$release.tag_name, '\d+\.\d+(\.\d+)?')).Value
        $currentVersion = ""
        if ($alreadyInstalled) {
            $currentRaw = (& $Command $VersionArgs 2>&1 | Select-Object -First 1)
            $currentVersion = ([regex]::Match([string]$currentRaw, '\d+\.\d+(\.\d+)?')).Value
            if ($currentVersion -and $latestVersion -and $currentVersion -eq $latestVersion) {
                Log-Ok "$Name $currentVersion (latest)"
                Write-ShadowWarning $Command $InstallDir
                return
            }
        }

        $asset = $release.assets | Where-Object { $_.name -match $AssetPattern } | Select-Object -First 1
        if (!$asset) { throw "no matching release asset for pattern: $AssetPattern" }

        $tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("cti-expert-" + [System.Guid]::NewGuid().ToString("N"))
        New-Item -ItemType Directory -Force -Path $tempDir | Out-Null
        $archivePath = Join-Path $tempDir $asset.name

        try {
            Invoke-WebRequest -UseBasicParsing -Uri $asset.browser_download_url -OutFile $archivePath -Headers @{ "User-Agent" = "cti-expert-installer" }
            # Verify against the sha256 the release publishes: the asset's own `digest` (GitHub
            # computes it on upload), else the release's checksums file. Neither, or a mismatch,
            # and the archive is NOT installed.
            $want = ""
            $digestProp = $asset.PSObject.Properties["digest"]
            if ($digestProp -and ([string]$digestProp.Value) -match '^sha256:([0-9a-fA-F]{64})$') { $want = $Matches[1].ToLowerInvariant() }
            if (-not $want) {
                $sumsAsset = $release.assets | Where-Object { $_.name -match '(?i)(checksums?|sha256sums?)[^/]*\.txt$' } | Select-Object -First 1
                if ($sumsAsset) {
                    $sums = (Invoke-WebRequest -UseBasicParsing -Uri $sumsAsset.browser_download_url -Headers @{ "User-Agent" = "cti-expert-installer" }).Content
                    if ($sums -is [byte[]]) { $sums = [System.Text.Encoding]::UTF8.GetString($sums) }   # octet-stream on PS 5.1
                    $line = ($sums -split "`n") | Where-Object { $_ -match "^\s*([0-9a-fA-F]{64})\s+\*?$([regex]::Escape($asset.name))\s*$" } | Select-Object -First 1
                    if ($line) { $want = (($line.Trim() -split '\s+')[0]).ToLowerInvariant() }
                }
            }
            if (-not $want) { throw "$Repo $($release.tag_name) publishes no sha256 for $($asset.name) - NOT installed" }
            $got = Get-Sha256Hex $archivePath
            if ($got -ne $want) { throw "sha256 mismatch for $($asset.name) (got $got, published $want) - NOT installed" }
            if ($archivePath -match "\.zip$") {
                Expand-Archive -Path $archivePath -DestinationPath $tempDir -Force
            }
            else {
                tar -xf $archivePath -C $tempDir
                if ($LASTEXITCODE -ne 0) { throw "archive extract failed" }
            }

            $binaryName = if ($Command.EndsWith(".exe")) { $Command } else { "$Command.exe" }
            $binary = Get-ChildItem -Path $tempDir -Recurse -File | Where-Object { $_.Name -ieq $binaryName -or $_.Name -ieq $Command } | Select-Object -First 1
            if (!$binary) { throw "binary '$binaryName' not found in archive" }

            $target = Join-Path $InstallDir $binaryName
            Copy-Item -Path $binary.FullName -Destination $target -Force -ErrorAction Stop
            if ($env:PATH -notlike "*$InstallDir*") { $env:PATH = "$env:PATH;$InstallDir" }
            if ($alreadyInstalled -and $currentVersion) { Log-Ok "$Name $currentVersion -> $latestVersion" }
            elseif ($alreadyInstalled) { Log-Ok "$Name updated" }
            else { Log-Ok "$Name $latestVersion".Trim() }
            Write-ShadowWarning $Command $InstallDir
        }
        finally {
            if (Test-Path $tempDir) { Remove-Item -Recurse -Force $tempDir }
        }
    } | Out-Null
}

Write-Host "CTI Expert - Tool Installer" -ForegroundColor White
Write-Host "Platform:  Windows / $(Get-OSArchitecture)"
Write-Host "Skill:     $SkillDir"
Write-Host "Venv:      $VenvDir"
Write-Host "Installer: uv-first (pip/pipx/venv fallback)"
if ($Go) { Write-Host "Mode:      +go" }
if ($Telegram) { Write-Host "Mode:      +telegram" }
if ($GHunt) { Write-Host "Mode:      +ghunt" }
if ($CamofoxMcp) { Write-Host "Mode:      +camofox-mcp" }
if ($All) { Write-Host "Mode:      +all (go + telegram + ghunt + camofox-mcp)" }

Write-Section "uv (Astral package manager)"
Install-Uv
# uv installs CLI tools (maigret) into ~\.local\bin, and we drop the native `asn`
# wrapper there too. Put it on PATH for THIS session (immediate) and persist it to the
# user PATH (future shells) so the tools are found without a manual step.
$UvToolBin = Join-Path $env:USERPROFILE ".local\bin"
New-Item -ItemType Directory -Force -Path $UvToolBin | Out-Null
if ($env:PATH -notlike "*$UvToolBin*") { $env:PATH = "$UvToolBin;$env:PATH" }
$userPath = [Environment]::GetEnvironmentVariable("PATH", "User")
if ("$userPath" -notlike "*$UvToolBin*") {
    $newUserPath = if ([string]::IsNullOrEmpty($userPath)) { $UvToolBin } else { "$userPath;$UvToolBin" }
    try {
        [Environment]::SetEnvironmentVariable("PATH", $newUserPath, "User")
        Log-Ok "added $UvToolBin to your user PATH (new shells pick it up; reopen this one)"
    }
    catch {
        Write-Host "  !!  Could not persist PATH automatically ($($_.Exception.Message)). Run: uv tool update-shell" -ForegroundColor Yellow
    }
}
else {
    Log-Skip "$UvToolBin already on user PATH"
}

Write-Section "Python environment"
# Python floor for the skill venv: the current numpy (2.5) and networkx (3.7) need CPython 3.12+
# (matplotlib 3.11 needs 3.11+); on an older interpreter the resolver silently settles on old
# releases. With uv, an installed interpreter at or above the floor is used, else uv installs a
# managed CPython, newest first (3.14 is the version the skill is tested on). Mirrors install.sh.
$PyFloor = [version]"3.12"
$PyManagedPrefs = @("3.14", "3.13", "3.12")
function Get-PyVersion {
    param([string]$Exe)
    $v = (& $Exe -c "import sys; print('%d.%d' % sys.version_info[:2])" 2>$null | Select-Object -First 1)
    if ($LASTEXITCODE -ne 0 -or !$v) { return "" }
    return "$v".Trim()
}
function Get-UvPythonSpec {
    $found = (uv python find ">=$PyFloor" 2>$null | Select-Object -First 1)
    if ($LASTEXITCODE -eq 0 -and $found) { return "$found".Trim() }
    foreach ($v in $PyManagedPrefs) {
        uv python install $v *> $null
        if ($LASTEXITCODE -eq 0) { return $v }
    }
    return ""
}
# Baseline CTI packages are reinstalled below; optional packages must be carried
# because a core-only run would not reinstall them.
function Get-CtiVenvNames {
    $names = @()
    foreach ($f in @((Join-Path $SkillDir "scripts\requirements.txt"), (Join-Path $SkillDir "requirements.txt"))) {
        if (!(Test-Path $f)) { continue }
        foreach ($l in Get-Content $f) {
            $l = ($l -replace '#.*$', '').Trim()
            if ($l -match '^([A-Za-z0-9][A-Za-z0-9._-]*)') { $names += $Matches[1] }
        }
    }
    $names += @("cairosvg", "diagrams", "cloudscraper", "oletools", "agentflow", "msftrecon")
    return ($names -join ",")
}

# Carry-over planner, run by the OLD venv's python (mirrors install.sh venv_carry_plan): reads
# its freeze output and maps editable / URL installs to distribution names via direct_url.json.
# TSV rows: carry <name> <requirement line> / skip <name> <reason> / pth <file> <path>.
$VenvCarryPlanPy = @'
import json, os, re, sys, sysconfig
from importlib import metadata
from pathlib import Path
from urllib.parse import urlparse
from urllib.request import url2pathname

def norm(n):
    return re.sub(r"[-_.]+", "-", n).lower()

exclude = {norm(x) for x in sys.argv[2].split(",") if x}
site = Path(sysconfig.get_paths()["purelib"])
url_name, owned = {}, set()
rows = []
# Legacy pip editables have .egg-link files, not direct_url.json. A link whose
# source is gone is invisible to freeze, but still needs to be reported.
for link in sorted(site.glob("*.egg-link")):
    lines = link.read_text(encoding="utf-8", errors="replace").splitlines()
    if lines and lines[0]:
        path = (site / lines[0]).resolve()
        url_name[path.as_uri()] = link.stem
        if not path.is_dir():
            rows.append(("skip", link.stem, f"editable source no longer exists: {path}"))
for d in metadata.distributions():
    name = d.metadata["Name"]
    if not name:
        continue
    try:
        du = json.loads(d.read_text("direct_url.json") or "{}")
    except (OSError, ValueError):
        du = {}
    if isinstance(du, dict) and du.get("url"):
        url_name[du["url"].rstrip("/")] = name
    owned.update(os.path.realpath(f.locate()) for f in d.files or () if f.suffix == ".pth")

VCS = ("git+", "hg+", "svn+", "bzr+")
def local_path(target):
    if target.startswith("file:"):
        url = urlparse(target)
        return url2pathname(("//" + url.netloc if url.netloc not in ("", "localhost") else "") + url.path)
    if "://" in target or target.startswith(VCS):
        return None
    return target

for raw in open(sys.argv[1], encoding="utf-8-sig", errors="replace"):
    line = raw.strip()
    if not line or line.startswith("#"):
        continue
    if line.startswith(("-e ", "--editable ")):
        target = line.split(None, 1)[1].strip()
        p = local_path(target)
        key = Path(p).resolve().as_uri() if p else target
        egg = re.search(r"[#&]egg=([A-Za-z0-9._-]+)", target)
        name = url_name.get(key.rstrip("/")) or (egg.group(1) if egg else "-")
        if p is not None and not os.path.isdir(p):
            rows.append(("skip", name, f"editable source no longer exists: {p}"))
        elif name != "-":
            rows.append(("carry", name, line))
        else:
            rows.append(("skip", "editable distribution", "could not determine its package name"))
        continue
    m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*@\s*(\S+)", line)
    if m:
        name, p = m.group(1), local_path(m.group(3))
        if p is not None and not os.path.exists(p):
            rows.append(("skip", name, "installed from %s, which no longer exists" % p))
        else:
            rows.append(("carry", name, line))
        continue
    m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*(===|==|~=|>=|<=|!=|<|>)", line)
    if m:
        if norm(m.group(1)) not in exclude:
            rows.append(("carry", m.group(1), m.group(1) + (m.group(2) or "")))
        continue
    rows.append(("skip", "requirement", "unrecognised freeze entry; see the backup's freeze output"))

for fp in sorted(site.glob("*.pth")):
    if os.path.realpath(fp) in owned or fp.name == "easy-install.pth":
        continue
    body = [line.strip() for line in fp.read_text(encoding="utf-8", errors="replace").splitlines()
            if line.strip() and not line.lstrip().startswith("#")]
    if body and all(not line.startswith(("import ", "import\t")) and os.path.isabs(line) and os.path.isdir(line)
                    for line in body):
        rows.append(("pth", fp.name, str(fp)))
for r in rows:
    print("\t".join(r))
'@

$VenvVerifyPy = @'
import sys
from importlib import metadata
missing = []
for n in sys.argv[1:]:
    try:
        metadata.distribution(n)
    except metadata.PackageNotFoundError:
        missing.append(n)
print(" ".join(missing))
sys.exit(1 if missing else 0)
'@

# Upgrade the SHARED venv (below $PyFloor) without ever deleting it: build a replacement beside
# it on a uv-provided CPython, carry every non-CTI package over, verify, then swap the two
# directories by rename. Any failure before the swap removes only the replacement.
function Invoke-VenvUpgrade {
    param([string]$OldVer)
    $stamp = (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmssZ") + "-$PID"
    $new = "$VenvDir.new-$stamp"
    $newPy = Join-Path $new "Scripts\python.exe"
    $bak = "$VenvDir.py$OldVer-$stamp.bak"
    $work = Join-Path ([System.IO.Path]::GetTempPath()) ("cti-venv-" + [guid]::NewGuid().ToString("N"))
    $created = $false
    $carried = @(); $notCarried = @(); $skipped = @()
    try {
        $helpText = uv venv --help 2>$null | Out-String
        if ($helpText -notmatch '--relocatable') { throw "a working uv with 'uv venv --relocatable' is required" }
        New-Item -ItemType Directory -Path $new -ErrorAction Stop | Out-Null
        $created = $true
        New-Item -ItemType Directory -Path $work -ErrorAction Stop | Out-Null
        $spec = $null
        foreach ($v in $PyManagedPrefs) {
            uv python install $v *> $null
            if ($LASTEXITCODE -eq 0) { $spec = $v; break }
        }
        if (!$spec) { throw "uv could not install managed CPython ($($PyManagedPrefs -join ', '))" }
        # --relocatable keeps console scripts usable after the rename.
        $out = (uv venv --relocatable --managed-python --python $spec $new 2>&1 | Out-String)
        if ($LASTEXITCODE -ne 0) { throw "uv venv --python $spec failed: $($out.Trim())" }
        $freezeLines = @(uv pip freeze --python $VenvPython 2>$null)
        if ($LASTEXITCODE -ne 0) { $freezeLines = @(& $VenvPython -m pip freeze --all 2>$null) }
        if ($LASTEXITCODE -ne 0) { throw "could not list the old venv's packages (uv pip freeze / pip freeze)" }
        $freeze = Join-Path $work "freeze.txt"
        [System.IO.File]::WriteAllLines($freeze, [string[]]$freezeLines)
        $planPy = Join-Path $work "plan.py"
        [System.IO.File]::WriteAllText($planPy, $VenvCarryPlanPy)
        $plan = @(& $VenvPython $planPy $freeze (Get-CtiVenvNames) 2>$null)
        if ($LASTEXITCODE -ne 0) { throw "could not plan the carry-over" }
        $rows = @($plan | Where-Object { $_ } | ForEach-Object { , ($_ -split "`t", 3) })
        $carryRows = @($rows | Where-Object { $_[0] -eq "carry" })
        foreach ($r in @($rows | Where-Object { $_[0] -eq "skip" })) { $skipped += "$($r[1]) ($($r[2]))" }
        if ($carryRows.Count -gt 0) {
            $carryFile = Join-Path $work "carry.txt"
            [System.IO.File]::WriteAllLines($carryFile, [string[]]@($carryRows | ForEach-Object { $_[2] }))
            # Bulk first; when the set does not resolve together, one by one, collecting what fails.
            uv pip install --python $newPy --quiet -r $carryFile *> $null
            if ($LASTEXITCODE -eq 0) {
                $carried = @($carryRows | ForEach-Object { $_[1] })
            }
            else {
                foreach ($r in $carryRows) {
                    $one = Join-Path $work "one.txt"
                    [System.IO.File]::WriteAllLines($one, [string[]]@($r[2]))
                    uv pip install --python $newPy --quiet -r $one *> $null
                    if ($LASTEXITCODE -eq 0) { $carried += $r[1] }
                    else { $notCarried += $r[1] }
                }
            }
        }
        # Loose .pth path hooks (another skill's checkout on sys.path) come along as files.
        $newSite = (& $newPy -c "import sysconfig; print(sysconfig.get_paths()['purelib'])" 2>$null | Select-Object -First 1)
        if ($newSite) {
            foreach ($r in @($rows | Where-Object { $_[0] -eq "pth" })) {
                $dest = Join-Path "$newSite".Trim() $r[1]
                if (!(Test-Path $dest)) { Copy-Item -LiteralPath $r[2] -Destination $dest -ErrorAction Stop }
            }
        }
        $newVer = Get-PyVersion $newPy
        if (-not $newVer -or ([version]$newVer -lt $PyFloor)) { throw "the new venv's python does not run at $PyFloor+ ($newVer)" }
        if ($carried.Count -gt 0) {
            $verifyPy = Join-Path $work "verify.py"
            [System.IO.File]::WriteAllText($verifyPy, $VenvVerifyPy)
            $missing = (& $newPy $verifyPy @carried 2>&1 | Out-String).Trim()
            if ($LASTEXITCODE -ne 0) { throw "carried-over packages missing from the new venv: $missing" }
        }
        if (Test-Path -LiteralPath $bak) { throw "backup path already exists: $bak" }
        Move-Item -LiteralPath $VenvDir -Destination $bak -ErrorAction Stop
        try { Move-Item -LiteralPath $new -Destination $VenvDir -ErrorAction Stop }
        catch {
            try { Move-Item -LiteralPath $bak -Destination $VenvDir -ErrorAction Stop }
            catch {
                if ($created -and (Test-Path -LiteralPath $new)) { Remove-Item -Recurse -Force -LiteralPath $new -ErrorAction SilentlyContinue }
                Remove-Item -Recurse -Force -LiteralPath $work -ErrorAction SilentlyContinue
                Log-Fail "venv upgrade" "could not finish or roll back the rename; your original venv is preserved at $bak"
                exit 1
            }
            throw "could not move the new venv into place (old venv restored)"
        }
    }
    catch {
        if ($created -and (Test-Path -LiteralPath $new)) { Remove-Item -Recurse -Force -LiteralPath $new -ErrorAction SilentlyContinue }
        Remove-Item -Recurse -Force -LiteralPath $work -ErrorAction SilentlyContinue
        Log-Fail "venv upgrade" "$($_.Exception.Message) - kept $VenvDir (Python $OldVer) untouched"
        return
    }
    Remove-Item -Recurse -Force -LiteralPath $work -ErrorAction SilentlyContinue
    Log-Ok "venv upgraded: Python $OldVer -> $(Get-PyVersion $VenvPython), $($carried.Count) non-CTI package(s) carried over"
    Write-Host "    previous venv kept: $bak"
    $restoreFrom = $bak.Replace("'", "''")
    $restoreTo = $VenvDir.Replace("'", "''")
    Write-Host "    restore it with:    Move-Item -LiteralPath '$restoreTo' -Destination '$restoreTo.replaced-$stamp' -ErrorAction Stop; Move-Item -LiteralPath '$restoreFrom' -Destination '$restoreTo' -ErrorAction Stop"
    if ($notCarried.Count -gt 0) { Write-Host "  !!  not carried over (no install for the new Python): $($notCarried -join ', ')" -ForegroundColor Yellow }
    if ($skipped.Count -gt 0) { Write-Host "  !!  not carried over: $($skipped -join '; ')" -ForegroundColor Yellow }
}

if (Test-Path $VenvPython) {
    $venvVer = Get-PyVersion $VenvPython
    if ($venvVer -and ([version]$venvVer -lt $PyFloor)) {
        if ($KeepVenv -or $env:CTI_KEEP_VENV -eq "1") {
            Write-Host "  !!  keeping the existing venv at Python $venvVer (-KeepVenv / CTI_KEEP_VENV=1) - no upgrade" -ForegroundColor Yellow
        }
        elseif (Test-Command "uv") { Invoke-VenvUpgrade $venvVer }
    }
}
if (!(Test-Path $VenvPython)) {
    Invoke-Step "Python virtual environment" {
        if (Test-Command "uv") {
            $spec = Get-UvPythonSpec
            if ($spec) { uv venv --python $spec $VenvDir } else { uv venv $VenvDir }
        }
        elseif (Get-Command "py" -ErrorAction SilentlyContinue) {
            py -3 -m venv $VenvDir
        }
        elseif (Test-Command "python") {
            python -m venv $VenvDir
        }
        else {
            throw "Neither uv nor Python 3 found; install uv (https://astral.sh/uv) or Python"
        }
        if (!(Test-Path $VenvPython)) { throw "venv creation failed" }
        Log-Ok "created $VenvDir"
    } | Out-Null
}
else {
    Log-Skip "Python virtual environment"
}
& $VenvPython --version
$venvVer = Get-PyVersion $VenvPython
if ($venvVer -and ([version]$venvVer -lt $PyFloor)) {
    Write-Host "  !!  venv Python $venvVer remains below $PyFloor - numpy/networkx/matplotlib resolve to older releases" -ForegroundColor Yellow
}
if (Test-Command "uv") {
    Log-Ok "uv manages package installs (pip bootstrap not needed)"
}
else {
    Invoke-Step "pip upgrade" {
        & $VenvPython -m pip install --quiet --upgrade pip
        if ($LASTEXITCODE -ne 0) { throw "pip upgrade failed" }
        Log-Ok "pip upgraded"
    } | Out-Null
}

Write-Section "System tools"
Install-WingetPackage "Git" "git" "Git.Git"
Install-WingetPackage "GitHub CLI" "gh" "GitHub.cli"
Install-WingetPackage "jq" "jq" "jqlang.jq"
Install-WingetPackage "ExifTool" "exiftool" "OliverBetz.ExifTool" "ExifTool"
Install-WingetPackage "Pandoc" "pandoc" "JohnMacFarlane.Pandoc" "Pandoc"
Install-WingetPackage "LibreOffice" "soffice" "TheDocumentFoundation.LibreOffice" "LibreOffice"   # DOCX->PDF (document-style report PDF)
Install-WingetPackage "Poppler" "pdfinfo" "oschwartz10612.Poppler"
Install-WingetPackage "QPDF" "qpdf" "QPDF.QPDF" "qpdf"
Install-WingetPackage "Graphviz" "dot" "Graphviz.Graphviz" "Graphviz"   # cloud architecture figure (`dot`)
Install-WingetPackage "whois (Sysinternals)" "whois" "Microsoft.Sysinternals.Whois"
Install-WingetPackage "dig (ISC BIND)" "dig" "ISC.Bind" "ISC BIND"

# PlantUML renders the workflow .puml sources -> SVG/PNG (assets\workflow-*.svg). It needs Java
# and Graphviz (installed above). Best-effort and unconditional: a miss only means the committed
# workflow diagram assets can't be regenerated locally; it never blocks the report deliverables.
# NOTE: winget has NO PlantUML package, so never guess an id for it — use choco/scoop, else run
# the jar directly on a Temurin JRE (EclipseAdoptium.Temurin.17.JRE is the confirmed winget id).
if (Test-Command "plantuml") {
    Log-Skip "PlantUML (present)"
}
else {
    $plantumlDone = $false
    # 1) A package manager, if one is present, gives a real `plantuml` command (pulls JDK+graphviz).
    if (Test-Command "choco") {
        choco install plantuml -y 2>&1 | Out-Null
        Update-SessionPath
        if (Test-Command "plantuml") { Log-Ok "PlantUML (choco)"; $plantumlDone = $true }
    }
    if (-not $plantumlDone -and (Test-Command "scoop")) {
        scoop install plantuml 2>&1 | Out-Null
        Update-SessionPath
        if (Test-Command "plantuml") { Log-Ok "PlantUML (scoop)"; $plantumlDone = $true }
    }
    # 2) Universal fallback: ensure a JRE (winget), fetch plantuml.jar from the latest GitHub
    #    release, and write a `plantuml.cmd` shim that invokes the resolved java.exe by ABSOLUTE
    #    path — robust whether or not winget has refreshed PATH, now or at render time.
    if (-not $plantumlDone) {
        $javaExe = Resolve-JavaExe
        if (-not $javaExe -and (Test-Command "winget")) {
            winget install --id EclipseAdoptium.Temurin.17.JRE --exact --accept-package-agreements --accept-source-agreements 2>&1 | Out-Null
            Update-SessionPath
            $javaExe = Resolve-JavaExe
        }
        if ($javaExe) {
            try {
                $plantumlDir = Join-Path $VendorDir "plantuml"
                New-Item -ItemType Directory -Force -Path $plantumlDir | Out-Null
                $plantumlJar = Join-Path $plantumlDir "plantuml.jar"
                if (-not (Test-Path $plantumlJar)) {
                    $rel = Invoke-RestMethod -Uri "https://api.github.com/repos/plantuml/plantuml/releases/latest" -Headers @{ "User-Agent" = "cti-expert-installer" } -ErrorAction Stop
                    $asset = $rel.assets | Where-Object { $_.name -match '^plantuml-\d[\d.]*\.jar$' } | Select-Object -First 1
                    if (-not $asset) { $asset = $rel.assets | Where-Object { $_.name -match '\.jar$' } | Select-Object -First 1 }
                    if (-not $asset) { throw "no .jar asset in latest PlantUML release" }
                    Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $plantumlJar -ErrorAction Stop
                }
                $plantumlWrapper = Join-Path $UvToolBin "plantuml.cmd"
                Set-Content -Path $plantumlWrapper -Value "@echo off`r`n`"$javaExe`" -jar `"$plantumlJar`" %*" -Encoding ASCII -ErrorAction Stop
                Log-Ok "PlantUML (plantuml.jar + $javaExe -> $plantumlWrapper)"
            }
            catch {
                Log-Skip "PlantUML (download failed: $($_.Exception.Message); install manually: choco install plantuml)"
            }
        }
        else {
            Log-Skip "PlantUML (needs Java; install: winget install EclipseAdoptium.Temurin.17.JRE, then choco install plantuml)"
        }
    }
}

# Media / vision toolchain — ffmpeg + imagemagick preprocess A/V + image evidence;
# Node/npx runs the multix vision CLI (npx @mrgoonie/multix). See techniques/media-vision-analysis.md.
Install-WingetPackage "FFmpeg" "ffmpeg" "Gyan.FFmpeg"
Install-WingetPackage "ImageMagick" "magick" "ImageMagick.ImageMagick" "ImageMagick"
Install-WingetPackage "Tesseract OCR" "tesseract" "UB-Mannheim.TesseractOCR" "Tesseract-OCR"   # keyless local OCR fallback (UB-Mannheim build bundles vie/chi_sim + many langs)
Install-Node
# rmbg-cli (optional AI background removal). No install script is allowed: its blocked ones are
# onnxruntime-node's (fetches the optional CUDA provider only) and sharp's (a no-op check when
# the prebuilt @img package is present); both load without them.
if ((Test-Command "npm") -and (-not (Test-Command "rmbg") -or (Test-NpmGlobal "rmbg-cli"))) {
    $hadRmbg = Test-Command "rmbg"
    Invoke-NpmGlobal "rmbg-cli@latest"
    if ($LASTEXITCODE -eq 0 -and (Test-Command "rmbg")) { if ($hadRmbg) { Log-Ok "rmbg-cli updated (npm)" } else { Log-Ok "rmbg-cli (npm)" } }
    else { Log-Skip "rmbg-cli (optional; npm install -g rmbg-cli failed)" }
}
elseif (Test-Command "rmbg") { Log-Skip "rmbg-cli (present; not npm-managed)" }
else { Log-Skip "rmbg-cli (needs npm; optional)" }
# Local Whisper — keyless offline A/V transcription fallback (optional; pulls CTranslate2 + a model on first run)
if (Test-Command "whisper-ctranslate2") { Log-Skip "whisper-ctranslate2 (present)" }
elseif (Test-Command "uv") { uv tool install whisper-ctranslate2 2>&1 | Out-Null; if (Test-Command "whisper-ctranslate2") { Log-Ok "whisper-ctranslate2 (local transcription fallback)" } else { Log-Skip "whisper-ctranslate2 (optional; install failed)" } }
else { Log-Skip "whisper-ctranslate2 (optional local transcription fallback; needs uv)" }

Write-Section "Report PDF engine (xelatex / MiKTeX)"
# IntelReport's PDF render (intel.py report ... --pdf) shells out to pandoc + xelatex. This is a
# hard requirement for the PDF deliverable, so MiKTeX installs UNCONDITIONALLY (not gated on -All).
# Windows has no fontconfig/fc-list, so render_report cannot auto-detect fonts there; it now
# defaults to Times New Roman / Arial / Consolas (pinned in pick_fonts for win32) — all ship on
# Windows, cover Vietnamese, and xelatex loads them by name via the OS backend. So VN/CN PDFs
# render with no extra fonts. MiKTeX is large (hundreds of MB) and auto-fetches LaTeX packages on demand.
Install-WingetPackage "MiKTeX (xelatex)" "xelatex" "MiKTeX.MiKTeX" "MiKTeX"
if (Test-Command "initexmf") {
    # Enable unattended package installation so xelatex does not block on a first-use prompt.
    initexmf --set-config-value "[MPM]AutoInstall=1" 2>&1 | Out-Null
    Log-Ok "MiKTeX auto-install of missing LaTeX packages enabled"
}
else { Log-Skip "MiKTeX autoinstall config (run once: initexmf --set-config-value [MPM]AutoInstall=1)" }

Write-Section "Python: core skill requirements"
$requirements = Join-Path $SkillDir "scripts\requirements.txt"
if (Test-Path $requirements) {
    Invoke-Step "requirements.txt" {
        Invoke-VenvPip --quiet --upgrade -r $requirements
        if ($LASTEXITCODE -ne 0) { throw "install (uv pip / pip) --upgrade -r failed" }
        Log-Ok "requirements.txt (python-docx, matplotlib, networkx, numpy, whoisdomain)"
    } | Out-Null
}
else {
    Log-Fail "requirements.txt" "not found at $requirements"
}

Write-Section "Python: deep-layer pipeline (harness + IntelGraph)"
# The root requirements.txt carries the harness (claude-agent-sdk, pydantic, rich) and the
# IntelGraph renderers (matplotlib, graphviz) plus light collector extras (openpyxl, pyzbar,
# pillow). Small and pure-Python, so installed unconditionally — previously only in the root
# manifest a user had to run by hand, leaving /harness, the MCP server and IntelGraph's `dot`
# path silently unavailable.
$deepRequirements = Join-Path $SkillDir "requirements.txt"
if (Test-Path $deepRequirements) {
    Invoke-Step "requirements.txt [deep layer]" {
        Invoke-VenvPip --quiet --upgrade -r $deepRequirements
        if ($LASTEXITCODE -ne 0) { throw "install (uv pip / pip) --upgrade -r failed" }
        Log-Ok "requirements.txt [deep layer] (claude-agent-sdk, pydantic, rich, graphviz, openpyxl, pyzbar, pillow)"
    } | Out-Null
}
else {
    Log-Skip "requirements.txt [deep layer] (not found at $deepRequirements)"
}

Write-Section "Python: report diagram figures (cairosvg + diagrams)"
# cairosvg rasterizes the Diagram Design editorial SVGs into the DOCX report; diagrams
# (+ the Graphviz `dot` binary above) renders the Diagram AI Generator cloud figure.
# On Windows cairosvg needs cairo DLLs (ships via its wheels on most systems); if the
# import fails the DOCX simply falls back to the matplotlib diagrams.
Install-PipPackage "cairosvg"
Install-PipPackage "diagrams"

Write-Section "Python: OSINT tools"
# CLI-only tools go in via `uv tool`, not into the shared venv: the venv's Scripts
# dir is never added to PATH, so a venv-installed console script is invisible to
# the shell and to every Test-Command check the skill makes. Isolated envs also
# keep their dependency pins from colliding with each other inside the CTI venv.
Install-PipxPackage "maigret" "maigret"
Install-PipxPackage "sherlock-project" "sherlock"
Install-Blackbird
Install-PipxPackage "holehe" "holehe"
Install-PipxPackage "h8mail" "h8mail"
# theHarvester is NOT usable from PyPI: the only release there is an abandoned
# 0.0.1 placeholder that ships no theHarvester module and no CLI, and squats the
# top-level names `discovery` and `lib` in whatever environment it lands in.
# Upstream ships from git only, for Python 3.14: a package it pins has no build for a newer one.
Install-PipxPackage "git+https://github.com/laramies/theHarvester.git" "theHarvester" "theHarvester" -Python "3.14"
Install-PipxPackage "waymore" "waymore"
Install-PipPackage "cloudscraper" "cloudscraper"   # library, imported not executed
Install-PipPackage "oletools" "oletools"           # OLE/Office authorship + macro (olevba) — document metadata pivot
Install-PipxPackage "xeuledoc" "xeuledoc"
Install-AgentFlow

$msftreconAlreadyInstalled = Test-PythonImport "msftrecon"
Invoke-Step "msftrecon" {
    if (Test-Command "uv") {
        uv pip install --python $VenvPython --quiet --reinstall "git+https://github.com/Arcanum-Sec/msftrecon.git"
    }
    else {
        & $VenvPython -m pip install --quiet --upgrade --force-reinstall "git+https://github.com/Arcanum-Sec/msftrecon.git"
    }
    if ($LASTEXITCODE -ne 0) { throw "install from git (uv pip / pip) failed" }
    if ($msftreconAlreadyInstalled) { Log-Ok "msftrecon updated" } else { Log-Ok "msftrecon (M365/Azure tenant recon)" }
} | Out-Null

# agentflow 0.0.2 and msftrecon 0.1.0 require incompatible urllib3 ranges.
# Keep msftrecon's modern urllib3 dependency and let AgentFlow fall back to sequential enrichment if needed.
if ((Test-PythonImport "agentflow") -and (Test-PythonImport "msftrecon")) {
    Write-Host "  !!  agentflow and msftrecon have incompatible urllib3 requirements; keeping msftrecon-compatible urllib3 and using sequential enrichment fallback if AgentFlow fails" -ForegroundColor Yellow
    $script:Skipped++
}

Write-Section "sharetrace"
$sharetraceRepo = "https://github.com/7onez/sharetrace.git"
$sharetraceDir = Join-Path $VendorDir "sharetrace"
$sharetraceOk = Test-PythonImport "sharetrace"
Invoke-Step "sharetrace" {
    Sync-GitRepo $sharetraceDir $sharetraceRepo
    Invoke-VenvPip --quiet --upgrade -r (Join-Path $sharetraceDir "requirements.txt")
    if ($LASTEXITCODE -ne 0) { throw "install --upgrade -r sharetrace requirements failed" }
    $sitePackages = & $VenvPython -c "import site; print(site.getsitepackages()[0])"
    Set-Content -Path (Join-Path $sitePackages "sharetrace.pth") -Value $sharetraceDir -Encoding ASCII -ErrorAction Stop
    if ($sharetraceOk) { Log-Ok "sharetrace updated" } else { Log-Ok "sharetrace (share link identity extraction, 11 platforms)" }
} | Out-Null

Write-Section "Camofox (browser engine)"
# Every browser path - DOM renders (-render / -render-extract / render_confirm), evidence
# screenshots, the Cloudflare escalation (-solve-cf; FlareSolverr is its fallback), engage and the
# walled registries (masothue, OpenCorporates) - drives Camofox: a local REST server wrapping
# Camoufox, a Firefox fork with engine-level fingerprint spoofing. The pinned npm release lives in
# intel_engine\WebPivot\references\camofox.json (RULE 3); npm installs it on Windows too (Node 22+).
# Its install script downloads and validates the engine, so it is the one script allowed; an npm
# that rejects the install that way gets the package installed and then that step
# (`npm run browser:install`) run by hand. The engine starts the loopback server on demand.
if ($env:NO_CAMOFOX -eq "1") {
    Write-Host "  --  Camofox skipped (NO_CAMOFOX=1)" -ForegroundColor Yellow
}
elseif (!(Test-Command "npm")) {
    Log-Fail "camofox" "needs npm from Node.js >= 22 (see the node step above)"
}
else {
    Invoke-Step "camofox" {
        $pkg = (Get-Content -Raw (Join-Path $SkillDir "intel_engine\WebPivot\references\camofox.json") -ErrorAction Stop | ConvertFrom-Json).package
        if (-not $pkg.name -or -not $pkg.version) { throw "camofox.json has no package.name / package.version" }
        $spec = "$($pkg.name)@$($pkg.version)"
        $have = Get-CamofoxVersion
        if ($have -eq $pkg.version) { Log-Ok "camofox $have (already installed)"; return }
        Invoke-NpmGlobal $spec $pkg.name
        if ($LASTEXITCODE -ne 0) {
            $out = Invoke-TwoTries { npm install -g $spec }
            if ($LASTEXITCODE -eq 0) {
                Push-Location (Join-Path (npm root -g) $pkg.name)
                try { $out = & npm run browser:install 2>&1 | ForEach-Object { "$_" } } finally { Pop-Location }
            }
            if ($LASTEXITCODE -ne 0) { throw "npm install -g $spec failed: $(Get-Reason $out)" }
        }
        $now = Get-CamofoxVersion
        if ($now -ne $pkg.version) { throw "installed, but camofox --version reports '$now' (is the npm global bin on PATH?)" }
        if ($have) { Log-Ok "camofox $have -> $now (npm; a running server keeps the old build until 'camofox server stop')" }
        else { Log-Ok "camofox $now (npm + Camoufox engine)" }
    } | Out-Null
}

# Camofox MCP browser (optional; jo-inc upstream, NOT the engine). Opt-in with -CamofoxMcp / -All.
# wp_camofox_mcp.py installs the pinned upstream package under its own prefix with its own
# Camoufox build, so the engine's camofox install above is untouched.
Write-Section "Camofox MCP browser (jo-inc camofox-browser)"
if (-not $CamofoxMcp) {
    Write-Host "  --  Camofox MCP browser not requested (add -CamofoxMcp or -All)" -ForegroundColor Yellow
}
elseif (!(Test-Command "npm")) {
    Log-Fail "camofox-mcp" "needs npm from Node.js >= 22 (see the node step above)"
}
else {
    Invoke-Step "camofox-mcp" {
        $out = & $VenvPython (Join-Path $SkillDir "intel_engine\WebPivot\tools\wp_camofox_mcp.py") install 2>&1
        if ($LASTEXITCODE -ne 0) { throw (($out | Select-Object -Last 1) -as [string]) }
        Log-Ok (($out | Select-Object -Last 1) -as [string])
        Write-Host "    Register it: python scripts\backend\intel.py mcp --camofox --host <claude|codex|omp|all> --write"
    } | Out-Null
}

# Telegram stack (optional; `intel.py telegram` research collector). Opt-in with -Telegram / -All,
# never baseline. Installs into the skill venv; the analyst runs the QR login in their own terminal.
Write-Section "Telegram stack (telethon + opentele2)"
if (-not $Telegram) {
    Write-Host "  --  Telegram stack not requested (add -Telegram or -All)" -ForegroundColor Yellow
}
elseif ($env:NO_TELEGRAM -eq "1") {
    Write-Host "  --  Telegram stack skipped (NO_TELEGRAM=1)" -ForegroundColor Yellow
}
else {
    Invoke-VenvPip --quiet --upgrade telethon opentele2 "qrcode[pil]" "python-socks[asyncio]" *> $null
    if ($LASTEXITCODE -eq 0) {
        Log-Ok "telethon + opentele2 + qrcode[pil] + python-socks[asyncio]"
        Write-Host "    Next steps:"
        Write-Host "      - Use a DEDICATED research Telegram account only - never a personal one."
        Write-Host "      - In your own terminal: python scripts/backend/intel.py telegram login --qr --profile desktop"
        Write-Host "      - TELEGRAM_API_ID / TELEGRAM_API_HASH are optional with opentele2 (desktop profile)."
        Write-Host "      - Note: client-impersonating logins are against Telegram's API terms; the account may be banned."
    }
    else {
        Log-Skip "Telegram stack (optional; pip install telethon opentele2 qrcode[pil] python-socks[asyncio] failed)"
    }
}

# GHunt (optional; Google account OSINT CLI). Opt-in with -GHunt / -All, never baseline. Isolated
# CLI (uv tool, pipx fallback) so its pinned deps never touch the skill venv. A miss is a skip.
Write-Section "GHunt (Google account OSINT)"
if (-not $GHunt) {
    Write-Host "  --  GHunt not requested (add -GHunt or -All)" -ForegroundColor Yellow
}
elseif ($env:NO_GHUNT -eq "1") {
    Write-Host "  --  GHunt skipped (NO_GHUNT=1)" -ForegroundColor Yellow
}
else {
    $ghuntVia = $null
    if (Test-Command "uv") {
        # ghunt 2.3.4 caps pillow below 11, which has no wheels past CPython 3.13 - and uv may
        # already hold a newer managed CPython (theHarvester needs >= 3.14), so bound it.
        uv tool install --force --python ">=3.10,<3.14" ghunt *> $null
        if ($LASTEXITCODE -eq 0) { $ghuntVia = "uv tool" }
    }
    if (-not $ghuntVia -and (Test-Command "pipx")) {
        pipx install --force ghunt *> $null
        if ($LASTEXITCODE -eq 0) { $ghuntVia = "pipx" }
    }
    if ($ghuntVia) {
        Log-Ok "ghunt ($ghuntVia)"
        Write-Host "    Next step: ghunt login   (with a dedicated research Google account)"
    }
    else {
        Log-Skip "ghunt (optional; install with: uv tool install ghunt  or  pipx install ghunt)"
    }
}

Write-Section "Go tools"
if ($Go) {
    if (Install-GoToolchain) {
        $goPath = ("$(go env GOPATH)" -split ';')[0].Trim()
        if (!$goPath) { $goPath = Join-Path $env:USERPROFILE "go" }
        $goBin = "$(go env GOBIN)".Trim()
        if (!$goBin) { $goBin = Join-Path $goPath "bin" }
        New-Item -ItemType Directory -Force -Path $goBin | Out-Null
        Add-UserPath $goBin   # `go install` targets are not on a fresh shell's PATH otherwise

        $arch = Get-OSArchitecture
        $phoneInfogaArch = if ($arch -eq "Arm64") { "arm64" } else { "x86_64|amd64" }
        Install-GitHubReleaseBinary "PhoneInfoga" "phoneinfoga" "sundowndev/phoneinfoga" "Windows.*($phoneInfogaArch).*(zip|tar\.gz)$" $goBin "version"
        Install-GoTool "Subfinder" "subfinder" "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
        # Amass v5 moved the module to /v5 and the CLI to cmd/amass (v4/...@master no longer
        # resolves to a release).
        Install-GoTool "Amass" "amass" "github.com/owasp-amass/amass/v5/cmd/amass@latest"
        Install-GoTool "GAU" "gau" "github.com/lc/gau/v2/cmd/gau@latest"
        # The repo now lives at github.com/gitleaks/gitleaks, but its go.mod still declares
        # github.com/zricethezav/gitleaks/v8 - `go install` must use the declared module path.
        Install-GoTool "Gitleaks" "gitleaks" "github.com/zricethezav/gitleaks/v8@latest"
        Install-GoTool "httpx" "httpx" "github.com/projectdiscovery/httpx/cmd/httpx@latest"

        # TruffleHog is Go (v3) — the PyPI `trufflehog` is the abandoned v2 Python
        # tool and does not understand the v3 syntax this skill documents
        # (`trufflehog github --repo=... --only-verified`). `go install` also refuses
        # this module ("go.mod contains replace directives"), so take the release
        # binary. Assets use lowercase GOARCH: trufflehog_<ver>_windows_amd64.tar.gz.
        $truffleArch = if ($arch -eq "Arm64") { "arm64" } else { "amd64" }
        Install-GitHubReleaseBinary "TruffleHog" "trufflehog" "trufflesecurity/trufflehog" "_windows_$truffleArch\.tar\.gz$" $goBin
    }
}
else {
    Write-Host "  --  Skipped (add -Go to install Go tools; installs Go itself when missing)" -ForegroundColor Yellow
}

Write-Section "Report diagram engine (Pele)"
# IntelGraph renders every Mermaid figure with Pele: one ~700 KB module run by the Node.js
# installed above, no browser. The pinned npm tarball named in intel_engine\IntelGraph\references\
# pele.json is sha512-verified before extraction into IntelGraph\vendor\pele\. PNG/PDF come from
# headless Edge (always present on Windows; no rsvg-convert package there), with full emoji/CJK
# glyph fallback — cairosvg is only the last resort. Installed UNCONDITIONALLY.
Invoke-Step "pele" {
    & $VenvPython (Join-Path $SkillDir "intel_engine\IntelGraph\scripts\pele_fetch.py")
    if ($LASTEXITCODE -ne 0) { throw "pele_fetch.py failed (render_mermaid.py retries on first use)" }
    if (!(Test-Command "node") -and !(Test-Command "bun")) { Log-Skip "pele needs Node.js 20+ or Bun to run" }
    else { Log-Ok "pele (Mermaid -> SVG; PNG/PDF via headless Edge)" }
} | Out-Null

Write-Section "ASN lookup (native asn command)"
$asnSrc = Join-Path $SkillDir "scripts\asn.ps1"
$asnWrapper = Join-Path $UvToolBin "asn.cmd"
Invoke-Step "asn" {
    if (!(Test-Path $asnSrc)) { throw "asn.ps1 not found at $asnSrc" }
    Set-Content -Path $asnWrapper -Value "@echo off`r`npowershell -NoProfile -ExecutionPolicy Bypass -File `"$asnSrc`" %*" -Encoding ASCII -ErrorAction Stop
    Log-Ok "asn (native keyless IP/ASN/domain lookup; e.g. 'asn 8.8.8.8', 'asn AS15169')"
} | Out-Null
Write-Host "  Full nitefood/asn (BGP graphs, traceroute, RPKI) needs a Unix shell -- run scripts/install.sh in WSL." -ForegroundColor DarkGray

Write-Host ""
Write-Host "-----------------------------------------"
Write-Host "OK Installed: $script:Installed  -- Skipped: $script:Skipped  XX Failed: $script:Failed"
# This counts as today's update, so no session starts the same work again in the background.
if (Test-Path $VenvPython) {
    $failures = $script:Failures
    & $VenvPython (Join-Path $SkillDir "scripts\autoupdate.py") record -- @failures 2>$null | Out-Null
}
if ($script:Failed -gt 0) {
    Write-Host "Some tools failed. Check the error lines above; failures may be from PATH refresh, package registration, network, or upstream module changes." -ForegroundColor Red
    exit 1
}
