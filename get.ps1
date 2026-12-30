<#
CTI Expert - install or update everything with one command (Windows PowerShell 5.1+, PowerShell 7+).

    irm https://raw.githubusercontent.com/7onez/cti-expert/main/get.ps1 | iex

With options (passed to scripts\install.ps1: -Go -Telegram -GHunt -CamofoxMcp -All):

    & ([scriptblock]::Create((irm https://raw.githubusercontent.com/7onez/cti-expert/main/get.ps1))) -All

It downloads the skill to %USERPROFILE%\.claude\skills\cti-expert, runs scripts\install.ps1 (tools and
Python packages) and scripts\register.sh through Git Bash (the /cti commands, in every coding agent on
this computer). It then updates itself once a day; run it again to update right away. Your cases, notes
and API keys are never touched.
macOS, Linux and WSL: get.sh.
#>
param([switch]$Go, [switch]$Telegram, [switch]$GHunt, [switch]$CamofoxMcp, [switch]$All, [switch]$KeepVenv)

# Runs in its own scope: `irm | iex` would otherwise leave every function and setting in the user's
# session. For the same reason a failure throws instead of calling `exit`, which would close the window.
& {
    param([string[]]$Flags, [bool]$AsFile)

    $ErrorActionPreference = 'Continue'   # Windows PowerShell 5.1 turns native stderr into errors under 'Stop'
    $repo = 'https://github.com/7onez/cti-expert.git'
    $branch = 'main'
    $needGB = 12
    $skills = Join-Path $env:USERPROFILE '.claude\skills'
    $dest = Join-Path $skills 'cti-expert'
    $setupPage = 'https://code.claude.com/docs/en/setup'

    function Write-Step([string]$Text) { Write-Host ''; Write-Host "==> $Text" -ForegroundColor Cyan }
    function Write-Note([string]$Text) { Write-Host "! $Text" -ForegroundColor Yellow }
    function Test-Tool([string]$Name) { return $null -ne (Get-Command $Name -ErrorAction SilentlyContinue) }

    function Read-YesNo([string]$Question, [bool]$Default) {
        # Nobody can answer in a script or a service: the answer is then no.
        $hint = if ($Default) { '[Y/n]' } else { '[y/N]' }
        try { $answer = Read-Host "$Question $hint" -ErrorAction Stop } catch { return $false }
        if (!$answer) { return $Default }
        return $answer -match '^\s*[Yy]'
    }

    function Test-Agent {
        foreach ($name in 'claude', 'codex', 'gemini', 'qwen', 'opencode', 'cursor', 'cursor-agent', 'copilot', 'droid', 'windsurf', 'omp', 'pi') {
            if (Test-Tool $name) { return $true }
        }
        foreach ($file in '.local\bin\claude.exe', '.claude.json') {
            if (Test-Path (Join-Path $env:USERPROFILE $file)) { return $true }
        }
        return $false
    }

    # Programs installed a moment ago are on the saved PATH, not yet on this window's. Every folder is
    # kept once: cmd.exe, which npm runs, stops finding programs when PATH passes 8,191 characters.
    function Update-Path {
        $saved = foreach ($scope in 'Machine', 'User') { [Environment]::GetEnvironmentVariable('Path', $scope) }
        $seen = @{}
        $folders = foreach ($folder in (@($saved) + $env:PATH) -split [IO.Path]::PathSeparator) {
            $key = $folder.Trim().TrimEnd('\')
            if ($key -and !$seen.ContainsKey($key)) { $seen[$key] = $true; $folder }
        }
        $env:PATH = $folders -join [IO.Path]::PathSeparator
    }

    # Git Bash, found from Git itself. Never `bash` from PATH: on Windows that is WSL.
    function Find-GitBash {
        $root = ("$(& git --exec-path)" -replace '\\', '/') -replace '/(mingw64|mingw32|ucrt64|clangarm64)/libexec/git-core/?$', ''
        $bash = Join-Path $root 'bin/bash.exe'
        if (Test-Path $bash) { return $bash }
        return $null
    }

    # A Git copy of its own, and not merely a folder inside someone's dotfiles repository.
    function Test-Checkout([string]$Dir) {
        if (!(Test-Path $Dir)) { return $false }
        if ("$(& git -C $Dir rev-parse --is-inside-work-tree 2>$null)" -ne 'true') { return $false }
        return "$(& git -C $Dir rev-parse --show-prefix 2>$null)" -eq ''
    }

    # Bring an existing copy to the newest version without ever overwriting the user's own edits:
    # `reset --keep` and `merge --ff-only` both stop when an edited file would have to change.
    function Update-Checkout([string]$Dir) {
        $before = "$(& git -C $Dir rev-parse -q --verify "refs/remotes/origin/$branch" 2>$null)"
        & git -C $Dir fetch --quiet origin "+refs/heads/${branch}:refs/remotes/origin/$branch"
        if ($LASTEXITCODE -ne 0) { Write-Note 'Could not reach GitHub. Continuing with the version you have.'; return }
        $ownCommits = $true
        if ($before -and "$(& git -C $Dir symbolic-ref -q --short HEAD 2>$null)" -eq $branch) {
            & git -C $Dir merge-base --is-ancestor HEAD $before
            $ownCommits = $LASTEXITCODE -ne 0
        }
        if ($ownCommits) { & git -C $Dir merge --quiet --ff-only "origin/$branch" *> $null }
        else { & git -C $Dir reset --quiet --keep "origin/$branch" *> $null }
        if ($LASTEXITCODE -ne 0) { Write-Note "$Dir has changes of your own, so it was not updated. Continuing with the version you have." }
    }

    try {
        Write-Host 'CTI Expert' -ForegroundColor White

        # Questions first, so the long part runs on its own
        if (!(Test-Path (Join-Path $skills '.venv'))) {
            $free = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($env:USERPROFILE)).AvailableFreeSpace / 1GB
            if ($free -lt $needGB -and !(Read-YesNo ("CTI Expert can use up to $needGB GB and this disk has {0:N0} GB free. Continue anyway?" -f [Math]::Floor($free)) $false)) {
                throw 'Stopped. Free some disk space, then run the same command again.'
            }
        }
        $wantClaude = !(Test-Agent) -and (Read-YesNo 'Claude Code is not installed yet. Install it too?' $true)

        if (!(Test-Tool 'git')) {
            Write-Step 'Installing Git'
            if (Test-Tool 'winget') {
                & winget install --id Git.Git --exact --source winget --accept-package-agreements --accept-source-agreements
                Update-Path
            }
            if (!(Test-Tool 'git')) { throw 'Install Git from https://git-scm.com/downloads/win, open a new window, then run the same command again.' }
        }
        if ($wantClaude) {
            Write-Step 'Installing Claude Code'
            & powershell -NoProfile -ExecutionPolicy Bypass -Command 'irm https://claude.ai/install.ps1 | iex'
            if ($LASTEXITCODE -ne 0) { Write-Note "Claude Code did not install. See $setupPage" }
            Update-Path
        }

        if (Test-Checkout $dest) {
            Write-Step 'Updating CTI Expert'
            Update-Checkout $dest
        }
        elseif (Test-Path $dest) {
            throw "$dest already exists but was not installed with Git, so it cannot be updated.`n  Rename that folder, then run the same command again. Your cases are in its intel_engine\cases folder."
        }
        else {
            Write-Step 'Downloading CTI Expert'
            New-Item -ItemType Directory -Force -Path $skills | Out-Null
            & git clone --quiet --depth 1 --branch $branch $repo $dest
            if ($LASTEXITCODE -ne 0) { throw 'The download failed. Check your internet connection and run the same command again.' }
        }

        Write-Step 'Installing the tools (about 15 minutes the first time)'
        & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $dest 'scripts\install.ps1') @Flags
        $toolsOk = $LASTEXITCODE -eq 0
        Update-Path

        Write-Step 'Adding the /cti commands'
        $bash = Find-GitBash
        if (!$bash) { throw 'Git Bash was not found. Open Git Bash and run: bash ~/.claude/skills/cti-expert/scripts/register.sh' }
        $savedHome = $env:HOME
        $env:HOME = $env:USERPROFILE
        try { & $bash ((Join-Path $dest 'scripts/register.sh') -replace '\\', '/') }
        finally { $env:HOME = $savedHome }
        if ($LASTEXITCODE -ne 0) { throw 'The commands were not added. Fix the lines marked x above, then run the same command again.' }

        Write-Host ''
        if (!$toolsOk) { Write-Note 'Some tools did not install (the lines marked XX above). Run the same command again to retry them.' }
        if (Test-Agent) { Write-Host 'Done. Restart your coding agent, then type: /cti example.com' -ForegroundColor Green }
        else { Write-Host "Done. Install Claude Code from $setupPage, then type: /cti example.com" -ForegroundColor Green }
        Write-Host 'It updates itself once a day. To update right away, run the same command again.'
    }
    catch {
        Write-Host ''
        Write-Host "x $($_.Exception.Message)" -ForegroundColor Red
        if ($AsFile) { exit 1 }
    }
} -Flags @(
    if ($Go) { '-Go' }
    if ($Telegram) { '-Telegram' }
    if ($GHunt) { '-GHunt' }
    if ($CamofoxMcp) { '-CamofoxMcp' }
    if ($All) { '-All' }
    if ($KeepVenv) { '-KeepVenv' }
) -AsFile ([bool]$PSCommandPath)
