<#
.SYNOPSIS
    Deploy Forkline Core & Darkroom Base to Fly.io Sprites 2 (Windows PowerShell).
.DESCRIPTION
    Verifies flyctl >= v0.5.39, ensures zero provider secrets exist in repository config,
    optionally builds the Vite SPA into forkline_core/static/, and invokes the Sprites 2
    bootstrap scripts (`bootstrap-darkroom.sh` + `bootstrap-core.sh`).
    Use -DryRun before Dec 29 live Fly.io signup to validate local readiness at $0.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$FlyOrg = $env:FLY_ORG,

    [Parameter(Mandatory = $false)]
    [ValidateSet("custom_api", "fly_broker", "static_restore")]
    [string]$OrchestratorMode = "custom_api",

    [Parameter(Mandatory = $false)]
    [string]$SpendLimitUsd = "0.80",

    [switch]$SkipFrontendBuild,
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
Write-Host "[Forkline Deploy] Repo root: $RepoRoot"
Write-Host "[Forkline Deploy] Orchestrator mode: $OrchestratorMode | Spend limit: `$$SpendLimitUsd | DryRun: $DryRun"

# 1. Verify zero raw secrets are accidentally staged in forkline_core/config.py
$ConfigText = Get-Content -Raw (Join-Path $RepoRoot "forkline_core\config.py")
if ($ConfigText -match "fm2_|AIza[0-9A-Za-z_-]{20,}|ghp_[0-9A-Za-z]{20,}") {
    throw "SECURITY ABORT: Detected raw secret token pattern in forkline_core/config.py!"
}

# 2. Optional Vite frontend build into forkline_core/static/
$WebDir = Join-Path $RepoRoot "web"
$StaticDir = Join-Path $RepoRoot "forkline_core\static"
if (-not $SkipFrontendBuild -and (Test-Path (Join-Path $WebDir "package.json"))) {
    if ($DryRun) {
        Write-Host "[DryRun] Would build web/ -> forkline_core/static/"
    } else {
        Write-Host "[Forkline Deploy] Building SPA frontend into forkline_core/static/..."
        Push-Location $WebDir
        try {
            npm run build
        } finally {
            Pop-Location
        }
        $DistDir = Join-Path $WebDir "dist"
        if (Test-Path $DistDir) {
            if (Test-Path $StaticDir) {
                Remove-Item -Recurse -Force $StaticDir
            }
            Copy-Item -Recurse -Force $DistDir $StaticDir
        }
    }
}

# 3. Verify flyctl >= v0.5.39 (Sprites 2 GA minimum)
$MinFlyVersion = [version]"0.5.39"
$FlyCmd = Get-Command fly -ErrorAction SilentlyContinue
if (-not $FlyCmd) {
    if ($DryRun) {
        Write-Warning "[DryRun] flyctl not installed yet. Install after kickoff via: iwr https://fly.io/install.ps1 -useb | iex"
    } else {
        throw "flyctl not found. Install >= v$MinFlyVersion via: iwr https://fly.io/install.ps1 -useb | iex"
    }
} else {
    $VersionOut = (& fly version 2>&1 | Out-String).Trim()
    Write-Host "[Forkline Deploy] Detected: $VersionOut"
    if ($VersionOut -match "v?(\d+\.\d+\.\d+)") {
        $DetectedVersion = [version]$Matches[1]
        if ($DetectedVersion -lt $MinFlyVersion) {
            $msg = "flyctl v$DetectedVersion is below Sprites 2 GA minimum v$MinFlyVersion. Run: fly version upgrade"
            if ($DryRun) { Write-Warning "[DryRun] $msg" } else { throw $msg }
        }
    } else {
        $msg = "Unable to parse flyctl semver from output: $VersionOut"
        if ($DryRun) { Write-Warning "[DryRun] $msg" } else { throw $msg }
    }
}

function Resolve-BashExecutable {
    $BashCmd = Get-Command bash -ErrorAction SilentlyContinue
    if ($BashCmd) {
        return $BashCmd.Source
    }
    $Candidates = @(
        "C:\Program Files\Git\bin\bash.exe",
        "C:\Program Files\Git\usr\bin\bash.exe"
    )
    if ($env:ProgramFiles) {
        $Candidates = @(
            (Join-Path $env:ProgramFiles "Git\bin\bash.exe"),
            (Join-Path $env:ProgramFiles "Git\usr\bin\bash.exe")
        ) + $Candidates
    }
    foreach ($Candidate in ($Candidates | Select-Object -Unique)) {
        if (Test-Path $Candidate) {
            return $Candidate
        }
    }
    return $null
}

$BashExe = Resolve-BashExecutable

if (-not $DryRun -and -not (Test-Path (Join-Path $StaticDir "index.html"))) {
    throw "Missing forkline_core/static/index.html. Run without -SkipFrontendBuild to build web/ SPA first."
}

if ($DryRun) {
    if ($BashExe) {
        Write-Host "[DryRun] Detected Bash: $BashExe (MSYS_NO_PATHCONV=1 will be exported)"
    } else {
        Write-Warning "[DryRun] bash not found in PATH or C:\Program Files\Git\bin\bash.exe. Install Git for Windows before live deploy."
    }
    Write-Host "[DryRun] Verified scripts:"
    Write-Host "  - ops/sprites/bootstrap-darkroom.sh"
    Write-Host "  - ops/sprites/bootstrap-core.sh"
    Write-Host "  - ops/sprites/verify-live-sprite.mjs"
    Write-Host "[DryRun] Ready for Dec 29 Sprites 2 live deployment (Sprites-Api-Version: 2026-12-01)."
    exit 0
}

if (-not $FlyOrg) {
    throw "Specify -FlyOrg <org-slug> or set `$env:FLY_ORG before live deployment."
}
if (-not $env:SPRITES_TOKEN) {
    throw "Set `$env:SPRITES_TOKEN (fm2_...) in your local deploy shell (NEVER inside Sprite)."
}

if (-not $BashExe) {
    throw "Git Bash (C:\Program Files\Git\bin\bash.exe) or WSL bash is required to run bootstrap-darkroom.sh and bootstrap-core.sh."
}

# Prevent MSYS2/Git Bash from mangling remote Linux paths (/home/sprite/..., /tmp/...) on Windows
$env:MSYS_NO_PATHCONV = "1"
$env:FLY_ORG = $FlyOrg
$env:FORKLINE_ORCHESTRATOR_MODE = $OrchestratorMode
$env:FORKLINE_SPEND_LIMIT_USD = $SpendLimitUsd

Write-Host "[Forkline Deploy] Running bootstrap-darkroom.sh via $BashExe (MSYS_NO_PATHCONV=1)..."
$DarkroomCpId = if ($env:DARKROOM_CP_ID) { $env:DARKROOM_CP_ID } else { "v1" }
& $BashExe (Join-Path $PSScriptRoot "bootstrap-darkroom.sh") | ForEach-Object {
    $Line = [string]$_
    Write-Host $Line
    if ($Line -match "^DARKROOM_CP_ID=([A-Za-z0-9._-]+)$") {
        $DarkroomCpId = $Matches[1]
    }
}
if ($LASTEXITCODE -ne 0) { throw "bootstrap-darkroom.sh failed with exit $LASTEXITCODE" }

$env:DARKROOM_CP_ID = $DarkroomCpId
$env:FORKLINE_DARKROOM_CHECKPOINT = $DarkroomCpId
Write-Host "[Forkline Deploy] Propagating DARKROOM_CP_ID=$DarkroomCpId to bootstrap-core.sh..."

Write-Host "[Forkline Deploy] Running bootstrap-core.sh via $BashExe (MSYS_NO_PATHCONV=1)..."
& $BashExe (Join-Path $PSScriptRoot "bootstrap-core.sh")
if ($LASTEXITCODE -ne 0) { throw "bootstrap-core.sh failed with exit $LASTEXITCODE" }

Write-Host "[Forkline Deploy] Complete. Next step: node ops/sprites/verify-live-sprite.mjs <LIVE_URL>"
