<#
.SYNOPSIS
  Clone or update AKTA / PF-Core / PCS siblings into a predictable layout.

.EXAMPLE
  .\scripts\clone_sibling_contracts.ps1
  $env:PF_CORE_REPO = "https://github.com/org/pf-core.git"
  .\scripts\clone_sibling_contracts.ps1
#>
param(
    [string]$SiblingsRoot = ""
)

$ErrorActionPreference = "Stop"
$Root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
if (-not $SiblingsRoot) {
    if ($env:SIBLINGS_ROOT) {
        $SiblingsRoot = $env:SIBLINGS_ROOT
    } else {
        $SiblingsRoot = Join-Path (Split-Path $Root -Parent) "siblings"
    }
}

New-Item -ItemType Directory -Force -Path $SiblingsRoot | Out-Null

function Resolve-CloneUrl {
    param([string[]]$Names)
    foreach ($name in $Names) {
        $val = [Environment]::GetEnvironmentVariable($name)
        if ($val) { return $val.Trim() }
    }
    return $null
}

function Clone-OrUpdate {
    param(
        [string]$Url,
        [string]$Dest,
        [string]$Label
    )
    if (-not $Url) {
        Write-Host "Skipping $Label (no clone URL set)"
        return $false
    }
    if (Test-Path (Join-Path $Dest ".git")) {
        Write-Host "Updating $Label at $Dest"
        git -C $Dest fetch --depth 1 origin
        $head = git -C $Dest rev-parse --verify --quiet origin/HEAD 2>$null
        if ($LASTEXITCODE -eq 0 -and $head) {
            git -C $Dest reset --hard origin/HEAD
        } else {
            git -C $Dest pull --ff-only
        }
    } elseif (Test-Path $Dest) {
        throw "$Dest exists but is not a git checkout"
    } else {
        Write-Host "Cloning $Label from $Url -> $Dest"
        git clone --depth 1 $Url $Dest
    }
    return $true
}

$pfUrl = Resolve-CloneUrl @("PF_CORE_REPO", "PF_CORE_REPO_CLONE_URL", "DEFAULT_PF_CORE_REPO_CLONE_URL")
$pcsUrl = Resolve-CloneUrl @("PCS_CORE_REPO", "PCS_CORE_REPO_CLONE_URL", "DEFAULT_PCS_CORE_REPO_CLONE_URL")
$aktaUrl = Resolve-CloneUrl @("AKTA_REPO", "AKTA_REPO_CLONE_URL", "DEFAULT_AKTA_REPO_CLONE_URL")

$pfDest = Join-Path $SiblingsRoot "pf-core"
$pcsDest = Join-Path $SiblingsRoot "pcs-core"
$aktaDest = Join-Path $SiblingsRoot "akta"

$any = $false
if (Clone-OrUpdate -Url $pfUrl -Dest $pfDest -Label "PF-Core") {
    $env:PF_CORE_REPO_PATH = $pfDest
    Write-Output "`$env:PF_CORE_REPO_PATH = '$pfDest'"
    $any = $true
}
if (Clone-OrUpdate -Url $pcsUrl -Dest $pcsDest -Label "PCS") {
    $env:PCS_CORE_REPO_PATH = $pcsDest
    Write-Output "`$env:PCS_CORE_REPO_PATH = '$pcsDest'"
    $any = $true
}
if (Clone-OrUpdate -Url $aktaUrl -Dest $aktaDest -Label "AKTA") {
    $env:AKTA_REPO_PATH = $aktaDest
    Write-Output "`$env:AKTA_REPO_PATH = '$aktaDest'"
    $any = $true
}

if (-not $any) {
    Write-Error @"
No sibling clone URLs configured.

Set PF_CORE_REPO / PCS_CORE_REPO / AKTA_REPO (or *_REPO_CLONE_URL aliases),
or point existing checkouts via PF_CORE_REPO_PATH / PCS_CORE_REPO_PATH / AKTA_REPO_PATH.

See docs/env.institutional.example
"@
}

Write-Host "Siblings root: $SiblingsRoot"
