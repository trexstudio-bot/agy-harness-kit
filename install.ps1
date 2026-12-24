<#
.SYNOPSIS
    AGY Harness Kit - Windows Installer, Upgrader & Rollback (PowerShell 5.1+ / 7+).

.DESCRIPTION
    Pure-ASCII cross-platform installer for agy-harness, skill-guard, and context-mode.
    Creates timestamped backups before upgrading, preserves user config at
    %USERPROFILE%\.gemini\config\agy-harness.json, validates real Python 3 (catching the
    Microsoft Store stub), optionally installs Node dependencies for context-mode, and
    runs harness_doctor.py post-install.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\install.ps1
    powershell -ExecutionPolicy Bypass -File .\install.ps1 -Upgrade
    powershell -ExecutionPolicy Bypass -File .\install.ps1 -Lang zh-HK
    powershell -ExecutionPolicy Bypass -File .\install.ps1 -Rollback
    powershell -ExecutionPolicy Bypass -File .\install.ps1 -Uninstall
#>
[CmdletBinding()]
param(
    [string[]]$Plugins = @('agy-harness', 'skill-guard', 'context-mode'),
    [switch]$Upgrade,
    [switch]$Rollback,
    [switch]$Uninstall,
    [switch]$PurgeConfig,
    [string]$Version = '',
    [ValidateSet('', 'en', 'zh-HK')]
    [string]$Lang = '',
    [string]$PluginsDir = '',
    [switch]$SkipNpm,
    [switch]$SkipDoctor,
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Write-Ok([string]$Msg)   { Write-Host "[OK]   $Msg" -ForegroundColor Green }
function Write-Info([string]$Msg) { Write-Host "[INFO] $Msg" -ForegroundColor Gray }
function Write-Warn([string]$Msg) { Write-Host "[WARN] $Msg" -ForegroundColor Yellow }

function Find-Python3 {
    $candidates = @(
        @{ Cmd = 'python3'; Args = @() },
        @{ Cmd = 'python';  Args = @() },
        @{ Cmd = 'py';      Args = @('-3') }
    )
    foreach ($c in $candidates) {
        $found = Get-Command $c.Cmd -ErrorAction SilentlyContinue
        if (-not $found) { continue }
        $prev = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try {
            $ver = & $c.Cmd @($c.Args) --version 2>&1 | Out-String
            if ($LASTEXITCODE -eq 0 -and $ver -match 'Python 3\.') {
                return $c
            }
        } catch {
            # ignore store alias failures
        } finally {
            $ErrorActionPreference = $prev
        }
    }
    return $null
}

function Copy-PluginTree([string]$Src, [string]$Dst) {
    if (-not (Test-Path $Dst)) {
        New-Item -ItemType Directory -Path $Dst -Force | Out-Null
    }
    $excludeDirs = @('node_modules', '__pycache__', '.venv', 'venv', '.git')
    $excludeFiles = @('.DS_Store', 'Thumbs.db', '*.pyc')
    $roboArgs = @($Src, $Dst, '/MIR', '/NFL', '/NDL', '/NJH', '/NJS', '/NC', '/NS', '/NP', '/XD') + $excludeDirs + @('/XF') + $excludeFiles
    & robocopy @roboArgs | Out-Null
    if ($LASTEXITCODE -ge 8) {
        throw "robocopy failed copying $Src -> $Dst (exit $LASTEXITCODE)"
    }
}

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $PluginsDir) {
    $PluginsDir = Join-Path $env:USERPROFILE '.gemini\config\plugins'
}
$ConfigFile = if ($env:AGY_HARNESS_CONFIG) { $env:AGY_HARNESS_CONFIG } else { Join-Path (Split-Path -Parent $PluginsDir) 'agy-harness.json' }
$BackupRoot = Join-Path $PluginsDir '.agy-harness-kit-backups'

if ($Rollback) {
    if (-not (Test-Path $BackupRoot)) {
        throw "No backups found under $BackupRoot"
    }
    $latest = Get-ChildItem -Path $BackupRoot -Directory | Sort-Object Name | Select-Object -Last 1
    if (-not $latest) {
        throw "Backup directory is empty: $BackupRoot"
    }
    Write-Info "Rolling back from $($latest.FullName)"
    foreach ($pdir in (Get-ChildItem -Path $latest.FullName -Directory)) {
        $dst = Join-Path $PluginsDir $pdir.Name
        if ($DryRun) {
            Write-Info "[dry-run] Would restore $($pdir.FullName) -> $dst"
        } else {
            Copy-PluginTree $pdir.FullName $dst
            Write-Ok "Restored $($pdir.Name) -> $dst"
        }
    }
    Write-Info 'Restart Antigravity (or toggle plugins in Settings -> Plugins) to reload.'
    exit 0
}

if ($Uninstall) {
    foreach ($p in $Plugins) {
        $dst = Join-Path $PluginsDir $p
        if (Test-Path $dst) {
            if ($DryRun) {
                Write-Info "[dry-run] Would remove $dst"
            } else {
                Remove-Item -Path $dst -Recurse -Force
                Write-Ok "Removed $dst"
            }
        } else {
            Write-Info "Not installed: $p"
        }
    }
    if ($PurgeConfig -and (Test-Path $ConfigFile)) {
        if ($DryRun) {
            Write-Info "[dry-run] Would remove $ConfigFile"
        } else {
            Remove-Item -Path $ConfigFile -Force
            Write-Ok "Removed config $ConfigFile"
        }
    } elseif (Test-Path $ConfigFile) {
        Write-Info "Preserved user config at $ConfigFile (pass -PurgeConfig to delete)"
    }
    Write-Info 'Uninstall complete. Restart Antigravity to finish cleanup.'
    exit 0
}

$Py = Find-Python3
if (-not $Py) {
    throw 'Python 3.9+ not found. Install Python 3 and disable Windows App Execution Aliases for python3.exe.'
}
if ($Py.Cmd -ne 'python3') {
    Write-Warn "Antigravity hooks invoke 'python3'. Found '$($Py.Cmd)'; ensure python3 resolves to real Python 3 (disable Store alias in Windows Settings)."
}

$SourceRoot = $ScriptDir
$TempStage = ''
try {
    if ($Version) {
        $TempStage = Join-Path ([System.IO.Path]::GetTempPath()) ("agy-harness-stage-" + [System.Guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $TempStage -Force | Out-Null
        $tarPath = Join-Path $TempStage 'export.tar'
        Write-Info "Exporting pinned git ref '$Version'..."
        & git -C $ScriptDir archive --format=tar -o $tarPath $Version
        if ($LASTEXITCODE -ne 0) { throw "git archive failed for ref '$Version'" }
        & tar -xf $tarPath -C $TempStage
        Remove-Item -Path $tarPath -Force -ErrorAction SilentlyContinue
        $SourceRoot = $TempStage
    }

    $SourcePluginsDir = Join-Path $SourceRoot 'plugins'
    if (-not (Test-Path $SourcePluginsDir)) {
        throw "Plugins directory not found: $SourcePluginsDir"
    }

    $EffectiveLang = $Lang
    if (-not $EffectiveLang -and (Test-Path $ConfigFile)) {
        try {
            $cfgObj = Get-Content -Path $ConfigFile -Raw -Encoding UTF8 | ConvertFrom-Json
            if ($cfgObj.language) { $EffectiveLang = [string]$cfgObj.language }
        } catch {
            $EffectiveLang = 'en'
        }
    }
    if (-not $EffectiveLang) { $EffectiveLang = 'en' }

    if ($Upgrade) {
        $ts = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
        $bdir = Join-Path $BackupRoot $ts
        $backed = 0
        foreach ($p in $Plugins) {
            $dst = Join-Path $PluginsDir $p
            if (Test-Path $dst) {
                if ($DryRun) {
                    Write-Info "[dry-run] Would back up $dst -> $(Join-Path $bdir $p)"
                } else {
                    Copy-PluginTree $dst (Join-Path $bdir $p)
                }
                $backed++
            }
        }
        if ($backed -gt 0) { Write-Ok "Backed up $backed existing plugin(s) to $bdir" }
    }

    if (-not $DryRun -and -not (Test-Path $PluginsDir)) {
        New-Item -ItemType Directory -Path $PluginsDir -Force | Out-Null
    }

    foreach ($p in $Plugins) {
        $src = Join-Path $SourcePluginsDir $p
        $dst = Join-Path $PluginsDir $p
        if (-not (Test-Path (Join-Path $src 'plugin.json'))) {
            throw "Unknown or invalid plugin '$p' (missing $src\plugin.json)"
        }
        if ($DryRun) {
            Write-Info "[dry-run] Would install $p -> $dst"
        } else {
            Copy-PluginTree $src $dst
            Write-Ok "Installed $p -> $dst"
        }

        $zhLocale = Join-Path $dst 'locales\AGENTS.zh-HK.md'
        if ($EffectiveLang -eq 'zh-HK' -and (Test-Path $zhLocale)) {
            if ($DryRun) {
                Write-Info "[dry-run] Would apply zh-HK locale pack to $dst\rules\AGENTS.md"
            } else {
                Copy-Item -Path $zhLocale -Destination (Join-Path $dst 'rules\AGENTS.md') -Force
                Write-Ok "Applied zh-HK locale pack to $p\rules\AGENTS.md"
            }
        }

        if ($p -eq 'context-mode' -and -not $SkipNpm) {
            $npmCmd = Get-Command npm -ErrorAction SilentlyContinue
            if ($npmCmd) {
                if ($DryRun) {
                    Write-Info "[dry-run] Would run npm install --no-audit --no-fund in $dst"
                } else {
                    Write-Info 'Installing Node dependencies for context-mode...'
                    Push-Location $dst
                    try {
                        & npm install --no-audit --no-fund --loglevel=error
                        if ($LASTEXITCODE -ne 0) { throw 'npm install failed for context-mode' }
                    } finally {
                        Pop-Location
                    }
                    Write-Ok 'context-mode Node dependencies ready'
                }
            } else {
                Write-Warn 'npm not found in PATH - skipped context-mode dependency install'
            }
        }
    }

    if ($Lang) {
        if ($DryRun) {
            Write-Info "[dry-run] Would set language='$Lang' in $ConfigFile"
        } else {
            $cfgMap = @{}
            if (Test-Path $ConfigFile) {
                try {
                    $existing = Get-Content -Path $ConfigFile -Raw -Encoding UTF8 | ConvertFrom-Json
                    foreach ($prop in $existing.PSObject.Properties) {
                        $cfgMap[$prop.Name] = $prop.Value
                    }
                } catch {}
            }
            $cfgMap['language'] = $Lang
            $cfgParent = Split-Path -Parent $ConfigFile
            if (-not (Test-Path $cfgParent)) { New-Item -ItemType Directory -Path $cfgParent -Force | Out-Null }
            ($cfgMap | ConvertTo-Json -Depth 6) | Set-Content -Path $ConfigFile -Encoding UTF8
            Write-Ok "Updated language='$Lang' in $ConfigFile (existing user overrides preserved)"
        }
    } elseif (Test-Path $ConfigFile) {
        Write-Ok "Preserved existing user config at $ConfigFile"
    }

    $doctorPath = Join-Path $PluginsDir 'agy-harness\scripts\harness_doctor.py'
    if (-not $DryRun -and -not $SkipDoctor -and (Test-Path $doctorPath)) {
        Write-Info 'Running post-install Harness Doctor...'
        & $Py.Cmd @($Py.Args) $doctorPath --workspace $PluginsDir
        if ($LASTEXITCODE -eq 0) {
            Write-Ok 'Harness Doctor passed'
        } else {
            Write-Warn 'Harness Doctor reported warnings (inspect output above)'
        }
    }

    Write-Host ''
    Write-Ok "Done (lang=$EffectiveLang). Restart Antigravity or toggle plugins in Settings -> Plugins to reload."
} finally {
    if ($TempStage -and (Test-Path $TempStage)) {
        Remove-Item -Path $TempStage -Recurse -Force -ErrorAction SilentlyContinue
    }
}
