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
    powershell -ExecutionPolicy Bypass -File .\install.ps1 -Plugins agy-harness,skill-guard
    powershell -ExecutionPolicy Bypass -File .\install.ps1 -Upgrade
    powershell -ExecutionPolicy Bypass -File .\install.ps1 -Upgrade -Version v3.8.0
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
    [ValidateSet('', 'en', 'zh-HK', 'zh-TW', 'zh-CN', 'ja', 'ko', 'es', 'de', 'fr')]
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
            if ($LASTEXITCODE -eq 0 -and $ver -match 'Python (\d+)\.(\d+)') {
                $maj = [int]$Matches[1]
                $min = [int]$Matches[2]
                if ($maj -gt 3 -or ($maj -eq 3 -and $min -ge 9)) {
                    return $c
                }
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

function Update-InstalledHooksPython([string]$PluginSrc, [string]$PluginDst, [hashtable]$PySpec, [switch]$IsDryRun) {
    if ($PySpec.Cmd -eq 'python3') { return }
    $srcHooks = Join-Path $PluginSrc 'hooks.json'
    $dstHooks = Join-Path $PluginDst 'hooks.json'
    $probePath = if ($IsDryRun) { $srcHooks } else { $dstHooks }
    if (-not (Test-Path $probePath)) { return }
    $pyInvoke = if ($PySpec.Args -and $PySpec.Args.Count -gt 0) {
        "$($PySpec.Cmd) $($PySpec.Args -join ' ')"
    } else {
        $PySpec.Cmd
    }
    $raw = [System.IO.File]::ReadAllText($probePath, [System.Text.Encoding]::UTF8)
    $updated = [regex]::Replace($raw, '("command"\s*:\s*")python3(\s+)', ('$1' + $pyInvoke + '$2'))
    if ($updated -eq $raw) { return }
    if ($IsDryRun) {
        Write-Info "[dry-run] Would rewrite 'python3' -> '$pyInvoke' in $dstHooks"
        return
    }
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($dstHooks, $updated, $utf8NoBom)
    Write-Ok "Rewrote hook commands in $dstHooks to invoke '$pyInvoke'"
}

$ScriptPath = $MyInvocation.MyCommand.Path
if ([string]::IsNullOrWhiteSpace($ScriptPath) -or -not (Test-Path $ScriptPath)) {
    throw "Piped execution (irm | iex) is not supported. Clone the repository first: git clone https://github.com/trexstudio-bot/agy-harness-kit.git && cd agy-harness-kit && powershell -ExecutionPolicy Bypass -File .\install.ps1"
}
$ScriptDir = Split-Path -Parent $ScriptPath

$NormalizedPlugins = @()
foreach ($entry in $Plugins) {
    if ($null -eq $entry) { continue }
    foreach ($part in ($entry -split ',')) {
        $trimmed = $part.Trim()
        if ($trimmed) { $NormalizedPlugins += $trimmed }
    }
}
if ($NormalizedPlugins.Count -eq 0) {
    throw 'No valid plugins specified in -Plugins.'
}
$Plugins = $NormalizedPlugins

$CustomPluginsDir = $false
if ($PluginsDir) {
    $CustomPluginsDir = $true
} elseif ($env:AGY_PLUGINS_DIR) {
    $PluginsDir = $env:AGY_PLUGINS_DIR
    $CustomPluginsDir = $true
} else {
    $PluginsDir = Join-Path $env:USERPROFILE '.gemini\config\plugins'
}
if ($PluginsDir -notmatch '^[A-Za-z]:[\\/]?$') {
    $PluginsDir = $PluginsDir.TrimEnd('\', '/')
}
$ConfigParent = Split-Path -Parent $PluginsDir
if ($env:AGY_HARNESS_CONFIG) {
    $ConfigFile = $env:AGY_HARNESS_CONFIG
} elseif (-not $CustomPluginsDir -and $env:AGY_CONFIG_DIR) {
    $ConfigFile = Join-Path ($env:AGY_CONFIG_DIR.TrimEnd('\', '/')) 'agy-harness.json'
} else {
    $ConfigFile = Join-Path $ConfigParent 'agy-harness.json'
}
$BackupRoot = Join-Path $PluginsDir '.agy-harness-kit-backups'

function Test-HarnessCanDelegate([string]$PluginsRoot, [switch]$AssumeRemoved) {
    if ($AssumeRemoved) { return $false }
    $hDir = Join-Path $PluginsRoot 'agy-harness'
    $pJson = Join-Path $hDir 'plugin.json'
    $ptg = Join-Path $hDir 'scripts\pre_tool_guard.py'
    if (-not (Test-Path $pJson) -or -not (Test-Path $ptg)) { return $false }
    $enabled = $true
    try {
        $pObj = [System.IO.File]::ReadAllText($pJson, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
        $disProp = $pObj.PSObject.Properties['disabled']
        if ($disProp -and [bool]$disProp.Value -eq $true) { $enabled = $false }
    } catch {
        return $false
    }
    $cfgFile = Join-Path (Split-Path -Parent $PluginsRoot) 'config.json'
    if (Test-Path $cfgFile) {
        try {
            $cfgObj = [System.IO.File]::ReadAllText($cfgFile, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
            $pluginsProp = $cfgObj.PSObject.Properties['plugins']
            if ($pluginsProp -and $pluginsProp.Value -is [PSCustomObject]) {
                $hProp = $pluginsProp.Value.PSObject.Properties['agy-harness']
                if ($hProp -and $hProp.Value -is [PSCustomObject]) {
                    $eProp = $hProp.Value.PSObject.Properties['enabled']
                    if ($eProp) { $enabled = [bool]$eProp.Value }
                }
            }
        } catch { }
    }
    if (-not $enabled) { return $false }
    try {
        $ptgText = [System.IO.File]::ReadAllText($ptg, [System.Text.Encoding]::UTF8)
        return ($ptgText -match '_check_sibling_context_mode')
    } catch {
        return $false
    }
}

function Sync-ContextModeHookDelegation([string]$PluginsRoot, [switch]$IsDryRun, [switch]$AssumeHarnessRemoved) {
    $ctxHooks = Join-Path $PluginsRoot 'context-mode\hooks.json'
    if (-not (Test-Path $ctxHooks)) { return }
    $canDelegate = Test-HarnessCanDelegate -PluginsRoot $PluginsRoot -AssumeRemoved:$AssumeHarnessRemoved
    $wantEnabled = -not $canDelegate
    try {
        $raw = [System.IO.File]::ReadAllText($ctxHooks, [System.Text.Encoding]::UTF8)
        $obj = $raw | ConvertFrom-Json
        $guard = $obj.PSObject.Properties['context-mode-antigravity-guard']
        if (-not $guard -or -not ($guard.Value -is [PSCustomObject])) { return }
        $enProp = $guard.Value.PSObject.Properties['enabled']
        if ($enProp -and [bool]$enProp.Value -eq $wantEnabled) { return }
        if ($IsDryRun) {
            Write-Info "[dry-run] Would set context-mode\hooks.json enabled=$wantEnabled"
            return
        }
        if ($enProp) {
            $guard.Value.enabled = $wantEnabled
        } else {
            $guard.Value | Add-Member -NotePropertyName enabled -NotePropertyValue $wantEnabled -Force
        }
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        [System.IO.File]::WriteAllText($ctxHooks, (($obj | ConvertTo-Json -Depth 10) + "`n"), $utf8NoBom)
        if ($canDelegate) {
            Write-Ok 'Delegated context-mode PreToolUse hook to agy-harness (single-process mode)'
        } else {
            Write-Ok 'Restored standalone context-mode PreToolUse hook (enabled=true)'
        }
    } catch {
        Write-Warn 'Could not update context-mode\hooks.json delegation state'
    }
}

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
    Sync-ContextModeHookDelegation -PluginsRoot $PluginsDir -IsDryRun:$DryRun
    Write-Info 'Restart Antigravity (or toggle plugins in Settings -> Plugins) to reload.'
    exit 0
}

if ($Uninstall) {
    $assumeRemoved = $DryRun -and ($Plugins -contains 'agy-harness')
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
    Sync-ContextModeHookDelegation -PluginsRoot $PluginsDir -IsDryRun:$DryRun -AssumeHarnessRemoved:$assumeRemoved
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
    $pyLabel = if ($Py.Args.Count -gt 0) { "$($Py.Cmd) $($Py.Args -join ' ')" } else { $Py.Cmd }
    Write-Info "Real 'python3' unavailable (or Windows Store stub); installed hooks.json copies will be rewritten to invoke '$pyLabel'."
}

if (($Plugins -contains 'context-mode') -and (-not ($Plugins -contains 'agy-harness')) -and (-not (Test-Path (Join-Path $PluginsDir 'agy-harness\plugin.json')))) {
    Write-Warn "Standalone context-mode notice: installing 'context-mode' without 'agy-harness' runs launcher.mjs with an os.homedir() root fallback without agy-harness PreToolUse secret guards. Install 'agy-harness' together or set CTX_ROOT_DIR to a specific workspace directory."
}

$SourceRoot = $ScriptDir
$TempStage = ''
try {
    if ($Version) {
        if (-not (Get-Command git -ErrorAction SilentlyContinue) -or -not (Test-Path (Join-Path $ScriptDir '.git'))) {
            throw '-Version requires running inside a git checkout of agy-harness-kit with git in PATH'
        }
        $TempStage = Join-Path ([System.IO.Path]::GetTempPath()) ("agy-harness-stage-" + [System.Guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $TempStage -Force | Out-Null
        $tarPath = Join-Path $TempStage 'export.tar'
        Write-Info "Exporting pinned git ref '$Version'..."
        & git -C $ScriptDir archive --format=tar -o $tarPath -- $Version
        if ($LASTEXITCODE -ne 0) { throw "git archive failed for ref '$Version'" }
        & tar -xf $tarPath -C $TempStage
        if ($LASTEXITCODE -ne 0) { throw "tar extraction failed for ref '$Version' (exit $LASTEXITCODE)" }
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
            $rawCfg = [System.IO.File]::ReadAllText($ConfigFile, [System.Text.Encoding]::UTF8).TrimStart([char]0xFEFF)
            $cfgObj = $rawCfg | ConvertFrom-Json
            if ($cfgObj -is [PSCustomObject]) {
                $langProp = $cfgObj.PSObject.Properties['language']
                if ($langProp -and $langProp.Value) { $EffectiveLang = [string]$langProp.Value }
            }
        } catch {
            $EffectiveLang = 'en'
        }
    }
    $langAliases = @{
        'en' = 'en'; 'en-us' = 'en'; 'en-gb' = 'en'
        'zh-hk' = 'zh-HK'; 'yue' = 'zh-HK'; 'cantonese' = 'zh-HK'
        'zh-tw' = 'zh-TW'; 'zh-hant' = 'zh-TW'
        'zh-cn' = 'zh-CN'; 'zh-hans' = 'zh-CN'; 'zh-sg' = 'zh-CN'; 'zh' = 'zh-CN'
        'ja' = 'ja'; 'ja-jp' = 'ja'; 'jp' = 'ja'
        'ko' = 'ko'; 'ko-kr' = 'ko'; 'kr' = 'ko'
        'es' = 'es'; 'es-es' = 'es'; 'es-mx' = 'es'
        'de' = 'de'; 'de-de' = 'de'
        'fr' = 'fr'; 'fr-fr' = 'fr'
    }
    $normKey = ([string]$EffectiveLang).Trim().ToLowerInvariant().Replace('_', '-')
    if ($langAliases.ContainsKey($normKey)) { $EffectiveLang = $langAliases[$normKey] } else { $EffectiveLang = 'en' }

    if ($Upgrade) {
        $ts = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
        $bdir = Join-Path $BackupRoot $ts
        if (Test-Path $bdir) {
            $bdir = Join-Path $BackupRoot ("$ts-$PID")
            $suffix = 1
            while (Test-Path $bdir) {
                $bdir = Join-Path $BackupRoot ("$ts-$PID-$suffix")
                $suffix++
            }
        }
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

        Update-InstalledHooksPython -PluginSrc $src -PluginDst $dst -PySpec $Py -IsDryRun:$DryRun

        $probeLocale = if ($DryRun) { Join-Path $src ("locales\AGENTS." + $EffectiveLang + ".md") } else { Join-Path $dst ("locales\AGENTS." + $EffectiveLang + ".md") }
        if ($EffectiveLang -and (Test-Path $probeLocale)) {
            if ($DryRun) {
                Write-Info "[dry-run] Would apply $EffectiveLang locale pack to $dst\rules\AGENTS.md"
            } else {
                Copy-Item -Path $probeLocale -Destination (Join-Path $dst 'rules\AGENTS.md') -Force
                Write-Ok "Applied $EffectiveLang locale pack to $p\rules\AGENTS.md"
            }
        }

        if ($p -eq 'context-mode' -and -not $SkipNpm) {
            $nodeCmd = Get-Command node -ErrorAction SilentlyContinue
            $nodeOk = $false
            $nodeVerStr = 'not installed'
            if ($nodeCmd) {
                $prevEap = $ErrorActionPreference
                $ErrorActionPreference = 'Continue'
                try {
                    $rawNodeVer = (& node -p 'process.versions.node' 2>$null | Out-String).Trim()
                    if ($LASTEXITCODE -eq 0 -and $rawNodeVer -match '^(\d+)\.(\d+)\.(\d+)') {
                        $nodeVerStr = $rawNodeVer
                        $nMaj = [int]$Matches[1]; $nMin = [int]$Matches[2]; $nPat = [int]$Matches[3]
                        if ($nMaj -gt 24 -or ($nMaj -eq 24 -and ($nMin -gt 15 -or ($nMin -eq 15 -and $nPat -ge 0)))) {
                            $nodeOk = $true
                        }
                    }
                } catch { } finally {
                    $ErrorActionPreference = $prevEap
                }
            }
            if (-not $nodeOk) {
                Write-Warn "Node.js >= 24.15.0 is required for context-mode (found: $nodeVerStr) - skipped npm install. Install Node.js 24.15+ and run: npm ci --no-audit --no-fund in $dst"
            } else {
                $npmCmd = Get-Command npm -ErrorAction SilentlyContinue
                if ($npmCmd) {
                    $npmVerb = if (Test-Path (Join-Path $src 'package-lock.json')) { 'ci' } else { 'install' }
                    if ($DryRun) {
                        Write-Info "[dry-run] Would run npm $npmVerb --no-audit --no-fund in $dst"
                    } else {
                        $npmVerb = if (Test-Path (Join-Path $dst 'package-lock.json')) { 'ci' } else { 'install' }
                        Write-Info "Installing Node dependencies for context-mode (npm $npmVerb)..."
                        Push-Location $dst
                        $prevEap = $ErrorActionPreference
                        $ErrorActionPreference = 'Continue'
                        try {
                            & npm $npmVerb --no-audit --no-fund --loglevel=error
                            if ($LASTEXITCODE -eq 0) {
                                Write-Ok 'context-mode Node dependencies ready'
                            } else {
                                Write-Warn "npm $npmVerb failed for context-mode (offline or registry error) - continuing install. Retry manually in $dst : npm $npmVerb --no-audit --no-fund"
                            }
                        } catch {
                            Write-Warn "npm $npmVerb failed for context-mode - continuing install. Retry manually in $dst : npm $npmVerb --no-audit --no-fund"
                        } finally {
                            $ErrorActionPreference = $prevEap
                            Pop-Location
                        }
                    }
                } else {
                    Write-Warn 'npm not found in PATH - skipped context-mode dependency install'
                }
            }
        }
    }

    Sync-ContextModeHookDelegation -PluginsRoot $PluginsDir -IsDryRun:$DryRun

    if ($Lang) {
        if ($DryRun) {
            Write-Info "[dry-run] Would set language='$Lang' in $ConfigFile"
        } else {
            $preserveCorrupt = $false
            $cfgMap = @{}
            if (Test-Path $ConfigFile) {
                try {
                    $rawExisting = [System.IO.File]::ReadAllText($ConfigFile, [System.Text.Encoding]::UTF8).TrimStart([char]0xFEFF)
                    $existing = $rawExisting | ConvertFrom-Json
                    if (-not ($existing -is [PSCustomObject])) {
                        Write-Warn "Preserved existing $ConfigFile untouched (top-level JSON value is not an object; fix manually to set language='$Lang')."
                        $preserveCorrupt = $true
                    } else {
                        foreach ($prop in $existing.PSObject.Properties) {
                            $cfgMap[$prop.Name] = $prop.Value
                        }
                    }
                } catch {
                    Write-Warn "Preserved existing $ConfigFile untouched (corrupt JSON; fix manually to set language='$Lang')."
                    $preserveCorrupt = $true
                }
            }
            if (-not $preserveCorrupt) {
                $cfgMap['language'] = $Lang
                $cfgParent = Split-Path -Parent $ConfigFile
                if (-not (Test-Path $cfgParent)) { New-Item -ItemType Directory -Path $cfgParent -Force | Out-Null }
                $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
                [System.IO.File]::WriteAllText($ConfigFile, (($cfgMap | ConvertTo-Json -Depth 6) + "`n"), $utf8NoBom)
                Write-Ok "Updated language='$Lang' in $ConfigFile (existing user overrides preserved)"
            }
        }
    } elseif (Test-Path $ConfigFile) {
        Write-Ok "Preserved existing user config at $ConfigFile"
    }

    $doctorPath = Join-Path $PluginsDir 'agy-harness\scripts\harness_doctor.py'
    if (-not $DryRun -and -not $SkipDoctor -and (Test-Path $doctorPath)) {
        Write-Info 'Running post-install Harness Doctor...'
        & $Py.Cmd @($Py.Args) $doctorPath --workspace $PluginsDir --plugins-dir $PluginsDir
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
