<#
.SYNOPSIS
    One-command setup script for BMW AI Bridge (Windows x64).
    Auto-detects E-Sys (22.06-26.10+), PSdZData, ISTA+, EDIABAS, Python, JDK 11/17+, and .NET SDK,
    builds both native workers (C# .NET 4.8 x64 + Java PSdZ), generates
    config/bridge.toml, and runs bridge doctor.

.EXAMPLE
    .\setup.ps1
.EXAMPLE
    .\setup.ps1 -EsysHome "C:\EC-APPS\E-Sys2510" -PsdzHome "C:\Data" -IstaHome "D:\BMW\ISPI\TRIC\ISTA" -ForceConfig
#>
[CmdletBinding()]
param(
    [string]$EsysHome = "",
    [string]$PsdzHome = "",
    [string]$IstaHome = "",
    [string]$EdiabasBin = "",
    [string]$EdiabasEcu = "",
    [string]$JavaHome = "",
    [string]$Language = "ENGB",
    [string]$Interface = "ENET",
    [switch]$ForceConfig,
    [switch]$SkipVenv,
    [switch]$SkipBuild,
    [switch]$NonInteractive
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path -LiteralPath $PSScriptRoot).Path

function Write-Step([string]$Msg) {
    Write-Host "`n==> $Msg" -ForegroundColor Cyan
}

function Write-Ok([string]$Msg) {
    Write-Host "    [OK] $Msg" -ForegroundColor Green
}

function Write-Warn([string]$Msg) {
    Write-Host "    [WARN] $Msg" -ForegroundColor Yellow
}

function Escape-Toml([string]$PathStr) {
    if ($null -eq $PathStr) { return "" }
    if ($PathStr -match '[\r\n\x00-\x1F]') {
        throw "Invalid control character in configuration value: '$PathStr'"
    }
    return (($PathStr -replace '\\', '\\') -replace '"', '\"')
}

function Assert-SafeToken([string]$Name, [string]$Value, [string]$Pattern) {
    if ([string]::IsNullOrWhiteSpace($Value) -or ($Value -notmatch $Pattern)) {
        throw "Invalid -$Name value '$Value' (must match $Pattern)."
    }
}

$AllowedInterfaces = @(
    "ENET", "ETHERNET", "DOIP", "ICOM", "ICOM_ENET", "ICOM_DIRECT", "ICOM_P", "ICOM_DOIP",
    "ICOM_VCPI", "ICOM_DCAN", "ICOM_D", "DCAN", "K+DCAN", "KDCAN", "KCAN", "STD:OBD", "OBD", "OMITEC", "SERIAL"
)
$Interface = $Interface.Trim().ToUpperInvariant()
if ($AllowedInterfaces -notcontains $Interface) {
    throw "Unsupported -Interface value '$Interface'. Allowed: $($AllowedInterfaces -join ', ')."
}
$Language = $Language.Trim().ToUpperInvariant()
Assert-SafeToken -Name "Language" -Value $Language -Pattern '^[A-Z0-9]{2,8}$'
if ($Language -eq "OTHER") {
    throw "Unsupported -Language value 'OTHER'. Use a concrete ISTA language code such as ENGB, DEDE, PLPL, FRFR."
}

function Resolve-AbsolutePath([string]$RawPath, [string]$BaseDir = "") {
    if ([string]::IsNullOrWhiteSpace($RawPath)) { return "" }
    $trimmed = $RawPath.Trim().Trim('"')
    $rootBase = if ($BaseDir) { $BaseDir } else { (Get-Location).ProviderPath }
    if ($trimmed -match '^[A-Za-z]:(?![\\/])') {
        throw "Drive-relative path '$trimmed' is not supported; pass a full path (e.g. C:\...) or a normal relative path."
    }
    if ($trimmed -match '^[\\/](?![\\/])') {
        $driveRoot = [System.IO.Path]::GetPathRoot($rootBase)
        if ($driveRoot) {
            $trimmed = Join-Path $driveRoot $trimmed.TrimStart('\', '/')
        }
    } elseif ($trimmed -notmatch '^(?:[A-Za-z]:[\\/]|[\\/]{2})') {
        $trimmed = Join-Path $rootBase $trimmed
    }
    return [System.IO.Path]::GetFullPath($trimmed)
}

function Get-PsdzApiClassMajor([string]$EsysDir) {
    if ([string]::IsNullOrWhiteSpace($EsysDir)) { return 0 }
    $jarPath = Join-Path $EsysDir "lib\PsdZ\psdz-api.jar"
    if (-not (Test-Path -LiteralPath $jarPath -PathType Leaf)) {
        $psdzDir = Join-Path $EsysDir "lib\PsdZ"
        if (Test-Path -LiteralPath $psdzDir -PathType Container) {
            $alt = Get-ChildItem -LiteralPath $psdzDir -File -Filter "psdz-api*.jar" -ErrorAction SilentlyContinue | Sort-Object Name | Select-Object -First 1
            if ($alt) { $jarPath = $alt.FullName } else { return 0 }
        } else {
            return 0
        }
    }
    Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue
    $zf = $null
    try {
        $zf = [System.IO.Compression.ZipFile]::OpenRead($jarPath)
        foreach ($entry in $zf.Entries) {
            if ($entry.FullName.EndsWith(".class", [System.StringComparison]::OrdinalIgnoreCase) -and $entry.Length -ge 8) {
                $stream = $null
                try {
                    $stream = $entry.Open()
                    $buf = New-Object byte[] 8
                    $readTotal = 0
                    while ($readTotal -lt 8) {
                        $n = $stream.Read($buf, $readTotal, 8 - $readTotal)
                        if ($n -le 0) { break }
                        $readTotal += $n
                    }
                    if ($readTotal -eq 8 -and $buf[0] -eq 0xCA -and $buf[1] -eq 0xFE -and $buf[2] -eq 0xBA -and $buf[3] -eq 0xBE) {
                        $maj = (([int]$buf[6]) -shl 8) -bor ([int]$buf[7])
                        if ($maj -ge 45) { return $maj }
                    }
                } catch {
                    continue
                } finally {
                    if ($null -ne $stream) { $stream.Dispose() }
                }
            }
        }
    } catch {
        return 0
    } finally {
        if ($null -ne $zf) { $zf.Dispose() }
    }
    return 0
}

function Get-JavaMajor([string]$JavaExe) {
    if (-not $JavaExe -or -not (Test-Path -LiteralPath $JavaExe -PathType Leaf)) { return 0 }
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $vOut = (& $JavaExe -version 2>&1) -join " "
        if ($LASTEXITCODE -eq 0 -and $vOut -match 'version\s+"(\d+)(?:\.(\d+))?') {
            $maj = [int]$matches[1]
            if ($maj -eq 1 -and $matches[2]) { return [int]$matches[2] }
            return $maj
        }
    } catch { } finally { $ErrorActionPreference = $prevEap }
    return 0
}

function Test-Java11Plus([string]$JavaExe, [int]$MinMajor = 11) {
    return ((Get-JavaMajor $JavaExe) -ge $MinMajor)
}

function Get-JavacMajor([string]$JavacExe) {
    if (-not $JavacExe -or -not (Test-Path -LiteralPath $JavacExe -PathType Leaf)) { return 0 }
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $vOut = (& $JavacExe -version 2>&1) -join " "
        if ($LASTEXITCODE -eq 0 -and $vOut -match 'javac\s+(\d+)(?:\.(\d+))?') {
            $maj = [int]$matches[1]
            if ($maj -eq 1 -and $matches[2]) { return [int]$matches[2] }
            return $maj
        }
    } catch { } finally { $ErrorActionPreference = $prevEap }
    return 0
}

function Test-Javac11Plus([string]$JavacExe, [int]$MinMajor = 11) {
    return ((Get-JavacMajor $JavacExe) -ge $MinMajor)
}

function Find-Jdk11PlusJavac([string]$PreferredJavaHome = "", [int]$MinMajor = 11) {
    $rawCandidates = @()
    $preferredJavac = ""
    if ($PreferredJavaHome) {
        $preferredJavac = Join-Path $PreferredJavaHome "bin\javac.exe"
        $rawCandidates += $preferredJavac
    }
    if ($env:JAVA_HOME) {
        $rawCandidates += (Join-Path $env:JAVA_HOME "bin\javac.exe")
    }
    $javacCmds = @(Get-Command javac -All -ErrorAction SilentlyContinue | ForEach-Object { $_.Source })
    $rawCandidates += $javacCmds
    $javacFound = @(Get-ChildItem "C:\Program Files\Eclipse Adoptium", "C:\Program Files\Java", "C:\Program Files\Microsoft" -Recurse -Filter "javac.exe" -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
    $rawCandidates += $javacFound

    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $scored = @()
    $order = 0
    foreach ($jc in $rawCandidates) {
        if ([string]::IsNullOrWhiteSpace($jc)) { continue }
        if (-not $seen.Add($jc)) { continue }
        $maj = Get-JavacMajor $jc
        if ($maj -ge $MinMajor) {
            $isPref = if ($preferredJavac -and ($jc -ieq $preferredJavac)) { 1 } else { 0 }
            $scored += [PSCustomObject]@{
                Path        = $jc
                Major       = $maj
                IsPreferred = $isPref
                Order       = $order
            }
        }
        $order++
    }
    if ($scored.Count -eq 0) { return "" }
    $best = $scored | Sort-Object `
        @{ Expression = { $_.IsPreferred }; Descending = $true }, `
        @{ Expression = { $_.Major }; Descending = $true }, `
        @{ Expression = { $_.Order }; Ascending = $true } | Select-Object -First 1
    return $best.Path
}

function Resolve-JavaHomeFromJavac([string]$JavacExe, [int]$MinMajor = 11) {
    if (-not $JavacExe) { return "" }
    $javacBinDir = Split-Path $JavacExe -Parent
    if ((Split-Path $javacBinDir -Leaf) -ieq "bin") {
        $candHome = Split-Path $javacBinDir -Parent
        if (Test-Java11Plus (Join-Path $candHome "bin\java.exe") -MinMajor $MinMajor) {
            return $candHome
        }
    }
    $prevEapJh = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $propOut = & $JavacExe -J-XshowSettings:properties -version 2>&1
        foreach ($pline in $propOut) {
            if ("$pline" -match '^\s*java\.home\s*=\s*(.+?)\s*$') {
                $candProp = $Matches[1].Trim()
                if (Test-Java11Plus (Join-Path $candProp "bin\java.exe") -MinMajor $MinMajor) {
                    return $candProp
                }
            }
        }
    } catch { } finally { $ErrorActionPreference = $prevEapJh }
    return ""
}

function Get-EsysInstallRank([string]$DirPath) {
    if ([string]::IsNullOrWhiteSpace($DirPath)) { return $null }
    $batPath = Join-Path $DirPath "E-Sys.bat"
    if (-not (Test-Path -LiteralPath $batPath -PathType Leaf)) { return $null }
    $apiJarPath = Join-Path $DirPath "lib\PsdZ\psdz-api.jar"
    if (-not (Test-Path -LiteralPath $apiJarPath -PathType Leaf)) {
        $psdzDir = Join-Path $DirPath "lib\PsdZ"
        if (Test-Path -LiteralPath $psdzDir -PathType Container) {
            $alt = Get-ChildItem -LiteralPath $psdzDir -File -Filter "psdz-api*.jar" -ErrorAction SilentlyContinue | Sort-Object Name | Select-Object -First 1
            if ($alt) { $apiJarPath = $alt.FullName } else { return $null }
        } else {
            return $null
        }
    }

    Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue
    $hasSecureCoding = 0
    $psdzClassMajor = 0
    $zf = $null
    try {
        $zf = [System.IO.Compression.ZipFile]::OpenRead($apiJarPath)
        foreach ($entry in $zf.Entries) {
            if ($entry.FullName -eq "com/bmw/psdz/api/SecureCoding.class") {
                $hasSecureCoding = 1
            }
            if ($psdzClassMajor -eq 0 -and $entry.FullName.EndsWith(".class", [System.StringComparison]::OrdinalIgnoreCase) -and $entry.Length -ge 8) {
                $stream = $null
                try {
                    $stream = $entry.Open()
                    $buf = New-Object byte[] 8
                    $readTotal = 0
                    while ($readTotal -lt 8) {
                        $n = $stream.Read($buf, $readTotal, 8 - $readTotal)
                        if ($n -le 0) { break }
                        $readTotal += $n
                    }
                    if ($readTotal -eq 8 -and $buf[0] -eq 0xCA -and $buf[1] -eq 0xFE -and $buf[2] -eq 0xBA -and $buf[3] -eq 0xBE) {
                        $maj = (([int]$buf[6]) -shl 8) -bor ([int]$buf[7])
                        if ($maj -ge 45) { $psdzClassMajor = $maj }
                    }
                } catch {
                    continue
                } finally {
                    if ($null -ne $stream) { $stream.Dispose() }
                }
            }
            if ($hasSecureCoding -eq 1 -and $psdzClassMajor -gt 0) { break }
        }
    } catch { } finally {
        if ($null -ne $zf) { $zf.Dispose() }
    }

    $vMaj = 0; $vMin = 0; $vPatch = 0
    $esysCoreJar = Join-Path $DirPath "lib\esysCore.jar"
    if (Test-Path -LiteralPath $esysCoreJar -PathType Leaf) {
        $czf = $null
        try {
            $czf = [System.IO.Compression.ZipFile]::OpenRead($esysCoreJar)
            $mfEntry = $czf.GetEntry("META-INF/MANIFEST.MF")
            if ($null -ne $mfEntry) {
                $sr = New-Object System.IO.StreamReader($mfEntry.Open())
                try {
                    $mfText = $sr.ReadToEnd()
                    if ($mfText -match '(?m)^Implementation-Version\s*:\s*(\d{1,2})\.(\d{1,2})(?:\.(\d{1,2}))?') {
                        $candMaj = [int]$matches[1]
                        if ($candMaj -ge 3) {
                            $vMaj = $candMaj
                            $vMin = [int]$matches[2]
                            $vPatch = if ($matches[3]) { [int]$matches[3] } else { 0 }
                        }
                    }
                } finally {
                    $sr.Dispose()
                }
            }
        } catch { } finally {
            if ($null -ne $czf) { $czf.Dispose() }
        }
    }

    if ($vMaj -eq 0) {
        $leaf = Split-Path -Leaf $DirPath
        if ($leaf -match '(\d{1,2})\.(\d{1,2})(?:\.(\d{1,2}))?') {
            $vMaj = [int]$matches[1]
            $vMin = [int]$matches[2]
            $vPatch = if ($matches[3]) { [int]$matches[3] } else { 0 }
        } elseif ($leaf -match '(?<!\d)(\d{2})(\d{2})(\d{2})(?!\d)') {
            $vMaj = [int]$matches[1]
            $vMin = [int]$matches[2]
            $vPatch = [int]$matches[3]
        } elseif ($leaf -match '(?<!\d)(\d{2})(\d{2})(?!\d)') {
            $vMaj = [int]$matches[1]
            $vMin = [int]$matches[2]
            $vPatch = 0
        }
    }

    return [PSCustomObject]@{
        FullName        = (Resolve-Path -LiteralPath $DirPath).Path
        HasSecureCoding = $hasSecureCoding
        VerMajor        = $vMaj
        VerMinor        = $vMin
        VerPatch        = $vPatch
        PsdzClassMajor  = $psdzClassMajor
    }
}

function Get-PeArch([string]$Path) {
    if ([string]::IsNullOrWhiteSpace($Path) -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) { return "" }
    $fs = $null
    try {
        $fs = [System.IO.File]::OpenRead($Path)
        if ($fs.Length -lt 64) { return "" }
        $dos = New-Object byte[] 64
        $readDos = $fs.Read($dos, 0, 64)
        if ($readDos -lt 64 -or $dos[0] -ne 0x4D -or $dos[1] -ne 0x5A) { return "" }
        $peOff = [System.BitConverter]::ToInt32($dos, 60)
        if ($peOff -lt 64 -or ($peOff + 6) -gt $fs.Length) { return "" }
        [void]$fs.Seek($peOff, [System.IO.SeekOrigin]::Begin)
        $hdr = New-Object byte[] 6
        $readHdr = $fs.Read($hdr, 0, 6)
        if ($readHdr -lt 6 -or $hdr[0] -ne 0x50 -or $hdr[1] -ne 0x45 -or $hdr[2] -ne 0x00 -or $hdr[3] -ne 0x00) { return "" }
        $machine = [System.BitConverter]::ToUInt16($hdr, 4)
        if ($machine -eq 0x8664) { return "x64" }
        if ($machine -eq 0x014C) { return "x86" }
    } catch {
        return ""
    } finally {
        if ($null -ne $fs) { $fs.Dispose() }
    }
    return ""
}

function Find-FirstExisting([string[]]$Candidates) {
    foreach ($c in $Candidates) {
        if ($c -and (Test-Path -LiteralPath $c)) {
            return (Resolve-Path -LiteralPath $c).Path
        }
    }
    return ""
}

# Publishes one compiled class set to several folders, all or nothing. Every folder gets a verified copy first; only then
# are the old classes moved aside and the new ones moved in. Any error puts the old classes back in every folder.
function Publish-JavaClasses([string]$StageDir, [string[]]$SourceFiles, [string[]]$TargetDirs) {
    $staged = @(Get-ChildItem -LiteralPath $StageDir -File -Filter "*.class" -ErrorAction Stop)
    foreach ($src in $SourceFiles) {
        $main = [System.IO.Path]::GetFileNameWithoutExtension($src) + ".class"
        if (-not ($staged | Where-Object { $_.Name -ieq $main -and $_.Length -gt 0 })) {
            throw "compiled class set is incomplete ($main is missing)"
        }
    }
    $tag = [System.Guid]::NewGuid().ToString("N")
    $plan = @($TargetDirs | ForEach-Object {
        @{ Dir = $_; New = (Join-Path $_ "_new_$tag"); Old = (Join-Path $_ "_old_$tag"); Touched = $false }
    })
    $keepOld = $false
    try {
        foreach ($t in $plan) {
            New-Item -ItemType Directory -Force -Path $t.New -ErrorAction Stop | Out-Null
            New-Item -ItemType Directory -Force -Path $t.Old -ErrorAction Stop | Out-Null
            foreach ($cls in $staged) {
                $copy = Join-Path $t.New $cls.Name
                Copy-Item -LiteralPath $cls.FullName -Destination $copy -Force -ErrorAction Stop
                if ([Convert]::ToBase64String([System.IO.File]::ReadAllBytes($copy)) -cne [Convert]::ToBase64String([System.IO.File]::ReadAllBytes($cls.FullName))) {
                    throw "copied class $($cls.Name) differs from the compiled one in '$($t.Dir)'"
                }
            }
        }
        foreach ($t in $plan) {
            $t.Touched = $true
            @(Get-ChildItem -LiteralPath $t.Dir -File -Filter "*.class" -ErrorAction Stop) | Move-Item -Destination $t.Old -ErrorAction Stop
            @(Get-ChildItem -LiteralPath $t.New -File -Filter "*.class" -ErrorAction Stop) | Move-Item -Destination $t.Dir -ErrorAction Stop
        }
    } catch {
        $reason = $_.Exception.Message
        try {
            foreach ($t in ($plan | Where-Object { $_.Touched })) {
                $oldNames = @(Get-ChildItem -LiteralPath $t.Old -File -Filter "*.class" -ErrorAction Stop | ForEach-Object { $_.Name })
                # A class that is neither moved aside nor new was never replaced (the move stopped at it): keep it
                @(Get-ChildItem -LiteralPath $t.Dir -File -Filter "*.class" -ErrorAction Stop) | Where-Object {
                    $oldNames -contains $_.Name -or (($staged | ForEach-Object { $_.Name }) -contains $_.Name -and -not (Test-Path -LiteralPath (Join-Path $t.New $_.Name)))
                } | Remove-Item -Force -ErrorAction Stop
                @(Get-ChildItem -LiteralPath $t.Old -File -Filter "*.class" -ErrorAction Stop) | Move-Item -Destination $t.Dir -ErrorAction Stop
            }
        } catch {
            $keepOld = $true
            throw "$reason; restoring the previous classes also failed ($($_.Exception.Message)). They are kept in: $(($plan | ForEach-Object { $_.Old }) -join ', ')"
        }
        throw "$reason; the previous classes were restored"
    } finally {
        foreach ($t in $plan) {
            Remove-Item -LiteralPath $t.New -Recurse -Force -ErrorAction SilentlyContinue
            if (-not $keepOld) { Remove-Item -LiteralPath $t.Old -Recurse -Force -ErrorAction SilentlyContinue }
        }
    }
}

# Running workers that belong to this folder. Windows does not let the build replace a running BmwIstaBridge.exe, and a Java
# worker loads its classes on demand, so it would mix old and new ones. A process that hides its path counts as ours.
function Select-BridgeWorkerProcess([object[]]$Processes, [string]$RepoDir) {
    $dotnetDir = (Join-Path $RepoDir "workers\ista-dotnet") + "\"
    $javaDir = Join-Path $RepoDir "workers\esys-java"
    foreach ($p in $Processes) {
        if ($null -eq $p) { continue }
        if ($p.Name -ieq "BmwIstaBridge.exe") {
            if (-not $p.ExecutablePath -or $p.ExecutablePath.StartsWith($dotnetDir, [System.StringComparison]::OrdinalIgnoreCase)) { $p }
        } elseif ($p.Name -imatch '^javaw?\.exe$' -and $p.CommandLine) {
            $cmdLine = $p.CommandLine.Replace('/', '\')
            if ($cmdLine -match '\bEsysPsdzWorker\b' -and $cmdLine.IndexOf($javaDir, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) { $p }
        }
    }
}

function Get-RunningBridgeWorker([string]$RepoDir) {
    $found = @(Get-CimInstance Win32_Process -Filter "Name='BmwIstaBridge.exe' OR Name='java.exe' OR Name='javaw.exe'" -ErrorAction Stop)
    return @(Select-BridgeWorkerProcess -Processes $found -RepoDir $RepoDir)
}

function Get-WorkerExePath([string]$RepoDir, [string]$Arch) {
    $bin = Join-Path $RepoDir "workers\ista-dotnet\bin"
    $candidates = if ($Arch -eq "x86") {
        @("Release\x86\BmwIstaBridge.exe", "Release\x86\net48\BmwIstaBridge.exe")
    } else {
        @("Release\net48\BmwIstaBridge.exe", "Release\BmwIstaBridge.exe", "x64\Release\net48\BmwIstaBridge.exe")
    }
    $candidates = @($candidates | ForEach-Object { Join-Path $bin $_ })
    $existing = Find-FirstExisting $candidates
    if ($existing) { return $existing }
    return $candidates[0]
}

# Lines of the [workers] section that a kept bridge.toml needs so that the bridge starts what was just built. The file belongs
# to the user, so the lines are only shown. $Built maps a key to the accepted locations; the first one is suggested.
function Get-WorkerConfigChange([string]$TomlText, [string]$CfgDir, [System.Collections.IDictionary]$Built) {
    foreach ($key in $Built.Keys) {
        $current = ""
        if ($TomlText -match ('(?m)^\s*' + $key + '\s*=\s*(?:"([^"]*)"|''([^'']*)'')')) {
            $current = if ($matches[1]) { $matches[1] -replace '\\\\', '\' } else { [string]$matches[2] }
        }
        $wanted = @($Built[$key])
        $kept = try { Resolve-AbsolutePath $current $CfgDir } catch { "" }
        if ($kept -and ($wanted -icontains $kept.TrimEnd('\'))) { continue }
        "$key = `"$(Escape-Toml $wanted[0])`""
    }
}

# Single source for the closing message and the exit code, so "Setup complete" is never shown next to a build error.
function Get-SetupExitCode([int]$DoctorExitCode, [string[]]$BuildErrorList) {
    if ($DoctorExitCode -ne 0) { return $DoctorExitCode }
    if (@($BuildErrorList | Where-Object { $_ }).Count -gt 0) { return 1 }
    return 0
}

function Prompt-Path([string]$Label, [string]$Detected, [string]$Fallback) {
    $def = if ($Detected) { $Detected } else { $Fallback }
    if ($NonInteractive) { return $def }
    $ans = Read-Host "    $Label [$def]"
    if ([string]::IsNullOrWhiteSpace($ans)) { return $def }
    return $ans.Trim().Trim('"')
}

Write-Host "============================================================" -ForegroundColor White
Write-Host "  BMW AI Bridge Setup (Windows x64 / MCP + C# + Java 11/17+)" -ForegroundColor White
Write-Host "============================================================" -ForegroundColor White

# 1. Auto-detect BMW software installations
Write-Step "1/5 Detecting local BMW installations (E-Sys, PSdZData, ISTA+, EDIABAS)..."

if (-not $EsysHome) {
    $esysRanked = @()
    foreach ($root in @("C:\EC-APPS", "D:\EC-APPS", "C:\BMW", "D:\BMW")) {
        if (Test-Path -LiteralPath $root) {
            foreach ($dir in @(Get-ChildItem -LiteralPath $root -Directory -Filter "E-Sys*" -ErrorAction SilentlyContinue)) {
                $ranked = Get-EsysInstallRank $dir.FullName
                if ($null -ne $ranked) { $esysRanked += $ranked }
            }
        }
    }
    $esysCandidates = @(
        $esysRanked | Sort-Object `
            @{ Expression = { $_.HasSecureCoding }; Descending = $true }, `
            @{ Expression = { $_.VerMajor }; Descending = $true }, `
            @{ Expression = { $_.VerMinor }; Descending = $true }, `
            @{ Expression = { $_.VerPatch }; Descending = $true }, `
            @{ Expression = { $_.PsdzClassMajor }; Descending = $true }, `
            @{ Expression = { $_.FullName }; Ascending = $true } | ForEach-Object { $_.FullName }
    )
    $EsysHome = Prompt-Path "E-Sys install directory" (Find-FirstExisting $esysCandidates) "C:\EC-APPS\E-Sys2510"
}

if (-not $PsdzHome) {
    $psdzCandidates = @("C:\Data", "D:\Data", "C:\PSdZData", "D:\PSdZData")
    $detectedPsdz = ""
    foreach ($c in $psdzCandidates) {
        if (Test-Path (Join-Path $c "psdzdata")) { $detectedPsdz = $c; break }
    }
    $PsdzHome = Prompt-Path "PSdZData parent directory (folder containing 'psdzdata')" $detectedPsdz "C:\Data"
}

if (-not $IstaHome) {
    $regIstaHome = ""
    foreach ($regPath in @(
        "HKLM:\SOFTWARE\BMWGroup\ISPI\ISTA",
        "HKLM:\SOFTWARE\WOW6432Node\BMWGroup\ISPI\ISTA"
    )) {
        try {
            $val = (Get-ItemProperty -LiteralPath $regPath -Name "InstallLocation" -ErrorAction SilentlyContinue).InstallLocation
            if ($val -and (Test-Path -LiteralPath $val -PathType Container)) {
                $regIstaHome = $val
                break
            }
        } catch { }
    }
    $istaCandidates = @(
        "C:\EC-APPS\ISTA",
        "D:\BMW\ISPI\TRIC\ISTA",
        "C:\BMW\ISPI\TRIC\ISTA",
        "C:\Program Files\BMW\ISPI\TRIC\ISTA",
        "C:\EC-APPS\Rheingold",
        "C:\Rheingold",
        "D:\Rheingold",
        "D:\ISTA",
        $regIstaHome
    )
    $IstaHome = Prompt-Path "ISTA+ install directory" (Find-FirstExisting $istaCandidates) "C:\EC-APPS\ISTA"
}

if (-not $EdiabasBin) {
    $EdiabasBin = Find-FirstExisting @(
        (Join-Path $IstaHome "Ediabas\BIN"),
        "C:\EDIABAS\Bin",
        "C:\EC-APPS\EDIABAS\Bin"
    )
    if (-not $EdiabasBin) { $EdiabasBin = Join-Path $IstaHome "Ediabas\BIN" }
}

if (-not $EdiabasEcu) {
    $EdiabasEcu = Find-FirstExisting @(
        (Join-Path $IstaHome "Ecu"),
        "C:\EDIABAS\Ecu",
        "C:\EC-APPS\EDIABAS\Ecu"
    )
    if (-not $EdiabasEcu) { $EdiabasEcu = Join-Path $IstaHome "Ecu" }
}

$EsysHome = Resolve-AbsolutePath $EsysHome
$PsdzHome = Resolve-AbsolutePath $PsdzHome
$IstaHome = Resolve-AbsolutePath $IstaHome
$EdiabasBin = Resolve-AbsolutePath $EdiabasBin
$EdiabasEcu = Resolve-AbsolutePath $EdiabasEcu

$psdzApiClassMajor = Get-PsdzApiClassMajor $EsysHome
$minJavaMajor = [Math]::Max(11, $psdzApiClassMajor - 44)

$JavaHomeExplicit = -not [string]::IsNullOrWhiteSpace($JavaHome)
if (-not $JavaHome) {
    foreach ($cand in @((Join-Path $EsysHome "jre"), $env:JAVA_HOME)) {
        if ($cand -and (Test-Java11Plus (Join-Path $cand "bin\java.exe") -MinMajor $minJavaMajor)) {
            $JavaHome = (Resolve-Path -LiteralPath $cand).Path
            break
        }
    }
    if (-not $JavaHome) {
        $earlyJavac = Find-Jdk11PlusJavac -PreferredJavaHome $env:JAVA_HOME -MinMajor $minJavaMajor
        if ($earlyJavac) {
            $resolvedHome = Resolve-JavaHomeFromJavac -JavacExe $earlyJavac -MinMajor $minJavaMajor
            if ($resolvedHome) { $JavaHome = (Resolve-Path -LiteralPath $resolvedHome).Path }
        }
    }
    if (-not $JavaHome) {
        $JavaHome = Find-FirstExisting @(
            (Join-Path $EsysHome "jre"),
            $env:JAVA_HOME
        )
    }
    if (-not $JavaHome) { $JavaHome = Join-Path $EsysHome "jre" }
}
$JavaHome = Resolve-AbsolutePath $JavaHome

$cfgPath = Join-Path $RepoRoot "config\bridge.toml"
$BuildIstaHome = $IstaHome
$BuildEsysHome = $EsysHome
$BuildJavaHome = $JavaHome
if ((Test-Path -LiteralPath $cfgPath) -and (-not $ForceConfig)) {
    # Keep build targets consistent with the preserved config/bridge.toml (#511, #760: support both double and single-quoted TOML strings)
    try {
        $existingToml = Get-Content -LiteralPath $cfgPath -Raw -Encoding UTF8
        $cfgDir = Split-Path -Parent $cfgPath
        if ($existingToml -match '(?m)^\s*ista_home\s*=\s*(?:"([^"]+)"|''([^'']+)'')') {
            $cfgIsta = if ($matches[1]) { $matches[1] -replace '\\\\', '\' } else { $matches[2] }
            if ($cfgIsta) { $BuildIstaHome = Resolve-AbsolutePath $cfgIsta $cfgDir }
        }
        if ($existingToml -match '(?m)^\s*esys_home\s*=\s*(?:"([^"]+)"|''([^'']+)'')') {
            $cfgEsys = if ($matches[1]) { $matches[1] -replace '\\\\', '\' } else { $matches[2] }
            if ($cfgEsys) { $BuildEsysHome = Resolve-AbsolutePath $cfgEsys $cfgDir }
        }
        if ($existingToml -match '(?m)^\s*java_home\s*=\s*(?:"([^"]+)"|''([^'']+)'')') {
            $cfgJava = if ($matches[1]) { $matches[1] -replace '\\\\', '\' } else { $matches[2] }
            if ($cfgJava) { $BuildJavaHome = Resolve-AbsolutePath $cfgJava $cfgDir }
        }
    } catch { }
}

$buildPsdzApiClassMajor = Get-PsdzApiClassMajor $BuildEsysHome
$buildMinJavaMajor = [Math]::Max(11, $buildPsdzApiClassMajor - 44)

$SqliteDbs = Join-Path $IstaHome "SQLiteDBs"
$TestModules = Join-Path $IstaHome "Testmodule"

Write-Ok "E-Sys:      $EsysHome"
Write-Ok "PSdZData:   $PsdzHome"
Write-Ok "ISTA+:      $IstaHome"
Write-Ok "EDIABAS:    $EdiabasBin (ECU: $EdiabasEcu)"
Write-Ok "Java JRE:   $JavaHome"

if (-not $SkipBuild) {
    $runningWorkers = @()
    try { $runningWorkers = @(Get-RunningBridgeWorker $RepoRoot) } catch { Write-Warn "Could not check for running workers: $($_.Exception.Message)" }
    if ($runningWorkers.Count -gt 0) {
        Write-Host "`n[ERROR] The bridge is running, so its workers cannot be replaced:" -ForegroundColor Red
        foreach ($rw in $runningWorkers) { Write-Host "  $($rw.Name) (PID $($rw.ProcessId))" -ForegroundColor Red }
        Write-Host "Close the MCP client (Claude Desktop, Cursor, ...) and the Cockpit, then run setup.ps1 again. Nothing was changed." -ForegroundColor Red
        exit 1
    }
}

# 2. Python virtual environment + package install
Write-Step "2/5 Setting up Python environment..."
function Find-SystemPython {
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $cands = @(Get-Command python -All -ErrorAction SilentlyContinue | Where-Object {
            $_.Source -and ($_.Source -notmatch '\\WindowsApps\\python\.exe$')
        } | ForEach-Object { $_.Source })
        foreach ($cand in $cands) {
            try {
                $ver = & $cand -c "import sys; print(f'{sys.version_info[0]}.{sys.version_info[1]}.{int(sys.maxsize > 2**32)}')" 2>$null
                $verLine = ([string]($ver | Where-Object { $_ -match '^\d+\.\d+\.[01]$' } | Select-Object -Last 1)).Trim()
                if ($LASTEXITCODE -eq 0 -and $verLine -match '^(\d+)\.(\d+)\.1$' -and ([int]$matches[1] -gt 3 -or ([int]$matches[1] -eq 3 -and [int]$matches[2] -ge 11))) {
                    return $cand
                }
            } catch { }
        }
        $pyCmd = Get-Command py -ErrorAction SilentlyContinue
        $pyLauncher = if ($pyCmd) { $pyCmd.Source } else { "" }
        if ($pyLauncher) {
            try {
                $pyRaw = & $pyLauncher -3 -c "import sys; print(sys.executable if (sys.version_info >= (3,11) and sys.maxsize > 2**32) else '')" 2>$null
                $pyPath = if ($pyRaw) { ([string]($pyRaw | Select-Object -First 1)).Trim() } else { "" }
                if ($LASTEXITCODE -eq 0 -and $pyPath -and (Test-Path -LiteralPath $pyPath)) { return $pyPath }
            } catch { }
        }
        return ""
    } finally {
        $ErrorActionPreference = $prevEap
    }
}

$PythonExe = ""
if (-not $SkipVenv) {
    $venvPython = Join-Path $RepoRoot ".venv\Scripts\python.exe"
    if (-not (Test-Path -LiteralPath $venvPython)) {
        $sysPy = Find-SystemPython
        if (-not $sysPy) { throw "Python 3.11+ (64-bit) not found in PATH (ignoring Windows Store stub). Install Python 3.11+ 64-bit from python.org first." }
        & $sysPy -m venv (Join-Path $RepoRoot ".venv")
        if ($LASTEXITCODE -ne 0) { throw "Failed to create .venv" }
    }
    $PythonExe = $venvPython
    & $PythonExe -m pip install --upgrade pip
    & $PythonExe -m pip install -e $RepoRoot
    if ($LASTEXITCODE -ne 0) { throw "pip install -e . failed" }
    Write-Ok "Installed BMW AI Bridge into .venv ($PythonExe)"
} else {
    $PythonExe = Find-SystemPython
    if (-not $PythonExe) { throw "Python 3.11+ (64-bit) not found in PATH." }
    Write-Ok "Using existing Python ($PythonExe)"
}

# 3. Build C# (.NET 4.8 x64/x86) and Java (PSdZ) workers
$buildErrors = @()
$builtWorkers = [ordered]@{}
$buildIstaGui = if ($BuildIstaHome) { Join-Path $BuildIstaHome "TesterGUI\bin\Release\ISTAGUI.exe" } else { "" }
$buildIstaArch = Get-PeArch $buildIstaGui
$buildWorkerArch = if ($buildIstaArch -eq "x86") { "x86" } else { "x64" }
$cfgIstaGui = if ($IstaHome) { Join-Path $IstaHome "TesterGUI\bin\Release\ISTAGUI.exe" } else { "" }
$cfgIstaArch = Get-PeArch $cfgIstaGui
$cfgWorkerArch = if ($cfgIstaArch -eq "x86") { "x86" } else { "x64" }

$javac = Find-Jdk11PlusJavac -PreferredJavaHome $BuildJavaHome -MinMajor $buildMinJavaMajor
if (-not $JavaHomeExplicit -and (-not (Test-Java11Plus (Join-Path $JavaHome "bin\java.exe") -MinMajor $minJavaMajor))) {
    $javacForHome = if ($javac -and (Test-Javac11Plus $javac -MinMajor $minJavaMajor)) { $javac } else { Find-Jdk11PlusJavac -PreferredJavaHome $JavaHome -MinMajor $minJavaMajor }
    $detectedHome = Resolve-JavaHomeFromJavac -JavacExe $javacForHome -MinMajor $minJavaMajor
    if ($detectedHome) {
        $JavaHome = $detectedHome
        Write-Ok "Detected JDK $minJavaMajor+ JavaHome: $JavaHome"
    }
}
if (-not $SkipBuild) {
    Write-Step "3/5 Building native C# (.NET 4.8 $buildWorkerArch) and Java (PSdZ, JDK $buildMinJavaMajor+) workers..."

    $dotnetCmd = Get-Command dotnet -ErrorAction SilentlyContinue
    $dotnet = if ($dotnetCmd) { $dotnetCmd.Source } else { "" }
    $hasDotnetSdk = $false
    if ($dotnet) {
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try {
            $sdksOut = & $dotnet --list-sdks 2>$null
            if ($LASTEXITCODE -eq 0 -and ($sdksOut | Measure-Object).Count -gt 0) { $hasDotnetSdk = $true }
        } catch { } finally { $ErrorActionPreference = $prevEap }
    }
    $istaBinDir = if ($BuildIstaHome) { Join-Path $BuildIstaHome "TesterGUI\bin\Release" } else { "" }
    $istaSqliteDll = if ($istaBinDir) { Join-Path $istaBinDir "System.Data.SQLite.dll" } else { "" }
    if (-not $dotnet -or -not $hasDotnetSdk) {
        Write-Warn "dotnet SDK not found in PATH — skipping C# worker build. Install .NET SDK + .NET Framework 4.8 Developer Pack."
        if ($istaSqliteDll -and (Test-Path -LiteralPath $istaSqliteDll -PathType Leaf)) { $buildErrors += "C# worker not built (no .NET SDK)" }
    } elseif (-not $istaSqliteDll -or -not (Test-Path -LiteralPath $istaSqliteDll -PathType Leaf)) {
        Write-Warn "ISTA+ TesterGUI\bin\Release\System.Data.SQLite.dll not found under '$BuildIstaHome' — skipping C# ISTA/EDIABAS worker build (E-Sys/PSdZ features still work)."
    } else {
        $csproj = Join-Path $RepoRoot "workers\ista-dotnet\BmwIstaBridge.csproj"
        $escapedIstaBinDir = $istaBinDir -replace ';', '%3B'
        if ($buildWorkerArch -eq "x86") {
            Write-Ok "Detected 32-bit x86 ISTAGUI.exe — building x86 C# worker (bin\Release\x86\BmwIstaBridge.exe)"
            $dotnetArgs = @("build", $csproj, "-c", "Release", "-p:PlatformTarget=x86", "-p:OutputPath=bin\Release\x86\", "-p:IstaBinDir=$escapedIstaBinDir")
        } else {
            $dotnetArgs = @("build", $csproj, "-c", "Release", "-p:PlatformTarget=x64", "-p:IstaBinDir=$escapedIstaBinDir")
        }
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try {
            & $dotnet @dotnetArgs
            $dotnetRc = $LASTEXITCODE
        } finally { $ErrorActionPreference = $prevEap }
        if ($dotnetRc -ne 0) {
            Write-Warn "C# worker build failed (exit $dotnetRc) — ensure .NET Framework 4.8 Developer Pack is installed. Continuing setup for Java worker & config..."
            $buildErrors += "C# worker build failed (exit $dotnetRc)"
        } else {
            Write-Ok "Built BmwIstaBridge.exe (.NET 4.8 $buildWorkerArch)"
            $builtWorkers["ista_dotnet_exe"] = @(Get-WorkerExePath $RepoRoot $buildWorkerArch)
        }
    }

    $esysLibDir = Join-Path $BuildEsysHome "lib"
    $jars = if (Test-Path -LiteralPath $esysLibDir) { @(Get-ChildItem -LiteralPath $esysLibDir -Recurse -File -Filter "*.jar" | ForEach-Object { $_.FullName }) } else { @() }
    # Pre-check all psdz-api*.jar files (preferring exact psdz-api.jar) for modern PSdZ 5.x APIs
    # (E-Sys 3.x / Java 8 like 3.30.1 lacks SecureCoding/SFA/KDS, #2)
    $psdzLegacy3x = $false
    $psdzApiJar = ""
    $psdzApiJars = @(
        $jars | Where-Object { [System.IO.Path]::GetFileName($_) -match '^psdz-api.*\.jar$' } |
            Sort-Object { if ([System.IO.Path]::GetFileName($_) -ieq 'psdz-api.jar') { 0 } else { 1 } }, { $_ }
    )
    if ($psdzApiJars.Count -gt 0) {
        $psdzApiJar = $psdzApiJars[0]
        Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue
        $hasSecureCoding = $false
        $inspectedAny = $false
        foreach ($candJar in $psdzApiJars) {
            try {
                $zf = [System.IO.Compression.ZipFile]::OpenRead($candJar)
                $inspectedAny = $true
                try {
                    foreach ($entry in $zf.Entries) {
                        if ($entry.FullName -eq "com/bmw/psdz/api/SecureCoding.class") {
                            $hasSecureCoding = $true
                            $psdzApiJar = $candJar
                            break
                        }
                    }
                } finally {
                    $zf.Dispose()
                }
                if ($hasSecureCoding) { break }
            } catch { }
        }
        if ($inspectedAny -and -not $hasSecureCoding) { $psdzLegacy3x = $true }
    }
    if (-not $javac) {
        Write-Warn "JDK $buildMinJavaMajor+ (javac.exe >= $buildMinJavaMajor) not found — skipping Java PSdZ worker build. Install Temurin JDK $buildMinJavaMajor+ (e.g. JDK 17 or 21)."
        if ($jars.Count -gt 0 -and -not $psdzLegacy3x) { $buildErrors += "Java PSdZ worker not built (no JDK $buildMinJavaMajor+)" }
    } elseif ($jars.Count -eq 0) {
        Write-Warn "No E-Sys JAR files found under '$esysLibDir' — skipping Java PSdZ worker build."
    } elseif ($psdzLegacy3x) {
        Write-Warn "Detected legacy E-Sys 3.x psdz-api.jar ('$psdzApiJar' lacks com.bmw.psdz.api.SecureCoding / PSdZ 5.x packages)."
        Write-Warn "Skipping Java PSdZ worker build (requires E-Sys 22.06-26.10+ / Java 11-17+). All ISTA+, EDIABAS, Live Telemetry, Health Report, Pre-Purchase Audit & Cockpit features work normally!"
    } else {
        $cp = ($jars -join ";")
        $javaSrcDir = Join-Path $RepoRoot "workers\esys-java"
        $javaBuildDir = Join-Path $javaSrcDir "build"
        $javaSrcFiles = @(Get-ChildItem -LiteralPath $javaSrcDir -File -Filter "*.java" | Sort-Object Name | ForEach-Object { $_.FullName })
        if ($javaSrcFiles.Count -eq 0) {
            Write-Warn "No Java source files found under '$javaSrcDir' — skipping Java PSdZ worker build."
            $buildErrors += "No Java source files found under $javaSrcDir"
        } else {
            New-Item -ItemType Directory -Force -Path $javaBuildDir | Out-Null
            $javaStageDir = Join-Path $javaBuildDir ("_stage_" + [System.Guid]::NewGuid().ToString("N"))
            New-Item -ItemType Directory -Force -Path $javaStageDir | Out-Null
            # Use @argfile to avoid Windows 32KB command-line length limit on large E-Sys classpaths (#517)
            $javacArgFile = Join-Path $javaStageDir "javac_setup.args"
            $cpEsc = ($cp -replace '\\', '\\') -replace '"', '\"'
            $outEsc = ($javaStageDir -replace '\\', '\\') -replace '"', '\"'
            $argLines = @(
                "--release", "11",
                "-proc:none",
                "-encoding", "UTF-8",
                "-cp", "`"$cpEsc`"",
                "-d", "`"$outEsc`""
            )
            foreach ($srcPath in $javaSrcFiles) {
                $srcEsc = ($srcPath -replace '\\', '\\') -replace '"', '\"'
                $argLines += "`"$srcEsc`""
            }
            $javacRc = 1
            $prevEap = $ErrorActionPreference
            $ErrorActionPreference = "Continue"
            try {
                [System.IO.File]::WriteAllLines($javacArgFile, $argLines, (New-Object System.Text.UTF8Encoding($false)))
                & $javac "-J-Dfile.encoding=UTF-8" "@$javacArgFile"
                $javacRc = $LASTEXITCODE
                $ErrorActionPreference = $prevEap
                if ($javacRc -ne 0) {
                    Write-Warn "Java 11 worker build failed (exit $javacRc) — keeping existing compiled classes and continuing setup to write config/bridge.toml..."
                    $buildErrors += "Java 11 worker build failed (exit $javacRc)"
                } else {
                    try {
                        Publish-JavaClasses -StageDir $javaStageDir -SourceFiles $javaSrcFiles -TargetDirs @($javaBuildDir, $javaSrcDir)
                        $builtWorkers["esys_java_classes"] = @($javaBuildDir, $javaSrcDir)
                        Write-Ok "Built Java 11 PSdZ worker classes ($($javaSrcFiles.Count) source files, Java 11 bytecode)"
                    } catch {
                        Write-Warn "Failed to deploy compiled Java 11 .class files: $($_.Exception.Message)"
                        $buildErrors += "Failed to deploy compiled Java 11 .class files: $($_.Exception.Message)"
                    }
                }
            } finally {
                $ErrorActionPreference = $prevEap
                Remove-Item -LiteralPath $javaStageDir -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
    }
} else {
    Write-Step "3/5 Skipping native worker builds (-SkipBuild)"
}

# 4. Generate config/bridge.toml
Write-Step "4/5 Generating config/bridge.toml..."
$cfgPath = Join-Path $RepoRoot "config\bridge.toml"
$dataDir = Join-Path $RepoRoot "data"
$dotnetExe = Get-WorkerExePath $RepoRoot $cfgWorkerArch
$javaClasses = Join-Path $RepoRoot "workers\esys-java\build"

$configChanges = @()
if ((Test-Path -LiteralPath $cfgPath) -and (-not $ForceConfig)) {
    $configChanges = @(Get-WorkerConfigChange (Get-Content -LiteralPath $cfgPath -Raw -Encoding UTF8) (Split-Path -Parent $cfgPath) $builtWorkers)
    Write-Warn "config/bridge.toml already exists — keeping your current file (use -ForceConfig to overwrite)."
} else {
    $toml = @"
[paths]
esys_home = "$(Escape-Toml $EsysHome)"
psdz_home = "$(Escape-Toml $PsdzHome)"
ista_home = "$(Escape-Toml $IstaHome)"
ediabas_bin = "$(Escape-Toml $EdiabasBin)"
ediabas_ecu = "$(Escape-Toml $EdiabasEcu)"
ista_sqlitedbs = "$(Escape-Toml $SqliteDbs)"
ista_testmodules = "$(Escape-Toml $TestModules)"
java_home = "$(Escape-Toml $JavaHome)"
data_dir = "$(Escape-Toml $dataDir)"

[workers]
ista_dotnet_exe = "$(Escape-Toml $dotnetExe)"
esys_java_classes = "$(Escape-Toml $javaClasses)"
java_heap_mb = 2048

[vehicle]
default_interface = "$(Escape-Toml $Interface)"
default_enet_ip = ""
default_language = "$(Escape-Toml $Language)"

[safety]
min_voltage_coding_v = 12.2
min_voltage_flash_v = 13.2
require_engine_off = true
# Set protect_dme = false to unlock engine ECU (0x12 DME / 0x13 DME2) coding/flashing
protect_dme = true
protect_dme_address_hex = "12"
protect_dme_addresses_hex = ["12", "13"]
require_golden_backup = true
backup_max_age_hours = 168
default_dry_run = true
require_measured_telemetry_for_live_writes = true
telemetry_max_age_seconds = 15.0

[psdz]
dealer_id = ""
plant_id = ""
tester_serial = ""
tester_usage_code = ""
programming_use_case = ""
"@
    New-Item -ItemType Directory -Force -Path (Split-Path $cfgPath -Parent) | Out-Null
    $tmpCfgPath = "$cfgPath.tmp.$PID.$([Guid]::NewGuid().ToString('N').Substring(0,6))"
    try {
        [System.IO.File]::WriteAllText($tmpCfgPath, $toml, (New-Object System.Text.UTF8Encoding($false)))
        if (Test-Path -LiteralPath $cfgPath -PathType Leaf) {
            [System.IO.File]::Replace($tmpCfgPath, $cfgPath, $null)
        } else {
            [System.IO.File]::Move($tmpCfgPath, $cfgPath)
        }
    } finally {
        if (Test-Path -LiteralPath $tmpCfgPath -PathType Leaf) {
            Remove-Item -LiteralPath $tmpCfgPath -Force -ErrorAction SilentlyContinue
        }
    }
    Write-Ok "Wrote $cfgPath"
}

# 5. Run doctor and print MCP client config snippet
Write-Step "5/5 Running bridge doctor..."
& $PythonExe -X utf8 -m bmw_ai_bridge.cli --config $cfgPath doctor
$doctorRc = $LASTEXITCODE
$setupRc = Get-SetupExitCode -DoctorExitCode $doctorRc -BuildErrorList $buildErrors

$pyJson = Escape-Toml $PythonExe
$cwdJson = Escape-Toml $RepoRoot
$cfgJson = Escape-Toml $cfgPath

if ($setupRc -eq 0) {
    Write-Host "`n============================================================" -ForegroundColor Green
    Write-Host "  Setup complete! Paste this into your MCP client config:" -ForegroundColor Green
    Write-Host "  (Claude Desktop / Cursor / Antigravity / Codex)" -ForegroundColor Green
    Write-Host "============================================================" -ForegroundColor Green
} else {
    Write-Host "`n============================================================" -ForegroundColor Yellow
    Write-Host "  Partial setup (missing components or failed worker builds)." -ForegroundColor Yellow
    Write-Host "  You can still paste this MCP config for installed modules:" -ForegroundColor Yellow
    Write-Host "============================================================" -ForegroundColor Yellow
}
Write-Host @"
{
  "mcpServers": {
    "bmw-ai-bridge": {
      "command": "$pyJson",
      "args": ["-X", "utf8", "-m", "bmw_ai_bridge.cli", "--config", "$cfgJson", "serve"],
      "cwd": "$cwdJson"
    }
  }
}
"@ -ForegroundColor White

Write-Host "`nOptional: BMW AI Bridge Cockpit, the read-only web panel (http://127.0.0.1:8765):" -ForegroundColor Cyan
Write-Host "  `"$PythonExe`" -X utf8 -m bmw_ai_bridge.cli ui" -ForegroundColor White

if ($configChanges.Count -gt 0) {
    Write-Host "`n[WARN] Your config/bridge.toml still points to other workers than the ones just built. Until you change it, the bridge keeps starting the old ones." -ForegroundColor Yellow
    Write-Host "  Set in the [workers] section of $cfgPath, then restart the MCP client:" -ForegroundColor Yellow
    foreach ($line in $configChanges) { Write-Host "    $line" -ForegroundColor White }
}
if ($buildErrors.Count -gt 0) {
    Write-Host "`n[WARN] One or more worker builds failed or were skipped: $($buildErrors -join '; ')" -ForegroundColor Yellow
}
if ($setupRc -ne 0) {
    Write-Host "`n[WARN] bridge doctor exited with code $doctorRc — review the checks above and re-run setup.ps1 if you want full ISTA + E-Sys readiness." -ForegroundColor Yellow
    exit $setupRc
}
