<#
.SYNOPSIS
    One-command setup script for bmw-ai-bridge (Windows x64).
    Auto-detects E-Sys, PSdZData, ISTA+, EDIABAS, Python, JDK 11+, and .NET SDK,
    builds both native workers (C# .NET 4.8 x64 + Java 11 PSdZ), generates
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
    } elseif ($trimmed -notmatch '^(?:[A-Za-z]:[\\/]|\\\\)') {
        $trimmed = Join-Path $rootBase $trimmed
    }
    return [System.IO.Path]::GetFullPath($trimmed)
}

function Test-Java11Plus([string]$JavaExe) {
    if (-not $JavaExe -or -not (Test-Path -LiteralPath $JavaExe -PathType Leaf)) { return $false }
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $vOut = (& $JavaExe -version 2>&1) -join " "
        if ($LASTEXITCODE -eq 0 -and $vOut -match 'version\s+"(\d+)(?:\.(\d+))?') {
            $maj = [int]$matches[1]
            if ($maj -eq 1 -and $matches[2]) { return ([int]$matches[2] -ge 11) }
            return ($maj -ge 11)
        }
    } catch { } finally { $ErrorActionPreference = $prevEap }
    return $false
}

function Test-Javac11Plus([string]$JavacExe) {
    if (-not $JavacExe -or -not (Test-Path -LiteralPath $JavacExe -PathType Leaf)) { return $false }
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $vOut = (& $JavacExe -version 2>&1) -join " "
        if ($LASTEXITCODE -eq 0 -and $vOut -match 'javac\s+(\d+)') {
            return ([int]$matches[1] -ge 11)
        }
    } catch { } finally { $ErrorActionPreference = $prevEap }
    return $false
}

function Find-Jdk11PlusJavac([string]$PreferredJavaHome = "") {
    $javacCandidates = @()
    if ($PreferredJavaHome) { $javacCandidates += (Join-Path $PreferredJavaHome "bin\javac.exe") }
    $javacCmds = @(Get-Command javac -All -ErrorAction SilentlyContinue | ForEach-Object { $_.Source })
    $javacCandidates += $javacCmds
    $javacFound = @(Get-ChildItem "C:\Program Files\Eclipse Adoptium", "C:\Program Files\Java", "C:\Program Files\Microsoft" -Recurse -Filter "javac.exe" -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
    $javacCandidates += $javacFound
    foreach ($jc in ($javacCandidates | Select-Object -Unique)) {
        if (Test-Javac11Plus $jc) { return $jc }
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

function Prompt-Path([string]$Label, [string]$Detected, [string]$Fallback) {
    $def = if ($Detected) { $Detected } else { $Fallback }
    if ($NonInteractive) { return $def }
    $ans = Read-Host "    $Label [$def]"
    if ([string]::IsNullOrWhiteSpace($ans)) { return $def }
    return $ans.Trim().Trim('"')
}

Write-Host "============================================================" -ForegroundColor White
Write-Host "  bmw-ai-bridge Setup (Windows x64 / MCP + C# + Java 11)" -ForegroundColor White
Write-Host "============================================================" -ForegroundColor White

# 1. Auto-detect BMW software installations
Write-Step "1/5 Detecting local BMW installations (E-Sys, PSdZData, ISTA+, EDIABAS)..."

if (-not $EsysHome) {
    $esysCandidates = @()
    foreach ($root in @("C:\EC-APPS", "D:\EC-APPS", "C:\BMW", "D:\BMW")) {
        if (Test-Path $root) {
            $esysCandidates += (Get-ChildItem -Path $root -Directory -Filter "E-Sys*" -ErrorAction SilentlyContinue | Sort-Object Name -Descending | ForEach-Object { $_.FullName })
        }
    }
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
    $istaCandidates = @(
        "C:\EC-APPS\ISTA",
        "D:\BMW\ISPI\TRIC\ISTA",
        "C:\BMW\ISPI\TRIC\ISTA",
        "C:\Program Files\BMW\ISPI\TRIC\ISTA",
        "C:\Rheingold",
        "D:\ISTA"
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

$JavaHomeExplicit = -not [string]::IsNullOrWhiteSpace($JavaHome)
if (-not $JavaHome) {
    $JavaHome = Find-FirstExisting @(
        (Join-Path $EsysHome "jre"),
        $env:JAVA_HOME
    )
    if (-not $JavaHome) { $JavaHome = Join-Path $EsysHome "jre" }
}

$EsysHome = Resolve-AbsolutePath $EsysHome
$PsdzHome = Resolve-AbsolutePath $PsdzHome
$IstaHome = Resolve-AbsolutePath $IstaHome
$EdiabasBin = Resolve-AbsolutePath $EdiabasBin
$EdiabasEcu = Resolve-AbsolutePath $EdiabasEcu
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

$SqliteDbs = Join-Path $IstaHome "SQLiteDBs"
$TestModules = Join-Path $IstaHome "Testmodule"

Write-Ok "E-Sys:      $EsysHome"
Write-Ok "PSdZData:   $PsdzHome"
Write-Ok "ISTA+:      $IstaHome"
Write-Ok "EDIABAS:    $EdiabasBin (ECU: $EdiabasEcu)"
Write-Ok "Java JRE:   $JavaHome"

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
        $pyLauncher = (Get-Command py -ErrorAction SilentlyContinue).Source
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
    Write-Ok "Installed bmw-ai-bridge into .venv ($PythonExe)"
} else {
    $PythonExe = Find-SystemPython
    if (-not $PythonExe) { throw "Python 3.11+ (64-bit) not found in PATH." }
    Write-Ok "Using existing Python ($PythonExe)"
}

# 3. Build C# (.NET 4.8 x64) and Java 11 (PSdZ) workers
$buildErrors = @()
$javac = Find-Jdk11PlusJavac $BuildJavaHome
if (-not $JavaHomeExplicit -and $javac -and (-not (Test-Java11Plus (Join-Path $JavaHome "bin\java.exe")))) {
    $detectedHome = ""
    $javacBinDir = Split-Path $javac -Parent
    if ((Split-Path $javacBinDir -Leaf) -ieq "bin") {
        $candHome = Split-Path $javacBinDir -Parent
        if (Test-Java11Plus (Join-Path $candHome "bin\java.exe")) {
            $detectedHome = $candHome
        }
    }
    if (-not $detectedHome) {
        $prevEapJh = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try {
            $propOut = & $javac -J-XshowSettings:properties -version 2>&1
            foreach ($pline in $propOut) {
                if ("$pline" -match '^\s*java\.home\s*=\s*(.+?)\s*$') {
                    $candProp = $Matches[1].Trim()
                    if (Test-Java11Plus (Join-Path $candProp "bin\java.exe")) {
                        $detectedHome = $candProp
                        break
                    }
                }
            }
        } catch { } finally { $ErrorActionPreference = $prevEapJh }
    }
    if ($detectedHome) {
        $JavaHome = $detectedHome
        Write-Ok "Detected JDK 11+ JavaHome: $JavaHome"
    }
}
if (-not $SkipBuild) {
    Write-Step "3/5 Building native C# (.NET 4.8 x64) and Java 11 (PSdZ) workers..."

    $dotnet = (Get-Command dotnet -ErrorAction SilentlyContinue).Source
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
    } elseif (-not $istaSqliteDll -or -not (Test-Path -LiteralPath $istaSqliteDll -PathType Leaf)) {
        Write-Warn "ISTA+ TesterGUI\bin\Release\System.Data.SQLite.dll not found under '$BuildIstaHome' — skipping C# ISTA/EDIABAS worker build (E-Sys/PSdZ features still work)."
    } else {
        $csproj = Join-Path $RepoRoot "workers\ista-dotnet\BmwIstaBridge.csproj"
        $escapedIstaBinDir = $istaBinDir -replace ';', '%3B'
        $dotnetArgs = @("build", $csproj, "-c", "Release", "-p:Platform=x64", "-p:IstaBinDir=$escapedIstaBinDir")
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
            Write-Ok "Built BmwIstaBridge.exe (.NET 4.8 x64)"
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
        Write-Warn "JDK 11+ (javac.exe >= 11) not found — skipping Java PSdZ worker build. Install Temurin JDK 11+ or 21."
    } elseif ($jars.Count -eq 0) {
        Write-Warn "No E-Sys JAR files found under '$esysLibDir' — skipping Java PSdZ worker build."
    } elseif ($psdzLegacy3x) {
        Write-Warn "Detected legacy E-Sys 3.x psdz-api.jar ('$psdzApiJar' lacks com.bmw.psdz.api.SecureCoding / PSdZ 5.x packages)."
        Write-Warn "Skipping Java 11 PSdZ worker build (requires E-Sys 22.x-25.x / Java 11+). All ISTA+, EDIABAS, Live Telemetry, Health Report, Pre-Purchase Audit & Web UI Cockpit features work normally!"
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
                    $stagedClasses = @(Get-ChildItem -LiteralPath $javaStageDir -File -Filter "*.class")
                    if ($stagedClasses.Count -eq 0) {
                        Write-Warn "Java 11 worker build produced no .class files — keeping existing compiled classes..."
                        $buildErrors += "Java 11 worker build produced no .class files"
                    } else {
                        try {
                            Get-ChildItem -LiteralPath $javaBuildDir -File -Filter "*.class" -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction Stop
                            $stagedClasses | Copy-Item -Destination $javaBuildDir -Force -ErrorAction Stop
                            Get-ChildItem -LiteralPath $javaSrcDir -File -Filter "*.class" -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction Stop
                            $stagedClasses | Copy-Item -Destination $javaSrcDir -Force -ErrorAction Stop
                            Write-Ok "Built Java 11 PSdZ worker classes ($($javaSrcFiles.Count) source files, Java 11 bytecode)"
                        } catch {
                            Write-Warn "Failed to deploy compiled Java 11 .class files: $($_.Exception.Message)"
                            $buildErrors += "Failed to deploy compiled Java 11 .class files: $($_.Exception.Message)"
                        }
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
$dotnetExe = Join-Path $RepoRoot "workers\ista-dotnet\bin\x64\Release\net48\BmwIstaBridge.exe"
$javaClasses = Join-Path $RepoRoot "workers\esys-java\build"

if ((Test-Path -LiteralPath $cfgPath) -and (-not $ForceConfig)) {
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
    $tmpCfgPath = "$cfgPath.tmp"
    [System.IO.File]::WriteAllText($tmpCfgPath, $toml, (New-Object System.Text.UTF8Encoding($false)))
    Move-Item -LiteralPath $tmpCfgPath -Destination $cfgPath -Force
    Write-Ok "Wrote $cfgPath"
}

# 5. Run doctor and print MCP client config snippet
Write-Step "5/5 Running bridge doctor..."
& $PythonExe -X utf8 -m bmw_ai_bridge.cli --config $cfgPath doctor
$doctorRc = $LASTEXITCODE

$pyJson = Escape-Toml $PythonExe
$cwdJson = Escape-Toml $RepoRoot
$cfgJson = Escape-Toml $cfgPath

if ($doctorRc -eq 0) {
    Write-Host "`n============================================================" -ForegroundColor Green
    Write-Host "  Setup complete! Paste this into your MCP client config:" -ForegroundColor Green
    Write-Host "  (Claude Desktop / Cursor / Antigravity / Codex)" -ForegroundColor Green
    Write-Host "============================================================" -ForegroundColor Green
} else {
    Write-Host "`n============================================================" -ForegroundColor Yellow
    Write-Host "  Partial setup (bridge doctor reported missing components)." -ForegroundColor Yellow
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

Write-Host "`nOptional Zero-Write Web UI Cockpit (127.0.0.1:8765):" -ForegroundColor Cyan
Write-Host "  `"$PythonExe`" -X utf8 -m bmw_ai_bridge.cli ui" -ForegroundColor White

if ($buildErrors.Count -gt 0) {
    Write-Host "`n[WARN] One or more worker builds failed: $($buildErrors -join '; ')" -ForegroundColor Yellow
}
if ($doctorRc -ne 0 -or $buildErrors.Count -gt 0) {
    Write-Host "`n[WARN] bridge doctor exited with code $doctorRc — review the checks above and re-run setup.ps1 if you want full ISTA + E-Sys readiness." -ForegroundColor Yellow
    if ($doctorRc -ne 0) { exit $doctorRc }
    exit 1
}
