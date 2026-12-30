---
name: ISTA / E-Sys Version Support
about: Request compatibility fixes for another ISTA+ or E-Sys / PSdZ version
title: "[Version Support] E-Sys X.XX / ISTA X.XX"
labels: compatibility
---

> **Important (No Copyrighted BMW Files):**
> Please **do NOT upload or link** any proprietary BMW binaries or databases (`.jar`, `.dll`, `.exe`, `.prg`, `.sqlite`).
> Plain-text compiler logs and API metadata generated below are all that is needed to add support for your version.

### Your Environment
- **E-Sys version:** (e.g. `23.10`, `24.10`, `26.01`, `3.36`)
- **PSdZData version:** (e.g. `4.50.xx`)
- **ISTA+ version:** (e.g. `4.39.20`, `4.52.xx`)
- **Vehicle chassis / interface:** (e.g. `F32`, `G20`, `E90` / `ENET`, `ICOM`, `K+DCAN`)

### Error Output (`.\setup.ps1` or `.\.venv\Scripts\bmw-ai-bridge.exe doctor`)
```text
Paste the full error message or javac / dotnet compiler output here
```

### Auto-Generated Metadata Report (Optional, Helpful!)
Run this in PowerShell (edit `$esys` and `$ista` paths if different) and paste `compat_report.txt` below — it contains **zero** BMW binaries and **zero** VINs:

```powershell
$esys = "C:\EC-APPS\E-Sys"
$ista = "C:\EC-APPS\ISTA"
$out = @("=== OS / PS ===", [System.Environment]::OSVersion.VersionString, $PSVersionTable.PSVersion.ToString(), "=== JAVA ===", (cmd /c "java -version 2>&1"))
$apiJar = Get-ChildItem -Path "$esys\lib" -Recurse -Filter "psdz-api*.jar" -ErrorAction SilentlyContinue | Select-Object -First 1
if ($apiJar) {
    $out += "=== PSDZ-API JAR: $($apiJar.Name) ==="
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [IO.Compression.ZipFile]::OpenRead($apiJar.FullName)
    $out += ($zip.Entries | Where-Object { $_.FullName -match '^com/bmw/psdz/api/[^/]+\.class$' } | ForEach-Object { $_.FullName } | Sort-Object)
    $zip.Dispose()
}
$out += "=== EDIABAS BIN ==="
if (Test-Path "$ista\Ediabas\BIN") { $out += (Get-ChildItem "$ista\Ediabas\BIN" -Filter "*.dll" | ForEach-Object { $_.Name } | Sort-Object) }
$rplus = "$ista\Ediabas\BIN\Rplus.ini"
if (Test-Path $rplus) { $out += "=== RPLUS SECTIONS ==="; $out += (Select-String -Path $rplus -Pattern '^\s*\[.+\]' | ForEach-Object { $_.Line.Trim() }) }
$out += "=== SQLITEDBS ==="
if (Test-Path "$ista\SQLiteDBs") { $out += (Get-ChildItem "$ista\SQLiteDBs" -Filter "*.sqlite" | ForEach-Object { $_.Name } | Sort-Object) }
$out | Set-Content -Path ".\compat_report.txt" -Encoding UTF8
Write-Host "Saved compat_report.txt"
```

*(If `javac` failed on a specific PSdZ class, you can also append `javap -cp "<path>\psdz-api.jar" -public com.bmw.psdz.api.<ClassName>` — plain method signatures only.)*

```text
Paste compat_report.txt here
```
