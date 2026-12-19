<#
.SYNOPSIS
    Manage isolated per-zone git worktrees for parallel bmw-ai-bridge development and audits.

.DESCRIPTION
    Windows PowerShell 5.1-compatible helper to create, list, or remove isolated git worktrees
    and branches for the 4 disjoint bmw-ai-bridge write zones (collab-setup, workers-native,
    core-backend, ui-and-tests) so multiple agents or contributors never collide.

.EXAMPLE
    .\scripts\setup-worktrees.ps1 -Action create
.EXAMPLE
    .\scripts\setup-worktrees.ps1 -Action create -BaseRef main -Zones core-backend,ui-and-tests
.EXAMPLE
    .\scripts\setup-worktrees.ps1 -Action list
.EXAMPLE
    .\scripts\setup-worktrees.ps1 -Action remove
.EXAMPLE
    .\scripts\setup-worktrees.ps1 -Action remove -DeleteBranches
#>
[CmdletBinding()]
param(
    [ValidateSet("create", "list", "remove")]
    [string]$Action = "list",

    [string]$WorktreeRoot = "",

    [string]$BaseRef = "HEAD",

    [string[]]$Zones = @("collab-setup", "workers-native", "core-backend", "ui-and-tests"),

    [string]$BranchPrefix = "swarm",

    [switch]$Force,

    [switch]$DeleteBranches
)

$ErrorActionPreference = "Stop"

function Normalize-FsPath {
    param([string]$RawPath)
    if ([string]::IsNullOrWhiteSpace($RawPath)) { return "" }
    $full = [System.IO.Path]::GetFullPath($RawPath)
    if ($full.Length -gt 3) {
        $full = $full.TrimEnd('\', '/')
    }
    return $full
}

function Resolve-InputPath {
    param(
        [string]$RawPath,
        [string]$BaseDir
    )
    if ([string]::IsNullOrWhiteSpace($RawPath)) { return "" }
    $trimmed = $RawPath.Trim().Trim('"')
    if ($trimmed -match '^[A-Za-z]:(?![\\/])') {
        throw "Drive-relative path '$trimmed' is not supported; pass a full path or normal relative path."
    }
    $rootBase = if ($BaseDir) { $BaseDir } else { (Get-Location).ProviderPath }
    if ($trimmed -match '^[\\/](?![\\/])') {
        $driveRoot = [System.IO.Path]::GetPathRoot($rootBase)
        if ($driveRoot) {
            $trimmed = Join-Path -Path $driveRoot -ChildPath $trimmed.TrimStart('\', '/')
        }
    } elseif ($trimmed -notmatch '^(?:[A-Za-z]:[\\/]|\\\\)') {
        $trimmed = Join-Path -Path $rootBase -ChildPath $trimmed
    }
    return (Normalize-FsPath -RawPath $trimmed)
}

function Invoke-Git {
    param(
        [string]$RepoDir,
        [string[]]$GitArgs
    )
    $fullArgs = @("-C", $RepoDir, "-c", "safe.directory=*") + $GitArgs
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $output = & git @fullArgs 2>&1
        $exitCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevEap
    }
    $lines = @()
    if ($null -ne $output) {
        foreach ($item in $output) {
            $lines += "$item"
        }
    }
    return [PSCustomObject]@{
        ExitCode = $exitCode
        Lines    = $lines
        Text     = ($lines -join [Environment]::NewLine)
    }
}

function Get-RegisteredWorktrees {
    param(
        [string]$RepoDir,
        [string]$MainRootNorm
    )
    $res = Invoke-Git -RepoDir $RepoDir -GitArgs @("worktree", "list", "--porcelain")
    if ($res.ExitCode -ne 0) {
        throw "Failed to list git worktrees (exit $($res.ExitCode)): $($res.Text)"
    }

    $entries = @()
    $cur = $null
    $index = 0

    $flush = {
        param($item, $idx)
        if ($null -eq $item) { return $null }
        $normPath = Normalize-FsPath -RawPath $item.Path
        $isMain = ($idx -eq 0) -or ($normPath.Equals($MainRootNorm, [System.StringComparison]::OrdinalIgnoreCase))
        return [PSCustomObject]@{
            Path       = $normPath
            Head       = $item.Head
            ShortHead  = if ($item.Head -and $item.Head.Length -ge 7) { $item.Head.Substring(0, 7) } else { $item.Head }
            BranchRef  = $item.BranchRef
            Branch     = if ($item.BranchRef -like "refs/heads/*") { $item.BranchRef.Substring(11) } elseif ($item.Detached) { "(detached)" } elseif ($item.Bare) { "(bare)" } else { "" }
            Detached   = $item.Detached
            Bare       = $item.Bare
            Locked     = $item.Locked
            Prunable   = $item.Prunable
            IsMain     = $isMain
            Exists     = (Test-Path -LiteralPath $normPath)
        }
    }

    foreach ($line in $res.Lines) {
        if ([string]::IsNullOrWhiteSpace($line)) {
            if ($null -ne $cur) {
                $entries += (& $flush $cur $index)
                $index++
                $cur = $null
            }
            continue
        }
        if ($line -like "worktree *") {
            if ($null -ne $cur) {
                $entries += (& $flush $cur $index)
                $index++
            }
            $cur = @{
                Path      = $line.Substring(9).Trim()
                Head      = ""
                BranchRef = ""
                Detached  = $false
                Bare      = $false
                Locked    = $false
                Prunable  = $false
            }
        } elseif ($null -ne $cur) {
            if ($line -like "HEAD *") {
                $cur.Head = $line.Substring(5).Trim()
            } elseif ($line -like "branch *") {
                $cur.BranchRef = $line.Substring(7).Trim()
            } elseif ($line -eq "detached") {
                $cur.Detached = $true
            } elseif ($line -eq "bare") {
                $cur.Bare = $true
            } elseif ($line -like "locked*") {
                $cur.Locked = $true
            } elseif ($line -like "prunable*") {
                $cur.Prunable = $true
            }
        }
    }
    if ($null -ne $cur) {
        $entries += (& $flush $cur $index)
    }

    return $entries
}

# Verify git is available
$gitCmd = Get-Command git -ErrorAction SilentlyContinue
if (-not $gitCmd) {
    throw "git was not found in PATH."
}

# Validate BranchPrefix and BaseRef
$BranchPrefix = $BranchPrefix.Trim().Trim('/')
if ($BranchPrefix -notmatch '^[a-z0-9][a-z0-9/_-]{0,31}$' -or $BranchPrefix -match '\.\.') {
    throw "Invalid -BranchPrefix '$BranchPrefix'. Use lowercase letters, digits, '/', '-', '_' (no '..')."
}

$BaseRef = $BaseRef.Trim()
if ([string]::IsNullOrWhiteSpace($BaseRef) -or $BaseRef.StartsWith("-")) {
    throw "Invalid -BaseRef '$BaseRef'."
}

# Normalize and validate Zones (also split comma-separated strings passed via powershell.exe -File)
$cleanZones = @()
$seenZones = @{}
foreach ($rawZone in $Zones) {
    if ([string]::IsNullOrWhiteSpace($rawZone)) { continue }
    foreach ($part in ($rawZone -split ',')) {
        if ([string]::IsNullOrWhiteSpace($part)) { continue }
        $z = $part.Trim().ToLowerInvariant()
        if ($z -notmatch '^[a-z0-9][a-z0-9_-]{0,31}$') {
            throw "Invalid zone name '$part'. Allowed pattern: ^[a-z0-9][a-z0-9_-]{0,31}$"
        }
        if (-not $seenZones.ContainsKey($z)) {
            $seenZones[$z] = $true
            $cleanZones += $z
        }
    }
}
if ($Action -ne "list" -and $cleanZones.Count -eq 0) {
    throw "At least one valid zone must be specified in -Zones."
}

# Resolve main repository root via git-common-dir so sibling ..\worktrees is consistent
# whether this script is invoked from the main checkout or from inside a worktree.
$ScriptRepoDir = Normalize-FsPath -RawPath (Split-Path -Parent $PSScriptRoot)
$commonDirRes = Invoke-Git -RepoDir $ScriptRepoDir -GitArgs @("rev-parse", "--git-common-dir")
if ($commonDirRes.ExitCode -ne 0 -or $commonDirRes.Lines.Count -eq 0) {
    throw "Unable to locate git repository from '$ScriptRepoDir': $($commonDirRes.Text)"
}
$rawCommonDir = $commonDirRes.Lines[0].Trim()
$resolvedCommonDir = Resolve-InputPath -RawPath $rawCommonDir -BaseDir $ScriptRepoDir
$MainRepoRoot = Normalize-FsPath -RawPath (Split-Path -Parent $resolvedCommonDir)

if ([string]::IsNullOrWhiteSpace($WorktreeRoot)) {
    $parentOfMain = Split-Path -Parent $MainRepoRoot
    $WorktreeRoot = Normalize-FsPath -RawPath (Join-Path -Path $parentOfMain -ChildPath "worktrees")
} else {
    $WorktreeRoot = Resolve-InputPath -RawPath $WorktreeRoot -BaseDir (Get-Location).ProviderPath
}

if ($WorktreeRoot.Equals($MainRepoRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "-WorktreeRoot cannot be identical to the main repository root '$MainRepoRoot'."
}

switch ($Action) {
    "list" {
        $registered = @(Get-RegisteredWorktrees -RepoDir $MainRepoRoot -MainRootNorm $MainRepoRoot)
        Write-Host "Main repository : $MainRepoRoot" -ForegroundColor Cyan
        Write-Host "Worktree root   : $WorktreeRoot" -ForegroundColor Cyan
        Write-Host ""

        $rows = @()
        foreach ($wt in $registered) {
            $flags = @()
            if ($wt.IsMain) { $flags += "main" }
            if (-not $wt.Exists) { $flags += "missing-dir" }
            if ($wt.Locked) { $flags += "locked" }
            if ($wt.Prunable) { $flags += "prunable" }
            if ($flags.Count -eq 0) { $flags += "ok" }

            $rows += [PSCustomObject]@{
                Role   = if ($wt.IsMain) { "main" } else { Split-Path -Leaf $wt.Path }
                Branch = $wt.Branch
                Commit = $wt.ShortHead
                Status = ($flags -join ",")
                Path   = $wt.Path
            }
        }
        $rows | Format-Table -AutoSize

        if ($cleanZones.Count -gt 0) {
            Write-Host "Configured zones under ${WorktreeRoot}:" -ForegroundColor Cyan
            foreach ($zone in $cleanZones) {
                $expectedPath = Normalize-FsPath -RawPath (Join-Path -Path $WorktreeRoot -ChildPath $zone)
                $match = $registered | Where-Object { $_.Path.Equals($expectedPath, [System.StringComparison]::OrdinalIgnoreCase) } | Select-Object -First 1
                if ($null -ne $match) {
                    Write-Host ("  [ACTIVE]  {0,-16} -> {1} ({2} @ {3})" -f $zone, $match.Branch, $match.Path, $match.ShortHead) -ForegroundColor Green
                } else {
                    Write-Host ("  [ABSENT]  {0,-16} -> {1}" -f $zone, $expectedPath) -ForegroundColor Yellow
                }
            }
        }
    }

    "create" {
        $revRes = Invoke-Git -RepoDir $MainRepoRoot -GitArgs @("rev-parse", "--verify", "--quiet", "${BaseRef}^{commit}")
        if ($revRes.ExitCode -ne 0 -or $revRes.Lines.Count -eq 0) {
            throw "BaseRef '$BaseRef' does not resolve to a valid commit in '$MainRepoRoot'."
        }
        $baseSha = $revRes.Lines[0].Trim()
        $shortBaseSha = if ($baseSha.Length -ge 7) { $baseSha.Substring(0, 7) } else { $baseSha }

        if (-not (Test-Path -LiteralPath $WorktreeRoot)) {
            New-Item -ItemType Directory -Path $WorktreeRoot -Force | Out-Null
        }

        Write-Host "Creating zone worktrees under '$WorktreeRoot' from $BaseRef ($shortBaseSha)..." -ForegroundColor Cyan
        $registered = @(Get-RegisteredWorktrees -RepoDir $MainRepoRoot -MainRootNorm $MainRepoRoot)
        $createdPaths = @()
        $failures = 0

        foreach ($zone in $cleanZones) {
            $wtPath = Normalize-FsPath -RawPath (Join-Path -Path $WorktreeRoot -ChildPath $zone)
            $branch = "$BranchPrefix/$zone"
            $branchRef = "refs/heads/$branch"

            $existingByPath = $registered | Where-Object { $_.Path.Equals($wtPath, [System.StringComparison]::OrdinalIgnoreCase) } | Select-Object -First 1
            if ($null -ne $existingByPath) {
                Write-Host "  [SKIP] '$zone' already registered at '$wtPath' (branch: $($existingByPath.Branch))" -ForegroundColor Yellow
                continue
            }

            if (Test-Path -LiteralPath $wtPath) {
                Write-Host "  [ERR]  Path '$wtPath' already exists on disk and is not a registered git worktree." -ForegroundColor Red
                $failures++
                continue
            }

            $existingByBranch = $registered | Where-Object { $_.BranchRef -eq $branchRef } | Select-Object -First 1
            if ($null -ne $existingByBranch) {
                Write-Host "  [ERR]  Branch '$branch' is already checked out at '$($existingByBranch.Path)'." -ForegroundColor Red
                $failures++
                continue
            }

            $refCheck = Invoke-Git -RepoDir $MainRepoRoot -GitArgs @("show-ref", "--verify", "--quiet", $branchRef)
            if ($refCheck.ExitCode -eq 0) {
                $addRes = Invoke-Git -RepoDir $MainRepoRoot -GitArgs @("worktree", "add", $wtPath, $branch)
                $modeLabel = "attached existing branch"
            } else {
                $addRes = Invoke-Git -RepoDir $MainRepoRoot -GitArgs @("worktree", "add", "-b", $branch, $wtPath, $baseSha)
                $modeLabel = "created branch from $shortBaseSha"
            }

            if ($addRes.ExitCode -ne 0) {
                Write-Host "  [ERR]  Failed to create worktree '$zone': $($addRes.Text)" -ForegroundColor Red
                $failures++
                continue
            }

            Write-Host "  [OK]   $zone -> $wtPath ($branch, $modeLabel)" -ForegroundColor Green
            $createdPaths += $wtPath
            $registered = @(Get-RegisteredWorktrees -RepoDir $MainRepoRoot -MainRootNorm $MainRepoRoot)
        }

        if ($createdPaths.Count -gt 0) {
            Write-Host ""
            Write-Host "Worktree Python isolation reminder (PowerShell 5.1):" -ForegroundColor Cyan
            Write-Host '  $env:PYTHONPATH = "<worktree>\src"' -ForegroundColor White
            Write-Host "  # Optional explicit config override (config.py reads BMW_AI_BRIDGE_CONFIG):" -ForegroundColor DarkGray
            Write-Host "  `$env:BMW_AI_BRIDGE_CONFIG = `"$MainRepoRoot\config\bridge.toml`"" -ForegroundColor White
        }

        if ($failures -gt 0) {
            exit 1
        }
    }

    "remove" {
        $registered = @(Get-RegisteredWorktrees -RepoDir $MainRepoRoot -MainRootNorm $MainRepoRoot)
        $cwdNorm = Normalize-FsPath -RawPath (Get-Location).ProviderPath
        Write-Host "Removing zone worktrees under '$WorktreeRoot'..." -ForegroundColor Cyan
        $failures = 0

        foreach ($zone in $cleanZones) {
            $wtPath = Normalize-FsPath -RawPath (Join-Path -Path $WorktreeRoot -ChildPath $zone)
            $branch = "$BranchPrefix/$zone"
            $branchRef = "refs/heads/$branch"

            if ($wtPath.Equals($MainRepoRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
                Write-Host "  [ERR]  Refusing to remove main repository '$MainRepoRoot'." -ForegroundColor Red
                $failures++
                continue
            }

            $match = $registered | Where-Object { $_.Path.Equals($wtPath, [System.StringComparison]::OrdinalIgnoreCase) } | Select-Object -First 1
            if ($null -eq $match) {
                Write-Host "  [SKIP] No registered worktree at '$wtPath'." -ForegroundColor Yellow
                continue
            }

            if ($cwdNorm.Equals($wtPath, [System.StringComparison]::OrdinalIgnoreCase) -or
                $cwdNorm.StartsWith("$wtPath\", [System.StringComparison]::OrdinalIgnoreCase) -or
                $ScriptRepoDir.Equals($wtPath, [System.StringComparison]::OrdinalIgnoreCase)) {
                Write-Host "  [ERR]  Cannot remove active worktree '$wtPath' while running from inside it. Re-run from '$MainRepoRoot'." -ForegroundColor Red
                $failures++
                continue
            }

            $rmArgs = @("worktree", "remove")
            if ($Force) { $rmArgs += "--force" }
            $rmArgs += $wtPath

            $rmRes = Invoke-Git -RepoDir $MainRepoRoot -GitArgs $rmArgs
            if ($rmRes.ExitCode -ne 0) {
                Write-Host "  [ERR]  Failed to remove '$wtPath': $($rmRes.Text)" -ForegroundColor Red
                $failures++
                continue
            }
            Write-Host "  [OK]   Removed worktree '$wtPath'" -ForegroundColor Green

            if ($DeleteBranches) {
                $refCheck = Invoke-Git -RepoDir $MainRepoRoot -GitArgs @("show-ref", "--verify", "--quiet", $branchRef)
                if ($refCheck.ExitCode -eq 0) {
                    $delFlag = if ($Force) { "-D" } else { "-d" }
                    $brRes = Invoke-Git -RepoDir $MainRepoRoot -GitArgs @("branch", $delFlag, $branch)
                    if ($brRes.ExitCode -ne 0) {
                        Write-Host "  [WARN] Worktree removed, but branch '$branch' was not deleted ($delFlag): $($brRes.Text)" -ForegroundColor Yellow
                    } else {
                        Write-Host "  [OK]   Deleted branch '$branch'" -ForegroundColor Green
                    }
                }
            }
        }

        $pruneRes = Invoke-Git -RepoDir $MainRepoRoot -GitArgs @("worktree", "prune")
        if ($pruneRes.ExitCode -ne 0) {
            Write-Host "  [WARN] git worktree prune returned $($pruneRes.ExitCode): $($pruneRes.Text)" -ForegroundColor Yellow
        } else {
            Write-Host "  [OK]   Pruned stale git worktree metadata." -ForegroundColor Green
        }

        if ($failures -gt 0) {
            exit 1
        }
    }
}
