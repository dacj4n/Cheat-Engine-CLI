[CmdletBinding()]
param(
    [ValidateRange(1, 86400)]
    [int]$DurationSeconds = 1800,
    [ValidateRange(10, 60000)]
    [int]$IntervalMilliseconds = 100,
    [string]$CePath = "target\release\ce.exe",
    [string]$TargetPath = "test_target\target3\release\ce-target.exe"
)

$ErrorActionPreference = "Stop"
$workspace = Split-Path -Parent $PSScriptRoot
$ce = [System.IO.Path]::GetFullPath((Join-Path $workspace $CePath))
$targetExecutable = [System.IO.Path]::GetFullPath((Join-Path $workspace $TargetPath))
if (-not (Test-Path -LiteralPath $ce -PathType Leaf)) {
    throw "ce executable was not found at $ce"
}
if (-not (Test-Path -LiteralPath $targetExecutable -PathType Leaf)) {
    throw "test target was not found at $targetExecutable"
}

$runId = "{0}-{1}" -f [System.Diagnostics.Process]::GetCurrentProcess().Id, [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
$runRoot = Join-Path $workspace "target\soak\$runId"
$stateDirectory = Join-Path $runRoot "state"
$infoPath = Join-Path $runRoot "target.txt"
$logPath = Join-Path $runRoot "repl.log"
New-Item -ItemType Directory -Path $runRoot -Force | Out-Null

$target = Start-Process -FilePath $targetExecutable -ArgumentList $infoPath -WindowStyle Hidden -PassThru
try {
    for ($attempt = 0; $attempt -lt 100 -and -not (Test-Path -LiteralPath $infoPath); $attempt++) {
        if ($target.HasExited) {
            throw "test target exited before publishing its address"
        }
        Start-Sleep -Milliseconds 100
    }
    if (-not (Test-Path -LiteralPath $infoPath)) {
        throw "test target did not publish its address"
    }

    $lines = Get-Content -LiteralPath $infoPath
    if ($lines.Count -lt 3) {
        throw "test target address file is incomplete"
    }
    $address = $lines[2].Split(',')[0].Trim()
    if ($address -notmatch '^0x[0-9A-Fa-f]+$') {
        throw "test target published an invalid address: $address"
    }

    $snapshotCount = [Math]::Max(1, [Math]::Ceiling(($DurationSeconds * 1000.0) / $IntervalMilliseconds))
    $commands = @(
        "freeze start $address 777 --type i32 --interval $IntervalMilliseconds",
        "watch $address --type i32 --interval $IntervalMilliseconds --count $snapshotCount",
        "freeze list",
        "freeze stop 1",
        "status",
        "exit"
    )

    $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
    $commands | & $ce --state-dir $stateDirectory repl $target.Id *> $logPath
    $exitCode = $LASTEXITCODE
    $stopwatch.Stop()
    if ($exitCode -ne 0) {
        throw "REPL soak failed with exit code $exitCode; see $logPath"
    }

    $log = Get-Content -LiteralPath $logPath -Raw
    if ($log -match '(?m)^Error:') {
        throw "REPL soak emitted an error; see $logPath"
    }
    if ($log -notmatch '(?i)stopped') {
        throw "freeze task did not report a stopped state; see $logPath"
    }
    $minimumElapsed = [Math]::Max(0, $DurationSeconds - 2)
    if ($stopwatch.Elapsed.TotalSeconds -lt $minimumElapsed) {
        throw "REPL soak ended too early after $($stopwatch.Elapsed.TotalSeconds) seconds"
    }

    [pscustomobject]@{
        DurationSeconds = [Math]::Round($stopwatch.Elapsed.TotalSeconds, 3)
        Snapshots = $snapshotCount
        TargetPid = $target.Id
        Address = $address
        Log = $logPath
        Result = "passed"
    }
}
finally {
    if (-not $target.HasExited) {
        Stop-Process -Id $target.Id -Force -ErrorAction SilentlyContinue
    }
    $target.WaitForExit()
}
