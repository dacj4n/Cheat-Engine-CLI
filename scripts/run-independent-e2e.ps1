param(
    [string]$CePath = "target\release\ce.exe",
    [string]$TargetPath = "artifacts\ce-validation-target.exe",
    [string]$OutputRoot = "artifacts\independent-e2e"
)

$ErrorActionPreference = "Stop"

$workspace = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$ce = (Resolve-Path (Join-Path $workspace $CePath)).Path
$targetExecutable = (Resolve-Path (Join-Path $workspace $TargetPath)).Path
$runDirectory = Join-Path $workspace (Join-Path $OutputRoot (Get-Date -Format "yyyyMMdd-HHmmss"))
$infoPath = Join-Path $runDirectory "target-info.json"
$stopPath = Join-Path $runDirectory "target.stop"
$commandLogPath = Join-Path $runDirectory "command-log.json"
$resultPath = Join-Path $runDirectory "validation-results.json"
New-Item -ItemType Directory -Path $runDirectory -Force | Out-Null

$results = [System.Collections.Generic.List[object]]::new()
$commands = [System.Collections.Generic.List[object]]::new()
$script:targetProcess = $null
$script:targetInfo = $null

function Assert-Condition {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) {
        throw $Message
    }
}

function Invoke-Ce {
    param([string[]]$Arguments, [int]$TimeoutMilliseconds = 120000)

    $start = Get-Date
    $startInfo = [System.Diagnostics.ProcessStartInfo]::new()
    $startInfo.FileName = $ce
    $startInfo.UseShellExecute = $false
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true
    $startInfo.CreateNoWindow = $true
    foreach ($argument in $Arguments) {
        $startInfo.ArgumentList.Add([string]$argument)
    }

    $process = [System.Diagnostics.Process]::new()
    $process.StartInfo = $startInfo
    if (-not $process.Start()) {
        throw "Failed to start ce.exe"
    }
    $stdoutTask = $process.StandardOutput.ReadToEndAsync()
    $stderrTask = $process.StandardError.ReadToEndAsync()
    if (-not $process.WaitForExit($TimeoutMilliseconds)) {
        $process.Kill($true)
        throw "ce.exe timed out: $($Arguments -join ' ')"
    }
    $stdout = $stdoutTask.GetAwaiter().GetResult()
    $stderr = $stderrTask.GetAwaiter().GetResult()
    $exitCode = $process.ExitCode
    $process.Dispose()

    $record = [pscustomobject]@{
        arguments = $Arguments
        exit_code = $exitCode
        duration_ms = [math]::Round(((Get-Date) - $start).TotalMilliseconds, 2)
        stdout = $stdout
        stderr = $stderr
    }
    $commands.Add($record)
    return $record
}

function Invoke-CeJson {
    param([string[]]$Arguments)
    $invocation = Invoke-Ce -Arguments $Arguments
    if ($invocation.exit_code -ne 0) {
        throw "ce.exe failed with exit code $($invocation.exit_code): $($invocation.stderr)"
    }
    try {
        $json = $invocation.stdout | ConvertFrom-Json
    } catch {
        throw "stdout is not valid JSON: $($invocation.stdout)"
    }
    return [pscustomobject]@{ invocation = $invocation; json = $json }
}

function Run-Test {
    param([string]$Name, [scriptblock]$Body)
    $start = Get-Date
    try {
        & $Body
        $results.Add([pscustomobject]@{
            name = $Name
            status = "PASS"
            duration_ms = [math]::Round(((Get-Date) - $start).TotalMilliseconds, 2)
            detail = ""
        })
        Write-Host "[PASS] $Name"
    } catch {
        $results.Add([pscustomobject]@{
            name = $Name
            status = "FAIL"
            duration_ms = [math]::Round(((Get-Date) - $start).TotalMilliseconds, 2)
            detail = $_.Exception.Message
        })
        Write-Host "[FAIL] $Name - $($_.Exception.Message)"
    }
}

try {
    $script:targetProcess = Start-Process -FilePath $targetExecutable -ArgumentList @($infoPath, $stopPath) -PassThru -WindowStyle Hidden
    for ($attempt = 0; $attempt -lt 200 -and -not (Test-Path -LiteralPath $infoPath); $attempt++) {
        Start-Sleep -Milliseconds 25
    }
    if (-not (Test-Path -LiteralPath $infoPath)) {
        throw "Validation target did not publish its address manifest"
    }
    $script:targetInfo = Get-Content -LiteralPath $infoPath -Raw | ConvertFrom-Json
    $pidText = [string]$script:targetInfo.pid
    $region = "$($script:targetInfo.state_start)..$($script:targetInfo.state_end)"
    $exactState = Join-Path $runDirectory "state-exact"
    $unknownState = Join-Path $runDirectory "state-unknown"
    $aobState = Join-Path $runDirectory "state-aob"
    $stringState = Join-Path $runDirectory "state-string"
    $writableStringState = Join-Path $runDirectory "state-string-writable"
    $executableUnknownState = Join-Path $runDirectory "state-unknown-executable"
    $patchState = Join-Path $runDirectory "state-patch"
    $unicodeState = Join-Path $runDirectory "状态-状态"

    Run-Test "process discovery returns the validation target" {
        $call = Invoke-CeJson -Arguments @("--output", "json", "ps", "--name", "ce-validation-target")
        $match = @($call.json.data | Where-Object { $_.pid -eq $script:targetInfo.pid })
        Assert-Condition ($match.Count -eq 1) "process list did not contain the exact target PID"
    }

    Run-Test "status reports stable identity and x64 architecture" {
        $call = Invoke-CeJson -Arguments @("--process", $pidText, "--output", "json", "status")
        Assert-Condition ($call.json.data.pid -eq $script:targetInfo.pid) "status returned the wrong PID"
        Assert-Condition ([bool]$call.json.data.is_64bit) "validation target was not identified as x64"
        Assert-Condition ($call.json.data.name -eq "ce-validation-target.exe") "status returned an unexpected process name"
    }

    Run-Test "module enumeration contains the main executable" {
        $call = Invoke-CeJson -Arguments @("--process", $pidText, "--output", "json", "modules")
        $main = @($call.json.data | Where-Object { $_.name -eq "ce-validation-target.exe" })
        Assert-Condition ($main.Count -eq 1) "main executable module was not listed exactly once"
        $script:moduleBase = $main[0].base_address
    }

    Run-Test "inspect views expose regions and symbols" {
        $regions = Invoke-CeJson -Arguments @("--process", $pidText, "--output", "json", "inspect", "regions")
        Assert-Condition ($regions.json.command -eq "inspect.regions") "inspect regions returned the wrong command"
        Assert-Condition (@($regions.json.data).Count -gt 0) "inspect regions returned no committed regions"
        $symbols = Invoke-CeJson -Arguments @("--process", $pidText, "--output", "json", "inspect", "symbols")
        Assert-Condition ($symbols.json.command -eq "inspect.symbols") "inspect symbols returned the wrong command"
        Assert-Condition (@($symbols.json.data | Where-Object { $_.kind -eq "module" }).Count -gt 0) "inspect symbols returned no module symbols"
    }

    Run-Test "Unicode state directory remains usable" {
        $state = Invoke-CeJson -Arguments @("--output", "json", "--state-dir", $unicodeState, "state", "list")
        Assert-Condition ($state.json.command -eq "state.list") "Unicode state directory returned the wrong command"
        Assert-Condition ($state.json.data.root -like "*$unicodeState*") "Unicode state root was not preserved"
    }

    Run-Test "typed scalar reads decode i32 i64 and f32 values" {
        $health = Invoke-CeJson -Arguments @("--process", $pidText, "--output", "json", "read", $script:targetInfo.health, "--type", "i32")
        $score = Invoke-CeJson -Arguments @("--process", $pidText, "--output", "json", "read", $script:targetInfo.score, "--type", "i64")
        $speed = Invoke-CeJson -Arguments @("--process", $pidText, "--output", "json", "read", $script:targetInfo.speed, "--type", "f32")
        Assert-Condition ($health.json.data.value -eq "1337") "unexpected health value"
        Assert-Condition ($score.json.data.value -eq "9876543210") "unexpected score value"
        Assert-Condition ([math]::Abs(([double]$speed.json.data.value) - 3.5) -lt 0.0001) "unexpected speed value"
    }

    Run-Test "typed write is visible through a verified read" {
        $write = Invoke-CeJson -Arguments @("--process", $pidText, "--output", "json", "write", $script:targetInfo.health, "7331", "--type", "i32")
        Assert-Condition ($write.json.data.value -eq "7331") "write response did not report the requested value"
        $read = Invoke-CeJson -Arguments @("--process", $pidText, "--output", "json", "read", $script:targetInfo.health, "--type", "i32")
        Assert-Condition ($read.json.data.value -eq "7331") "read-back did not observe the written value"
    }

    Run-Test "pointer dereference expression resolves the health address" {
        $expression = "[$($script:targetInfo.health_pointer)]"
        $call = Invoke-CeJson -Arguments @("--process", $pidText, "--output", "json", "read", $expression, "--type", "i32")
        Assert-Condition ($call.json.data.value -eq "7331") "pointer expression returned the wrong value"
        Assert-Condition ($call.json.data.address -eq $script:targetInfo.health) "pointer expression resolved to the wrong address"
    }

    Run-Test "module expression resolves and reads the PE signature" {
        $expression = '"ce-validation-target.exe"+0x0'
        $call = Invoke-CeJson -Arguments @("--process", $pidText, "--output", "json", "read", $expression, "--type", "bytes", "--count", "2")
        Assert-Condition ($call.json.data.bytes -eq "4D 5A") "module base did not contain the MZ signature"
    }

    Run-Test "UTF-8 and byte-array reads preserve exact content" {
        $text = Invoke-CeJson -Arguments @("--process", $pidText, "--output", "json", "read", $script:targetInfo.text, "--type", "string", "--count", ([string]$script:targetInfo.text_value.Length))
        $bytes = Invoke-CeJson -Arguments @("--process", $pidText, "--output", "json", "read", $script:targetInfo.marker, "--type", "bytes", "--count", "16")
        Assert-Condition ($text.json.data.value -eq $script:targetInfo.text_value) "UTF-8 read returned different text"
        Assert-Condition ($bytes.json.data.bytes -eq $script:targetInfo.marker_hex) "byte-array read returned different bytes"
    }

    Run-Test "bounded exact scan finds and pages the health address" {
        $scan = Invoke-CeJson -Arguments @("--process", $pidText, "--output", "json", "--state-dir", $exactState, "scan", "exact", "7331", "--type", "i32", "--region", $region)
        Assert-Condition ($scan.json.data.matches -ge 1) "exact scan reported no matches"
        $page = Invoke-CeJson -Arguments @("--process", $pidText, "--output", "json", "--state-dir", $exactState, "scan", "results", "--limit", "20")
        $hit = @($page.json.data.results | Where-Object { $_.address -eq $script:targetInfo.health })
        Assert-Condition ($hit.Count -eq 1) "paged results did not contain the health address"
    }

    Run-Test "next exact scan follows a changed value without losing its address" {
        Invoke-CeJson -Arguments @("--process", $pidText, "--output", "json", "write", $script:targetInfo.health, "8008", "--type", "i32") | Out-Null
        $next = Invoke-CeJson -Arguments @("--process", $pidText, "--output", "json", "--state-dir", $exactState, "scan", "next", "exact", "8008")
        Assert-Condition ($next.json.data.matches -ge 1) "next exact scan reported no matches"
        $page = Invoke-CeJson -Arguments @("--process", $pidText, "--output", "json", "--state-dir", $exactState, "scan", "results", "--limit", "20")
        $hit = @($page.json.data.results | Where-Object { $_.address -eq $script:targetInfo.health })
        Assert-Condition ($hit.Count -eq 1) "next scan lost the health address"
    }

    Run-Test "scan undo restores the previous generation" {
        $undo = Invoke-CeJson -Arguments @("--process", $pidText, "--output", "json", "--state-dir", $exactState, "scan", "undo")
        Assert-Condition ($undo.json.ok) "scan undo did not succeed"
        $page = Invoke-CeJson -Arguments @("--process", $pidText, "--output", "json", "--state-dir", $exactState, "scan", "results", "--limit", "20")
        $hit = @($page.json.data.results | Where-Object { $_.address -eq $script:targetInfo.health })
        Assert-Condition ($hit.Count -eq 1) "undo generation did not contain the original address"
    }

    Run-Test "unknown scan followed by changed retains the modified ammo address" {
        $first = Invoke-CeJson -Arguments @("--process", $pidText, "--output", "json", "--state-dir", $unknownState, "scan", "unknown", "--type", "i32")
        Assert-Condition ($first.json.data.matches -gt 0) "unknown scan created no candidates"
        Invoke-CeJson -Arguments @("--process", $pidText, "--output", "json", "write", $script:targetInfo.ammo, "77", "--type", "i32") | Out-Null
        $next = Invoke-CeJson -Arguments @("--process", $pidText, "--output", "json", "--state-dir", $unknownState, "scan", "next", "changed")
        Assert-Condition ($next.json.data.matches -ge 1) "changed scan created no results"
        $offset = 0
        $foundAmmo = $false
        do {
            $page = Invoke-CeJson -Arguments @("--process", $pidText, "--output", "json", "--state-dir", $unknownState, "scan", "results", "--offset", "$offset", "--limit", "1000")
            $hit = @($page.json.data.results | Where-Object { $_.address -eq $script:targetInfo.ammo })
            if ($hit.Count -eq 1) {
                $foundAmmo = $true
                break
            }
            $offset = $page.json.data.next_offset
        } while ($null -ne $offset)
        Assert-Condition $foundAmmo "changed scan did not retain the ammo address"
    }

    Run-Test "AOB scan finds the runtime-generated marker" {
        $arguments = @("--process", $pidText, "--output", "json", "--state-dir", $aobState, "scan", "aob", "--region", $region)
        $arguments += @($script:targetInfo.marker_hex -split " ")
        $scan = Invoke-CeJson -Arguments $arguments
        Assert-Condition ($scan.json.data.matches -ge 1) "AOB scan reported no matches"
        $page = Invoke-CeJson -Arguments @("--process", $pidText, "--output", "json", "--state-dir", $aobState, "scan", "results", "--limit", "20")
        $hit = @($page.json.data.results | Where-Object { $_.address -eq $script:targetInfo.marker })
        Assert-Condition ($hit.Count -eq 1) "AOB results did not contain the marker address"
    }

    Run-Test "UTF-8 string scan finds the dynamic target text" {
        $scan = Invoke-CeJson -Arguments @("--process", $pidText, "--output", "json", "--state-dir", $stringState, "scan", "string", $script:targetInfo.text_value, "--encoding", "utf8")
        Assert-Condition ($scan.json.data.matches -ge 1) "string scan reported no matches"
        $page = Invoke-CeJson -Arguments @("--process", $pidText, "--output", "json", "--state-dir", $stringState, "scan", "results", "--limit", "50")
        $hit = @($page.json.data.results | Where-Object { $_.address -eq $script:targetInfo.text })
        Assert-Condition ($hit.Count -eq 1) "string results did not contain the dynamic text address"
    }

    Run-Test "writable string scan persists its protection filter" {
        $scan = Invoke-CeJson -Arguments @("--process", $pidText, "--output", "json", "--state-dir", $writableStringState, "scan", "string", $script:targetInfo.text_value, "--encoding", "utf8", "--writable")
        Assert-Condition ($scan.json.data.matches -ge 1) "writable string scan reported no matches"
        $status = Invoke-CeJson -Arguments @("--process", $pidText, "--output", "json", "--state-dir", $writableStringState, "scan", "status")
        Assert-Condition ([bool]$status.json.data.writable) "scan status did not persist writable=true"
        Assert-Condition (-not [bool]$status.json.data.executable) "scan status unexpectedly enabled executable filtering"
        $page = Invoke-CeJson -Arguments @("--process", $pidText, "--output", "json", "--state-dir", $writableStringState, "scan", "results", "--limit", "50")
        $hit = @($page.json.data.results | Where-Object { $_.address -eq $script:targetInfo.text })
        Assert-Condition ($hit.Count -eq 1) "writable string results did not contain the dynamic text address"
    }

    Run-Test "executable unknown scan applies the module protection filter" {
        $scan = Invoke-CeJson -Arguments @("--process", $pidText, "--output", "json", "--state-dir", $executableUnknownState, "scan", "unknown", "--type", "u8", "--module", "ce-validation-target.exe", "--executable")
        Assert-Condition ($scan.json.data.matches -gt 0) "executable unknown scan reported no candidates"
        $status = Invoke-CeJson -Arguments @("--process", $pidText, "--output", "json", "--state-dir", $executableUnknownState, "scan", "status")
        Assert-Condition ([bool]$status.json.data.executable) "scan status did not persist executable=true"
    }

    Run-Test "watch emits finite valid JSONL snapshots with monotonic sequence" {
        $call = Invoke-Ce -Arguments @("--process", $pidText, "--output", "json", "watch", $script:targetInfo.counter, "--type", "i32", "--interval", "40", "--count", "4")
        Assert-Condition ($call.exit_code -eq 0) "watch returned a non-zero exit code"
        $lines = @($call.stdout -split "`r?`n" | Where-Object { $_.Trim().Length -gt 0 })
        Assert-Condition ($lines.Count -eq 4) "watch emitted $($lines.Count) snapshots instead of 4"
        $snapshots = @($lines | ForEach-Object { $_ | ConvertFrom-Json })
        for ($index = 0; $index -lt $snapshots.Count; $index++) {
            Assert-Condition ($snapshots[$index].data.sequence -eq ($index + 1)) "watch sequence was not monotonic"
        }
    }

    Run-Test "finite freeze completes and enforces the requested value" {
        $freeze = Invoke-CeJson -Arguments @("--process", $pidText, "--output", "json", "freeze", "start", $script:targetInfo.health, "9001", "--type", "i32", "--interval", "20", "--ticks", "5")
        Assert-Condition ($freeze.json.data[0].state -eq "completed") "freeze task did not complete"
        Assert-Condition ($freeze.json.data[0].successful_ticks -eq 5) "freeze task completed with the wrong tick count"
        $read = Invoke-CeJson -Arguments @("--process", $pidText, "--output", "json", "read", $script:targetInfo.health, "--type", "i32")
        Assert-Condition ($read.json.data.value -eq "9001") "freeze did not leave the requested value in memory"
    }

    Run-Test "dump disasm and asm produce structured output" {
        $dump = Invoke-CeJson -Arguments @("--process", $pidText, "--output", "json", "dump", $script:targetInfo.marker, "--count", "16")
        $disasm = Invoke-CeJson -Arguments @("--process", $pidText, "--output", "json", "disasm", $script:moduleBase, "--count", "3")
        $asm = Invoke-CeJson -Arguments @("--output", "json", "asm", "mov eax, 42", "push r8")
        Assert-Condition ($dump.json.data.Count -gt 0) "dump returned no rows"
        Assert-Condition ($disasm.json.data.Count -eq 3) "disasm returned an unexpected instruction count"
        Assert-Condition ($asm.json.data.instructions.Count -eq 2) "asm returned an unexpected instruction count"
    }

    Run-Test "transactional patch applies and restores the original marker bytes" {
        $original = $script:targetInfo.marker_hex
        $patch = Invoke-CeJson -Arguments @("--process", $pidText, "--output", "json", "--state-dir", $patchState, "patch", "write", $script:targetInfo.marker, "90", "90", "90", "90")
        $patchId = $patch.json.data[0].id
        Assert-Condition ($patch.json.data[0].state -eq "applied") "patch journal did not enter applied state"
        $patched = Invoke-CeJson -Arguments @("--process", $pidText, "--output", "json", "read", $script:targetInfo.marker, "--type", "bytes", "--count", "4")
        Assert-Condition ($patched.json.data.bytes -eq "90 90 90 90") "patched bytes were not visible"
        $restore = Invoke-CeJson -Arguments @("--process", $pidText, "--output", "json", "--state-dir", $patchState, "patch", "restore", $patchId)
        Assert-Condition ($restore.json.data[0].state -eq "restored") "patch journal did not enter restored state"
        $restored = Invoke-CeJson -Arguments @("--process", $pidText, "--output", "json", "read", $script:targetInfo.marker, "--type", "bytes", "--count", "16")
        Assert-Condition ($restored.json.data.bytes -eq $original) "restore did not reproduce the original marker bytes"
    }

    Run-Test "PowerShell completion contains nested command support" {
        $call = Invoke-Ce -Arguments @("completion", "powershell")
        Assert-Condition ($call.exit_code -eq 0) "completion generation failed"
        Assert-Condition ($call.stdout.Contains("Register-ArgumentCompleter")) "completion script is missing Register-ArgumentCompleter"
        Assert-Condition ($call.stdout.Contains("scan")) "completion script does not contain scan commands"
    }

    Run-Test "missing-target error uses non-zero status and JSON stderr envelope" {
        $call = Invoke-Ce -Arguments @("--output", "json", "read", "0x1000", "--type", "i32")
        Assert-Condition ($call.exit_code -ne 0) "missing-target command unexpectedly succeeded"
        $errorJson = $call.stderr | ConvertFrom-Json
        Assert-Condition (-not [bool]$errorJson.ok) "error envelope incorrectly reported success"
        Assert-Condition ($errorJson.command -eq "memory.read") "error envelope used the wrong command name"
    }

    Run-Test "scan reset removes active state cleanly" {
        $reset = Invoke-Ce -Arguments @("--process", $pidText, "--output", "json", "--state-dir", $unknownState, "scan", "reset")
        Assert-Condition ($reset.exit_code -eq 0) "scan reset failed"
        $status = Invoke-Ce -Arguments @("--process", $pidText, "--output", "json", "--state-dir", $unknownState, "scan", "status")
        Assert-Condition ($status.exit_code -ne 0) "scan status unexpectedly found active state after reset"
    }

    Run-Test "scan reset honors the JSON output contract" {
        $seed = Invoke-CeJson -Arguments @("--process", $pidText, "--output", "json", "--state-dir", $unknownState, "scan", "exact", "77", "--type", "i32", "--region", $region)
        Assert-Condition ($seed.json.data.matches -ge 1) "failed to seed state for reset contract test"
        $reset = Invoke-Ce -Arguments @("--process", $pidText, "--output", "json", "--state-dir", $unknownState, "scan", "reset")
        Assert-Condition ($reset.exit_code -eq 0) "scan reset failed"
        Assert-Condition (-not [string]::IsNullOrWhiteSpace($reset.stdout)) "scan reset produced empty stdout in JSON mode"
        $json = $reset.stdout | ConvertFrom-Json
        Assert-Condition ([bool]$json.ok) "scan reset JSON envelope did not report success"
        Assert-Condition ($json.command -eq "scan.reset") "scan reset JSON envelope used the wrong command name"
    }
} finally {
    if ($null -ne $script:targetProcess) {
        New-Item -ItemType File -Path $stopPath -Force | Out-Null
        if (-not $script:targetProcess.WaitForExit(5000)) {
            Stop-Process -Id $script:targetProcess.Id -Force
            $script:targetProcess.WaitForExit()
        }
        $script:targetProcess.Dispose()
    }

    $commands | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $commandLogPath -Encoding utf8
    $passed = @($results | Where-Object { $_.status -eq "PASS" }).Count
    $failed = @($results | Where-Object { $_.status -eq "FAIL" }).Count
    [pscustomobject]@{
        generated_at = (Get-Date).ToString("o")
        ce_path = $ce
        target_path = $targetExecutable
        run_directory = $runDirectory
        target = $script:targetInfo
        total = $results.Count
        passed = $passed
        failed = $failed
        tests = $results
    } | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $resultPath -Encoding utf8

    Write-Host "RESULT_FILE=$resultPath"
    Write-Host "COMMAND_LOG=$commandLogPath"
    Write-Host "SUMMARY total=$($results.Count) passed=$passed failed=$failed"
}

if (@($results | Where-Object { $_.status -eq "FAIL" }).Count -gt 0) {
    exit 1
}
