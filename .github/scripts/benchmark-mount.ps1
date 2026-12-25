param(
    [string] $Baseline,
    [switch] $Cleanup
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true

$repository = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../..')).Path
$baselineRepository = Join-Path $env:RUNNER_TEMP 'ext4win-mount-baseline'
$fixtures = Join-Path $env:RUNNER_TEMP 'ext4win-mount-fixtures'
$evidence = Join-Path $repository 'target/mount-benchmark-evidence'

function Save-MountEvidence([string] $Checkout, [string] $Variant) {
    $destination = Join-Path $evidence $Variant
    New-Item -ItemType Directory -Force -Path $destination | Out-Null
    git -C $Checkout rev-parse HEAD | Set-Content -LiteralPath (Join-Path $destination 'commit.txt') -Encoding utf8NoBOM
    $traceDirectory = Join-Path $Checkout 'target/live-driver-trace'
    if (Test-Path -LiteralPath $traceDirectory -PathType Container) {
        Get-ChildItem -LiteralPath $traceDirectory -Filter '*.etl' -File |
            Copy-Item -Destination $destination
    }
    $sessions = Join-Path $Checkout 'target/live-vhdx-sessions'
    if (Test-Path -LiteralPath $sessions -PathType Container) {
        foreach ($session in Get-ChildItem -LiteralPath $sessions -Directory) {
            $report = Join-Path $session.FullName 'mount-timing.json'
            if (Test-Path -LiteralPath $report -PathType Leaf) {
                Copy-Item -LiteralPath $report -Destination (Join-Path $destination "$($session.Name)-mount-timing.json")
            }
        }
    }
}

function Invoke-MountBenchmark([string] $Checkout, [string] $Variant) {
    Push-Location -LiteralPath $Checkout
    try {
        cargo xtask benchmark-mount $fixtures
    } finally {
        Pop-Location
        Save-MountEvidence $Checkout $Variant
    }
}

if ($Cleanup) {
    $failures = [Collections.Generic.List[string]]::new()
    foreach ($variant in @('baseline', 'candidate')) {
        $checkout = if ($variant -eq 'baseline') { $baselineRepository } else { $repository }
        $sessions = Join-Path $checkout 'target/live-vhdx-sessions'
        if (-not (Test-Path -LiteralPath $sessions -PathType Container)) {
            continue
        }
        Push-Location -LiteralPath $checkout
        try {
            foreach ($session in Get-ChildItem -LiteralPath $sessions -Directory) {
                try {
                    cargo xtask cleanup-live-vhdx-session $session.Name
                } catch {
                    $failures.Add("$variant $($session.Name) $($_.Exception.Message)")
                }
            }
        } finally {
            Pop-Location
            Save-MountEvidence $checkout $variant
        }
    }
    if ($failures.Count -ne 0) {
        throw ($failures -join [Environment]::NewLine)
    }
    exit
}

if ($Baseline) {
    if ($Baseline -cnotmatch '^[0-9a-f]{40}$') {
        throw 'The baseline must be a full lowercase Git commit SHA'
    }
    $origin = git -C $repository remote get-url origin
    git init $baselineRepository
    git -C $baselineRepository fetch --no-tags --depth=1 $origin $Baseline
    git -C $baselineRepository checkout --detach FETCH_HEAD
    if ((git -C $baselineRepository rev-parse HEAD) -cne $Baseline) {
        throw 'The checkout does not match the requested baseline'
    }
    Invoke-MountBenchmark $baselineRepository 'baseline'
    foreach ($file in Get-ChildItem -LiteralPath (Join-Path $evidence 'baseline') -Filter '*-mount-timing.json' -File) {
        if ((Get-Content -LiteralPath $file.FullName -Raw | ConvertFrom-Json).driver_verifier -cne 'inactive') {
            throw 'The baseline measures under Driver Verifier and cannot be compared'
        }
    }
}

Invoke-MountBenchmark $repository 'candidate'

if ($Baseline) {
    $results = @{}
    foreach ($variant in @('baseline', 'candidate')) {
        $caseResults = @{}
        $destination = Join-Path $evidence $variant
        foreach ($file in Get-ChildItem -LiteralPath $destination -Filter '*-mount-timing.json' -File) {
            $report = Get-Content -LiteralPath $file.FullName -Raw | ConvertFrom-Json
            foreach ($case in $report.summaries) {
                if ($case.valid_samples -ne 30 -or $case.rejected_samples -ne 0 -or
                    $report.fixture_sha256 -cnotmatch '^[0-9A-F]{64}$' -or
                    $report.qpc_ticks_per_second -le 0 -or -not $report.artifact_id) {
                    throw "Incomplete evidence for $variant $($case.workload)"
                }
                $caseResults.Add($case.workload, [ordered]@{
                    artifact_id = $report.artifact_id
                    fixture_sha256 = $report.fixture_sha256
                    kernel_us_p50_p95 = @($case.kernel_ticks_p50_p95 | ForEach-Object { $_ * 1e6 / $report.qpc_ticks_per_second })
                    open_us_p50_p95 = @($case.open_ticks_p50_p95 | ForEach-Object { $_ * 1e6 / $report.qpc_ticks_per_second })
                })
            }
        }
        $results[$variant] = $caseResults
    }
    $comparison = foreach ($workload in @('initial_clean', 'retained_handle_remount', 'initial_recovery')) {
        $before = $results.baseline[$workload]
        $after = $results.candidate[$workload]
        if (-not $before -or -not $after -or $before.fixture_sha256 -cne $after.fixture_sha256) {
            throw "Baseline and candidate did not use the same fixture for $workload"
        }
        [ordered]@{ workload = $workload; baseline = $before; candidate = $after }
    }
    $json = ConvertTo-Json -InputObject @($comparison) -Depth 7 -Compress
    $json | Set-Content -LiteralPath (Join-Path $evidence 'comparison.json') -Encoding utf8NoBOM
    Write-Output "Mount latency comparison (microseconds): $json"
}
