param(
    [Parameter(Mandatory)]
    [string] $Sessions,

    [Parameter(Mandatory)]
    [string] $Case
)

$ErrorActionPreference = 'Stop'

function Get-Median([object[]] $Values) {
    $ordered = @($Values | Sort-Object)
    $ordered[[Math]::Floor($ordered.Count / 2)]
}

# The benchmark job runs one case on a fresh checkout, so exactly one session owns the report.
$name = if ($Case -ceq 'development') { 'development-io.jsonl' } else { 'random-io.json' }
$reports = @(Get-ChildItem -LiteralPath $Sessions -Directory |
    ForEach-Object { Join-Path $_.FullName $name } |
    Where-Object { Test-Path -LiteralPath $_ -PathType Leaf })
if ($reports.Count -ne 1) {
    throw "Expected one $name report, found $($reports.Count)"
}

"### File I/O through ext4win: $Case"
""
if ($Case -ceq 'development') {
    $medians = @(Get-Content -LiteralPath $reports[0] -Encoding UTF8 |
        ForEach-Object { $_ | ConvertFrom-Json } |
        Where-Object { $_.statistic -ceq 'median' })
    $namespaces = @($medians | Where-Object { $_.namespace })
    $builds = @($medians | Where-Object { $_.build })
    if ($namespaces.Count -ne 12 -or $builds.Count -ne 1) {
        throw 'The development workload did not complete every profile'
    }
    "Median operations per second of five runs over $($namespaces[0].files) files."
    ""
    $phases = 'create', 'overwrite', 'extend', 'flush', 'append', 'replace', 'enumerate', 'delete'
    "| Workers | Directories | Shared prefix | open | $($phases -join ' | ') |"
    "| ---: | ---: | --- | ---: |$(' ---: |' * $phases.Count)"
    foreach ($row in $namespaces) {
        $values = @($row.namespace.first.open.iops) + @($phases | ForEach-Object { $row.namespace.$_.iops })
        "| $($row.workers) | $($row.directories) | $($row.shared_prefix) | $(($values | ForEach-Object { '{0:F0}' -f $_ }) -join ' | ') |"
    }
    ""
    "| Eight-crate build | Median (ms) |"
    "| --- | ---: |"
    foreach ($phase in 'clean', 'unchanged', 'incremental') {
        '| {0} | {1:F0} |' -f $phase, $builds[0].build.$phase.elapsed_ms
    }
    return
}

$report = Get-Content -Raw -LiteralPath $reports[0] -Encoding UTF8 | ConvertFrom-Json
$profiles = @($report.measurements | Group-Object {
    '{0}|{1}|{2}' -f $_.profile.workers, $_.profile.handles, $_.profile.workload
})
if ($profiles.Count -ne 18 -or @($profiles | Where-Object Count -ne 5).Count -ne 0) {
    throw "Incomplete random I/O report: $(@($report.measurements).Count) of 90 repetitions"
}
"Medians of five runs, $($report.transfer_bytes)-byte transfers, $($report.operations_per_worker) operations per worker."
""
"| Workers | Handles | Workload | IOPS | p50 (us) | p95 (us) | p99 (us) | Flush (ms) |"
"| ---: | --- | --- | ---: | ---: | ---: | ---: | ---: |"
foreach ($group in $profiles) {
    $selected = $group.Group[0].profile
    '| {0} | {1} | {2} | {3:F0} | {4:F1} | {5:F1} | {6:F1} | {7:F1} |' -f
        $selected.workers, $selected.handles, $selected.workload,
        (Get-Median $group.Group.iops), (Get-Median $group.Group.p50_us),
        (Get-Median $group.Group.p95_us), (Get-Median $group.Group.p99_us),
        (Get-Median $group.Group.flush_ms)
}
