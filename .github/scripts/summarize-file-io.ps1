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

# Each file belongs to one completed session. The three clocks run on the same host.
$locations = 'ext4win', 'ntfs', 'ntfs-vhdx'
$runs = @(Get-ChildItem -LiteralPath $Sessions -Directory | Where-Object {
    Test-Path -LiteralPath (Join-Path $_.FullName 'io-ext4win.jsonl') -PathType Leaf
})
if ($runs.Count -ne 1) { throw "Expected one measured session, found $($runs.Count)" }
$artifact = $null
$rows = @{}
foreach ($location in $locations) {
    $path = Join-Path $runs[0].FullName "io-$location.jsonl"
    $samples = @(Get-Content -LiteralPath $path -Encoding utf8 | ForEach-Object { $_ | ConvertFrom-Json })
    $ids = @($samples.artifact_id | Sort-Object -Unique)
    if ($ids.Count -ne 1 -or !$ids[0] -or ($artifact -and $ids[0] -cne $artifact)) {
        throw "Unbound $location measurements"
    }
    $artifact = $ids[0]
    $rows[$location] = @{}
    if ($Case -ceq 'development') {
        $medians = @($samples | Where-Object statistic -CEQ 'median')
        if ($medians.Count -ne 15) { throw "Incomplete $location namespace or build results" }
        foreach ($sample in $medians) {
            if ($sample.runs -ne 5) { throw "Incomplete $location repeats" }
            if ($sample.build) {
                foreach ($phase in 'clean', 'unchanged', 'incremental') {
                    $rows[$location].Add("build $phase (ms)", $sample.build.$phase.elapsed_ms)
                }
                continue
            }
            $profile = "$($sample.workers) / $($sample.directories) / $($sample.shared_prefix)"
            $n = $sample.namespace
            foreach ($phase in 'create','overwrite','extend','flush','append','replace','enumerate','delete') {
                $rows[$location].Add("$profile $phase", $n.$phase.iops)
                $rows[$location].Add("$profile $phase p99 (us)", $n.$phase.p99_us)
            }
            foreach ($phase in 'open','writable','attributes','missing') {
                $rows[$location].Add("$profile $phase", $n.first.$phase.iops)
            }
            foreach ($phase in 'acquire','close') {
                $rows[$location].Add("$profile open $phase (us)", $n.first.open.$phase.p50_us)
            }
        }
    } else {
        $profiles = @($samples.measurement | Group-Object {
            "$($_.profile.workers) / $($_.profile.handles) / $($_.profile.workload)"
        })
        if ($profiles.Count -ne 18) { throw "Incomplete $location trace" }
        foreach ($g in $profiles) {
            if (($g.Group.repetition | Sort-Object) -join ',' -cne '0,1,2,3,4') {
                throw "Missing or duplicate $location repetitions"
            }
            foreach ($field in 'iops','p50_us','p99_us','read_p99_us','write_p99_us','sync_p99_us','flush_ms','durability_ms') {
                $values = @($g.Group.$field | Where-Object { $null -ne $_ })
                if ($values.Count -eq 0 -and $field -in 'read_p99_us','write_p99_us') { continue }
                if ($values.Count -ne 5) { throw "Incomplete $field timings" }
                $rows[$location].Add("$($g.Name) $field",(Get-Median $values))
            }
        }
    }
}

"### File I/O $Case"
""
if ($Case -ceq 'development') {
    "Workers / directories / shared prefix. Operations per second unless units are shown."
} else {
    "Workers / handles / workload. Timings include open and close for reopened handles."
}
"Five-run medians. Ratios at or below 1 favor ext4win. A zero timer sample has no ratio."
""
"| Profile and metric | ext4win | NTFS | NTFS VHDX | vs host | vs VHDX |"
"| --- | ---: | ---: | ---: | ---: | ---: |"
foreach ($key in ($rows.ext4win.Keys | Sort-Object)) {
    $values = @(foreach ($location in $locations) {
        $value = $rows[$location][$key]
        if ($null -eq $value -or $value -lt 0 -or $rows[$location].Count -ne $rows.ext4win.Count) {
            throw "Inconsistent measurement for $key on $location"
        }
        $value
    })
    $time = $key -match '(_us|_ms|\(us\)|\(ms\))$'
    $ratios = @(foreach ($baseline in $values[1..2]) {
        if (!$baseline -or !$values[0]) { 'n/a' }
        elseif ($time) { '{0:F3}' -f ($values[0] / $baseline) }
        else { '{0:F3}' -f ($baseline / $values[0]) }
    })
    '| {0} | {1:F2} | {2:F2} | {3:F2} | {4} | {5} |' -f $key,$values[0],$values[1],$values[2],$ratios[0],$ratios[1]
}
