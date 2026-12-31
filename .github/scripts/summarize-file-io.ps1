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

function Add-Observation([hashtable] $Table, [string] $Key, $Index, $Value) {
    if ($null -eq $Index -or $Index -notin 0..4 -or $null -eq $Value -or $Value -is [string] -or
        $Value -lt 0 -or [double]::IsNaN($Value) -or [double]::IsInfinity($Value)) {
        throw "Invalid $Key measurement"
    }
    if (!$Table.ContainsKey($Key)) { $Table.Add($Key, @{}) }
    $Table[$Key].Add([int]$Index, [double]$Value)
}

$locations = 'ext4win', 'ntfs', 'ntfs-vhdx'
$runs = @(Get-ChildItem -LiteralPath $Sessions -Directory | Where-Object {
    Test-Path -LiteralPath (Join-Path $_.FullName 'io-ext4win.jsonl') -PathType Leaf
})
if ($runs.Count -ne 1) { throw "Expected one measured session, found $($runs.Count)" }
$done = Get-Content -Raw -LiteralPath (Join-Path $runs[0].FullName 'io-complete.json') | ConvertFrom-Json
if ($done.session -cne $runs[0].Name -or $done.case -cne $Case -or !$done.artifact_id) {
    throw 'Missing completion or unexpected workload'
}
$rows = @{}
foreach ($location in $locations) {
    $path = Join-Path $runs[0].FullName "io-$location.jsonl"
    $samples = @(Get-Content -LiteralPath $path -Encoding utf8 | ForEach-Object { $_ | ConvertFrom-Json })
    if (!$samples.Count -or @($samples | Where-Object artifact_id -CNE $done.artifact_id).Count) {
        throw "Unbound $location measurements"
    }
    $table = @{}
    $rows.Add($location, $table)
    if ($Case -ceq 'development') {
        $series = @($samples | Where-Object { $null -ne $_.repetition })
        if ($series.Count -ne 75) { throw "Incomplete $location namespace or build results" }
        foreach ($sample in $series) {
            $i = $sample.repetition
            if ($sample.build) {
                foreach ($phase in 'clean','unchanged','incremental') {
                    Add-Observation $table "build $phase (ms)" $i $sample.build.$phase.elapsed_ms
                }
                continue
            }
            if ($sample.files -ne 256 -or $sample.workers -notin 1,8,32 -or $sample.directories -notin 1,8,32 -or
                ($sample.directories -eq 32 -and $sample.workers -ne 32) -or $sample.shared_prefix -isnot [bool]) {
                throw "Unexpected $location namespace population"
            }
            $profile = "$($sample.workers) / $($sample.directories) / $($sample.shared_prefix)"
            $n = $sample.namespace
            foreach ($phase in 'create','overwrite','extend','flush','append','replace','enumerate','delete') {
                Add-Observation $table "$profile $phase" $i $n.$phase.iops
                Add-Observation $table "$profile $phase p99 (us)" $i $n.$phase.p99_us
            }
            foreach ($part in 'open','write','close') {
                Add-Observation $table "$profile create $part p99 (us)" $i $n.create.$part.p99_us
            }
            foreach ($pass in 'first','repeat') {
                foreach ($phase in 'open','writable','attributes','missing') {
                    Add-Observation $table "$profile $pass $phase" $i $n.$pass.$phase.iops
                    Add-Observation $table "$profile $pass $phase p99 (us)" $i $n.$pass.$phase.p99_us
                }
                foreach ($mode in 'open','writable') {
                    foreach ($part in 'acquire','close') {
                        Add-Observation $table "$profile $pass $mode $part p99 (us)" $i $n.$pass.$mode.$part.p99_us
                    }
                }
            }
        }
    } elseif ($Case -ceq 'layout') {
        if ($samples.Count -ne 20) { throw "Incomplete $location layout" }
        foreach ($sample in $samples) {
            if ($sample.transfer_bytes -notin 4096,65536 -or $sample.operations -ne 1024 -or
                !(($sample.layout -ceq 'contiguous' -and $sample.runs -eq 1) -or
                ($sample.layout -ceq 'dispersed' -and $sample.runs -ge 32))) {
                throw "Unverified $location physical layout"
            }
            foreach ($field in 'mib_s','p99_us') {
                Add-Observation $table "$($sample.layout) / $($sample.transfer_bytes) $field" $sample.repetition $sample.$field
            }
        }
    } else {
        if ($samples.Count -ne 90) { throw "Incomplete $location trace" }
        foreach ($sample in $samples) {
            $m = $sample.measurement
            $p = $m.profile
            $dataset = @{ Single = 'single'; Overlap = 'overlap'; Files1024 = 'files-1024'; Files8192 = 'files-8192'; Fragmented = 'fragmented' }
            $files = @{ Single = 1; Overlap = 1; Files1024 = 1024; Files8192 = 8192; Fragmented = 64 }
            if ($sample.transfer_bytes -ne 4096 -or $sample.operations_per_worker -ne 4096 -or
                $p.files -ne $files[$p.dataset] -or "$($dataset[$p.dataset])-$($p.mode)" -ne $Case -or
                $p.workers -notin 1,8,32 -or $p.handles -cnotin 'Retained','Reopened' -or $p.workload -cnotin 'Read','Write','Mixed') {
                throw "Unexpected $location trace profile"
            }
            $profile = "$($p.workers) / $($p.handles) / $($p.workload)"
            foreach ($field in 'iops','p50_us','p99_us','read_p99_us','write_p99_us','sync_p99_us','flush_ms','durability_ms') {
                if (($field -eq 'read_p99_us' -and $p.workload -eq 'Write') -or
                    ($field -eq 'write_p99_us' -and $p.workload -eq 'Read')) { continue }
                Add-Observation $table "$profile $field" $m.repetition $m.$field
            }
        }
    }
}

"### File I/O $Case"
""
if ($Case -ceq 'development') {
    "Workers / directories / shared prefix. Operations per second unless units are shown."
} elseif ($Case -ceq 'layout') {
    "Physical layout / bytes. Single worker, unbuffered reads. Bandwidth in MiB/s."
} else {
    "Workers / handles / workload. Timings include open and close for reopened handles."
}
"Five-run medians. Ratios show paired median [min, max]. Values at or below 1 favor ext4win. Zero timer samples have no ratio."
""
"| Profile and metric | ext4win | NTFS | NTFS VHDX | vs host | vs VHDX |"
"| --- | ---: | ---: | ---: | ---: | ---: |"
foreach ($key in ($rows.ext4win.Keys | Sort-Object)) {
    $values = @(foreach ($location in $locations) {
        $series = $rows[$location][$key]
        if ($series.Count -ne 5 -or $rows[$location].Count -ne $rows.ext4win.Count) {
            throw "Inconsistent measurement for $key on $location"
        }
        Get-Median @($series.Values)
    })
    $time = $key -match '(_us|_ms|\(us\)|\(ms\))$'
    $ratios = @(foreach ($location in $locations[1..2]) {
        $pairs = @(foreach ($i in 0..4) {
            $native = $rows[$location][$key][$i]
            $driver = $rows.ext4win[$key][$i]
            if (!$native -or !$driver) { continue }
            if ($time) { $driver / $native } else { $native / $driver }
        })
        if ($pairs.Count -ne 5) { 'n/a'; continue }
        $range = $pairs | Measure-Object -Minimum -Maximum
        '{0:F3} [{1:F3}, {2:F3}]' -f (Get-Median $pairs), $range.Minimum, $range.Maximum
    })
    '| {0} | {1:F2} | {2:F2} | {3:F2} | {4} | {5} |' -f $key,$values[0],$values[1],$values[2],$ratios[0],$ratios[1]
}
