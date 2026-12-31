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

function Get-ClientCpuMilliseconds($Spans, $Workers) {
    if ($Spans.Count -ne $Workers) { throw 'Missing client thread measurements' }
    $threads = @{}
    $ticks = 0.0
    foreach ($span in $Spans) {
        if ($span.pid -le 0 -or $span.tid -le 0 -or $span.start_qpc -le 0 -or $span.end_qpc -lt $span.start_qpc -or
            $null -eq $span.user_100ns -or $null -eq $span.kernel_100ns -or $span.user_100ns -lt 0 -or $span.kernel_100ns -lt 0) {
            throw 'Invalid thread interval'
        }
        $threads.Add($span.tid, $span.pid)
        $ticks += $span.user_100ns + $span.kernel_100ns
    }
    $ticks / 10000.0
}

function Add-NamespacePhase($Table, $Label, $Index, $Timing, $Workers, $Count) {
    if ($Timing.operations -ne $Count -or $Timing.workers -ne $Workers) { throw "Unexpected operation count for $Label" }
    Add-Observation $Table $Label $Index $Timing.iops
    Add-Observation $Table "$Label p99 (us)" $Index $Timing.p99_us
    Add-Observation $Table "$Label client CPU (ms)" $Index (Get-ClientCpuMilliseconds $Timing.clients $Workers)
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
$fixture = Get-Content -Raw -LiteralPath (Join-Path $runs[0].FullName 'io-features.json') | ConvertFrom-Json
if ($fixture.session -cne $done.session -or $fixture.case -cne $Case -or $fixture.features -cnotcontains 'has_journal') {
    throw 'Missing file I/O journal evidence'
}
$journal = if ($fixture.features -ccontains 'fast_commit') { 'fast' } else { 'full' }
if ($env:EXT4_BENCHMARK_JOURNAL -and $env:EXT4_BENCHMARK_JOURNAL -cne $journal) {
    throw 'Measured journal differs from requested configuration'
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
        $tool = @($samples | Where-Object { $_.cargo })
        if ($tool.Count -ne 1 -or $tool[0].jobs -ne 8 -or $tool[0].qpc_hz -le 0) { throw 'Missing development environment' }
        if ($location -eq 'ext4win') { $cargoVersion = $tool[0].cargo }
        if ($tool[0].cargo -cne $cargoVersion) { throw 'Development tools differ' }
        $series = @($samples | Where-Object { $null -ne $_.repetition })
        if ($series.Count -ne 75) { throw "Incomplete $location namespace or build results" }
        foreach ($sample in $series) {
            $i = $sample.repetition
            if ($sample.build) {
                foreach ($phase in 'clean','unchanged','incremental') {
                    $expected = @{clean=8;unchanged=0;incremental=1}
                    if ($sample.build.$phase.crates -ne 8 -or $sample.build.$phase.rebuilt -ne $expected[$phase]) {
                        throw "Unexpected development build receipt for $phase"
                    }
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
                $count = if ($phase -eq 'enumerate') { [Math]::Max($sample.workers, $sample.directories) } else { $sample.files }
                Add-NamespacePhase $table "$profile $phase" $i $n.$phase $sample.workers $count
            }
            foreach ($part in 'open','write','close') {
                Add-Observation $table "$profile create $part p99 (us)" $i $n.create.$part.p99_us
            }
            foreach ($pass in 'first','repeat') {
                foreach ($phase in 'open','writable','attributes','missing') {
                    Add-NamespacePhase $table "$profile $pass $phase" $i $n.$pass.$phase $sample.workers $sample.files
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
            if ($sample.qpc_hz -le 0) { throw 'Missing performance counter frequency' }
            foreach ($client in $sample.clients) {
                if ($client.operations.end_qpc -gt $client.flush.start_qpc -or $client.operations.tid -ne $client.flush.tid -or
                    $client.operations.pid -ne $client.flush.pid) { throw 'Mismatched transfer and flush intervals' }
            }
            foreach ($stage in 'operations','flush') {
                $spans = @($sample.clients | ForEach-Object { $_.$stage })
                Add-Observation $table "$profile $stage client CPU (ms)" $m.repetition (Get-ClientCpuMilliseconds $spans $p.workers)
            }
            foreach ($field in 'iops','p50_us','p99_us','read_p99_us','write_p99_us','sync_p99_us','flush_ms','durability_ms') {
                if (($field -eq 'read_p99_us' -and $p.workload -eq 'Write') -or
                    ($field -eq 'write_p99_us' -and $p.workload -eq 'Read')) { continue }
                Add-Observation $table "$profile $field" $m.repetition $m.$field
            }
        }
    }
}

"### File I/O $Case ($journal journal)"
""
if ($Case -ceq 'development') {
    "Workers / directories / shared prefix. Operations per second unless units are shown."
} elseif ($Case -ceq 'layout') {
    "Physical layout / bytes. Single worker, unbuffered reads. Bandwidth in MiB/s."
} else {
    "Workers / handles / workload. Timings include open and close for reopened handles."
}
if ($Case -cne 'layout') {
    "Client CPU sums user and kernel charges to issuing threads. Background workers are excluded. Short samples can round to zero."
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
