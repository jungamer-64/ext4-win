param(
    [Parameter(Mandatory)]
    [string] $Sessions,

    [Parameter(Mandatory)]
    [string] $Project,

    [Parameter(Mandatory)]
    [string] $Revision
)

$ErrorActionPreference = 'Stop'

$reports = @(Get-ChildItem -Path (Join-Path $Sessions '*/build-timing.json') -File)
if ($reports.Count -ne 1) { throw "Expected one build report, found $($reports.Count)" }
$timing = Get-Content -Raw -LiteralPath $reports[0].FullName -Encoding UTF8 | ConvertFrom-Json
if ($timing.session_id -cne $reports[0].Directory.Name -or $timing.project -cne $Project -or
    $timing.driver_verifier -cne 'inactive') {
    throw 'The report does not describe this project without Driver Verifier'
}

$labels = [ordered]@{
    ntfs = 'NTFS'; ext4win = 'ext4win'; ntfs_vhdx = 'NTFS VHDX'; wsl_share = 'WSL share'; inside_wsl = 'Inside WSL'
}
# Only the Windows driver cannot be built inside WSL.
$expected = if ($Project -ceq 'ext4win') {
    [ordered]@{ 'driver' = 4; 'xtask-linux' = 5 }
} else {
    [ordered]@{ $Project = 5 }
}
if (Compare-Object @($expected.Keys) @($timing.products.PSObject.Properties.Name)) {
    throw 'The report does not cover the products of this project'
}

if ($timing.native_order -cnotin 'driver-first','controls-first' -or
    !$timing.artifact_id -or !$timing.sources.driver_source_sha256 -or !$timing.sources.snapshot_sha256 -or
    !$timing.sources.upstream.commit) { throw 'Missing build identities or measurement order' }
"### Development builds of ${Project}: $Revision"
""
"Workload $($timing.sources.upstream.repository) at $($timing.sources.upstream.commit). Native order $($timing.native_order). Driver Verifier is off. Windows runs keep host tools on NTFS. Builds inside WSL use the Linux compiler."
foreach ($product in $expected.Keys) {
    $runs = $timing.products.$product
    $names = @($labels.Keys | Select-Object -First $expected[$product])
    if (Compare-Object $names @($runs.PSObject.Properties.Name)) { throw "Missing $product location" }
    ""
    "#### $product"
    ""
    "| Build | $(@($names | ForEach-Object { "$($labels[$_]) (s)" }) -join ' | ') | $(@($names | Select-Object -Skip 1 | ForEach-Object { "$($labels[$_]) / NTFS" }) -join ' | ') | ext4win / NTFS VHDX | Rebuilt units |"
    "| --- |$(' ---: |' * (2 * $names.Count + 1))"
    foreach ($phase in 'clean', 'unchanged') {
        $samples = @($names | ForEach-Object { $runs.$_.$phase })
        if ($samples.Count -ne $names.Count) { throw "Missing $product $phase timing" }
        foreach ($sample in $samples) {
            if ($sample.elapsed_ms -le 0 -or $sample.image_rebuilt -ne ($phase -ceq 'clean')) {
                throw "Invalid $product $phase timing or rebuild evidence"
            }
        }
        if ($runs.ntfs.$phase.rebuilt_units -ne $runs.ext4win.$phase.rebuilt_units -or
            $runs.ntfs_vhdx.$phase.rebuilt_units -ne $runs.ext4win.$phase.rebuilt_units) {
            throw "Windows build units differ for $product $phase"
        }
        $times = @($samples | ForEach-Object { '{0:F2}' -f ($_.elapsed_ms / 1000) })
        $ratios = @($samples | Select-Object -Skip 1 | ForEach-Object { '{0:F2}x' -f ($_.elapsed_ms / $samples[0].elapsed_ms) })
        $ratios += '{0:F2}x' -f ($runs.ext4win.$phase.elapsed_ms / $runs.ntfs_vhdx.$phase.elapsed_ms)
        "| $phase | $((@($times) + $ratios) -join ' | ') | $(@($samples.rebuilt_units) -join ' / ') |"
    }
}
