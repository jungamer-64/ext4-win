param(
    [Parameter(Mandatory)]
    [string] $Report,

    [Parameter(Mandatory)]
    [string] $Session,

    [Parameter(Mandatory)]
    [string] $Revision
)

$ErrorActionPreference = 'Stop'

$timing = Get-Content -Raw -LiteralPath $Report -Encoding UTF8 | ConvertFrom-Json
if ($timing.session_id -cne $Session -or $timing.driver_verifier -cne 'inactive') {
    throw 'The report does not describe this session without Driver Verifier'
}

function Write-Comparison([string] $Title, [object] $Product, [Collections.IDictionary] $Runs) {
    $names = @($Runs.Keys)
    ""
    "#### $Title"
    ""
    "| Build | $($names -join ' (ms) | ') (ms) | $(@($names | Select-Object -Skip 1 | ForEach-Object { "$_ / $($names[0])" }) -join ' | ') | Rebuilt units |"
    "| --- |$(' ---: |' * (2 * $names.Count))"
    foreach ($phase in 'clean', 'unchanged') {
        $samples = @($names | ForEach-Object { $Product.($Runs[$_]).$phase })
        if ($samples.Count -ne $names.Count) { throw "Missing $Title $phase timing" }
        foreach ($sample in $samples) {
            if ($sample.elapsed_ms -le 0 -or $sample.image_rebuilt -ne ($phase -ceq 'clean')) {
                throw "Invalid $Title $phase timing or rebuild evidence"
            }
        }
        $times = @($samples | ForEach-Object { '{0:F0}' -f $_.elapsed_ms })
        $ratios = @($samples | Select-Object -Skip 1 | ForEach-Object { '{0:F2}x' -f ($_.elapsed_ms / $samples[0].elapsed_ms) })
        "| $phase | $((@($times) + $ratios) -join ' | ') | $(@($samples.rebuilt_units) -join ' / ') |"
    }
}

"### Development builds on NTFS and ext4: $Revision"
""
"Driver Verifier is off. Each run uses the same Cargo release and sources without incremental compilation. Windows runs keep host tools on NTFS."
Write-Comparison 'Driver, built by Windows tools' $timing.driver ([ordered]@{
    'NTFS' = 'ntfs'; 'ext4win' = 'ext4'; 'WSL share' = 'wsl'
})
Write-Comparison 'Linux xtask, built by Windows tools or inside WSL' $timing.portable ([ordered]@{
    'NTFS' = 'ntfs'; 'ext4win' = 'ext4'; 'WSL share' = 'wsl'; 'Inside WSL' = 'direct'
})
