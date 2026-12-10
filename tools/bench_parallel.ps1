param(
    [int]$Instances = 8,
    [int]$Nodes = 3000,
    [int]$Lookups = 50,
    [int]$Sends = 10,
    [int]$WarmupMs = 10000
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$exe = Join-Path $root 'build\bench_ironwood_scale.exe'
if (-not (Test-Path $exe)) {
    throw "benchmark not built: $exe"
}
$outDir = Join-Path $env:TEMP 'jnet-parallel'
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
Get-ChildItem $outDir -File -ErrorAction SilentlyContinue | Remove-Item -Force

$start = Get-Date
$procs = @()
for ($i = 0; $i -lt $Instances; $i++) {
    $out = Join-Path $outDir "out-$i.txt"
    $err = Join-Path $outDir "err-$i.txt"
    $p = Start-Process -FilePath $exe `
        -ArgumentList @($Nodes, [int]($Nodes/10), $Lookups, $Sends, $WarmupMs) `
        -RedirectStandardOutput $out -RedirectStandardError $err -PassThru
    $procs += [pscustomobject]@{ Proc = $p; Out = $out; Err = $err }
}

Start-Sleep -Seconds 3
$sampleCpu = 0.0
$sampleMem = 0L
foreach ($item in $procs) {
    $p = Get-Process -Id $item.Proc.Id -ErrorAction SilentlyContinue
    if ($p) {
        $sampleCpu += $p.CPU
        $sampleMem += $p.WorkingSet64
    }
}

foreach ($item in $procs) {
    $item.Proc.WaitForExit()
}
$wall = (Get-Date) - $start
$failed = 0
$lookupTotal = 0
$sendTotal = 0
$packetsTotal = 0L
foreach ($item in $procs) {
    $text = Get-Content $item.Out -Raw
    if ($text -match 'lookups=(\d+)/(\d+) sends=(\d+)/(\d+)') {
        $lookupTotal += [int]$Matches[1]
        $sendTotal += [int]$Matches[3]
        if ([int]$Matches[1] -ne [int]$Matches[2] -or
            [int]$Matches[3] -ne [int]$Matches[4]) {
            $failed++
        }
    } else {
        $failed++
    }
    if ($text -match 'enq=(\d+)') {
        $packetsTotal += [long]$Matches[1]
    }
}

Write-Output ("instances={0} nodes_each={1} aggregate_nodes={2}" -f $Instances, $Nodes, ($Instances * $Nodes))
Write-Output ("wall={0:n1}s sample_cpu={1:n1}s sample_mem={2:n0}MB" -f $wall.TotalSeconds, $sampleCpu, ($sampleMem / 1MB))
Write-Output ("lookups={0} sends={1} packets_enq={2} failed={3}" -f $lookupTotal, $sendTotal, $packetsTotal, $failed)
if ($failed -ne 0) { exit 1 }
