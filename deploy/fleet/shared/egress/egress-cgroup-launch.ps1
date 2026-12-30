# egress-cgroup-launch.ps1 -- PowerShell twin of egress-cgroup-launch.sh (local dev only).
# In production, the .sh script runs inside the Linux container. This script exists
# for local testing on Windows where you can verify the classid mapping logic.
#
# Usage: .\egress-cgroup-launch.ps1 -Tool nmap -Command "nmap -sT -Pn -p 80,443 10.0.0.1"

param(
    [Parameter(Mandatory)]
    [string]$Tool,
    [Parameter(Mandatory, ValueFromRemainingArguments)]
    [string[]]$Command
)

$ClassIdMap = @{
    nmap       = 65537
    nuclei     = 65538
    bbot       = 65539
    spiderfoot = 65540
    curl       = 65541
    httpx      = 65542
    ffuf       = 65543
    gobuster   = 65544
    artex      = 65545
}

if (-not $ClassIdMap.ContainsKey($Tool)) {
    Write-Warning "Unknown tool '$Tool' -- running without cgroup assignment."
    & $Command[0] $Command[1..($Command.Length - 1)]
    return
}

$classId = $ClassIdMap[$Tool]
Write-Host "[egress-cgroup-launch] Tool=$Tool ClassId=$classId (0x$($classId.ToString('X')))"
Write-Host "[egress-cgroup-launch] NOTE: cgroup assignment only works on Linux."
Write-Host "[egress-cgroup-launch] Running: $($Command -join ' ')"

& $Command[0] $Command[1..($Command.Length - 1)]
