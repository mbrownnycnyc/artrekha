#Requires -Version 7.0
# Bash twin: reset-artrekha-data.sh (same directory).
<#
.SYNOPSIS
  Delete all ARTREKHA data safely (or restore a backup), the same way as Accounts > Delete all data in the console.
.DESCRIPTION
  This script never deletes files and never stops processes. It writes a request file
  (<DataDir>/wipe-request.json); the console applies it the next time it starts, before it reads
  anything:
    1. copies all data into <DataDir>/backups/<action>-<time>/ and verifies the copy (file count and
       bytes); if that fails, nothing is deleted and the reason is in <DataDir>/wipe-failed.json;
    2. deletes the data, keeping stage/ (re-staged at every start), tfstate/ (the Terraform state of the
       deployed fleet), keys and TLS files under the data dir, backups/ and ARTREKHA_WIPE_KEEP entries;
       fleet containers and cells keep running and are not removed;
    3. for -Restore, copies the chosen backup back in;
    4. keeps the newest ARTREKHA_WIPE_BACKUPS backups (default 3).
  If the console is running, restart it to apply the request (for example `docker restart artrekha`).
.PARAMETER DataDir
  The ARTREKHA data directory as seen on this host (in Docker: the host side of the /app/data volume).
.PARAMETER Restore
  Name of a backup to restore (see -List), instead of deleting.
.PARAMETER List
  Show backups and any pending or failed request; change nothing.
.PARAMETER Cancel
  Remove a pending request.
.EXAMPLE
  pwsh ./tools/Reset-ArtrekhaData.ps1 -DataDir .\.dev-data -WhatIf
.EXAMPLE
  pwsh ./tools/Reset-ArtrekhaData.ps1 -DataDir /var/lib/artrekha/data -Confirm:$false
.EXAMPLE
  pwsh ./tools/Reset-ArtrekhaData.ps1 -DataDir /var/lib/artrekha/data -List
.EXAMPLE
  pwsh ./tools/Reset-ArtrekhaData.ps1 -DataDir /var/lib/artrekha/data -Restore wipe-20261202T081500Z
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High', DefaultParameterSetName = 'Wipe')]
param(
  [Parameter(Mandatory = $true)][string]$DataDir,
  [Parameter(ParameterSetName = 'Restore', Mandatory = $true)][ValidatePattern('^(wipe|restore)-\d{8}T\d{6}Z$')][string]$Restore,
  [Parameter(ParameterSetName = 'List', Mandatory = $true)][switch]$List,
  [Parameter(ParameterSetName = 'Cancel', Mandatory = $true)][switch]$Cancel,
  [ValidateRange(1, 65535)][int]$ControlPort = $(if ($env:CONTROL_PLANE_PORT) { [int]$env:CONTROL_PLANE_PORT } else { 8790 }),
  [string]$By = $(if ($env:USERNAME) { $env:USERNAME } elseif ($env:USER) { $env:USER } else { 'operator' })
)
$ErrorActionPreference = 'Stop'
$product = 'ARTREKHA'

if (-not (Test-Path -LiteralPath $DataDir -PathType Container)) { Write-Host "Nothing to do: $DataDir does not exist."; return }
$dataFull = (Resolve-Path -LiteralPath $DataDir).ProviderPath.TrimEnd('\', '/')
$rootOfDrive = [System.IO.Path]::GetPathRoot($dataFull).TrimEnd('\', '/')
if ($dataFull.Length -lt 8 -or $dataFull -eq $rootOfDrive -or $dataFull -eq ([string]$env:USERPROFILE).TrimEnd('\', '/') -or $dataFull -match '^/volume\d+$') { throw "Refusing a root-like data dir: $dataFull" }
$requestFile = Join-Path $dataFull 'wipe-request.json'
$failedFile = Join-Path $dataFull 'wipe-failed.json'
$backupRoot = Join-Path $dataFull 'backups'

function Get-DataBackup {
  if (-not (Test-Path -LiteralPath $backupRoot)) { return @() }
  @(Get-ChildItem -LiteralPath $backupRoot -Directory | Where-Object Name -match '^(wipe|restore)-\d{8}T\d{6}Z$' | ForEach-Object {
      $infoFile = Join-Path $_.FullName 'BACKUP.json'
      if (Test-Path -LiteralPath $infoFile) { Get-Content -LiteralPath $infoFile -Raw | ConvertFrom-Json | Select-Object @{ n = 'name'; e = { $_.name } }, action, by, applied_at, files, bytes, restored_from }
    } | Sort-Object { $_.name.Substring($_.name.IndexOf('-') + 1) } -Descending)
}
$running = @(Get-NetTCPConnection -State Listen -LocalPort $ControlPort -ErrorAction SilentlyContinue).Count -gt 0

if ($List) {
  $pendingReq = if (Test-Path -LiteralPath $requestFile) { Get-Content -LiteralPath $requestFile -Raw | ConvertFrom-Json } else { $null }
  if ($pendingReq) { Write-Host ("Pending  : {0} by {1} at {2}{3} (applied at the next start)" -f $pendingReq.action, $pendingReq.by, $pendingReq.at, $(if ($pendingReq.from) { " from $($pendingReq.from)" } else { '' })) }
  if (Test-Path -LiteralPath $failedFile) { $failedReq = Get-Content -LiteralPath $failedFile -Raw | ConvertFrom-Json; Write-Host ("Failed   : {0} at {1}: {2}" -f $failedReq.action, $failedReq.failed_at, $failedReq.error) }
  $rows = @(Get-DataBackup)
  if ($rows.Count) { $rows | Format-Table -AutoSize | Out-String | Write-Host } else { Write-Host 'Backups  : none' }
  return
}

if ($Cancel) {
  if (-not (Test-Path -LiteralPath $requestFile)) { Write-Host 'No pending request.'; return }
  if ($PSCmdlet.ShouldProcess($requestFile, 'remove the pending request')) { Remove-Item -LiteralPath $requestFile -Force; Write-Host 'Pending request removed; nothing will be deleted.' }
  return
}

if (Test-Path -LiteralPath $requestFile) { throw "A request is already pending ($requestFile). Use -Cancel first, or restart $product to apply it." }
$action = if ($Restore) { 'restore' } else { 'wipe' }
if ($Restore -and -not (Test-Path -LiteralPath (Join-Path $backupRoot "$Restore/BACKUP.json"))) { throw "No such backup: $Restore (see -List)" }
$request = [ordered]@{ action = $action; by = $By; at = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ') }
if ($Restore) { $request.from = $Restore }
$what = if ($Restore) { "replace all $product data with backup $Restore (current data is backed up first)" } else { "delete all $product data (verified backup first; keys, tfstate and stage kept)" }
if (-not $PSCmdlet.ShouldProcess($dataFull, $what)) { return }

# Atomic write, LF, no BOM: the control plane reads it at start.
$tmp = "$requestFile.tmp"
[System.IO.File]::WriteAllText($tmp, (($request | ConvertTo-Json -Compress) + "`n"))
Move-Item -LiteralPath $tmp -Destination $requestFile -Force
Write-Host "Request stored: $requestFile ($action by $By)."
if ($running) {
  Write-Host "$product is running on port $ControlPort. Restart it to apply the request (this script never stops processes), e.g. docker restart <control container> or systemctl restart <unit>."
} else {
  Write-Host "$product applies it the next time it starts; then the setup wizard runs."
}
