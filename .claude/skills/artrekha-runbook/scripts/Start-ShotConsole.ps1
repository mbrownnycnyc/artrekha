# Bash twin: start-shot-console.sh (same directory).
<#
.SYNOPSIS
  Start a THROWAWAY ARTREKHA console on loopback for runbook screenshots.
.DESCRIPTION
  -Mode wizard: fresh data directory, accounts auth, first-run wizard pending. Pass the deploy host's
    console environment with -HostEnv (path to a JSON object of NAME: value, e.g. the macvlan and
    Vault variables from the host's compose file) so the wizard shows what that host will show.
  -Mode cell: a cell console as the wizard deploys it (token auth, wizard off), with throwaway
    operator/approver/viewer tokens printed for the shooter.
  Nothing talks to Docker: no step is ever run. Prints the PID, base URL, data directory and tokens.
  Stop it afterwards with: Stop-Process -Id <pid>  (or ask the operator to, if the workspace forbids
  killing node processes). Never use a production data directory here.
#>
[CmdletBinding()]
param(
  [ValidateSet('wizard', 'cell')][string]$Mode = 'wizard',
  [string]$Listen = '127.0.0.1:18790',
  [string]$HostEnv,
  [string]$CellId = 'cell-01',
  [string]$Node = 'node',
  [string]$DataDir = (Join-Path ([IO.Path]::GetTempPath()) ("artrekha-shots-" + [guid]::NewGuid().ToString('N').Substring(0, 8)))
)
$ErrorActionPreference = 'Stop'
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '../../../..')).Path
if (-not (Test-Path (Join-Path $repoRoot 'server/dist/index.js'))) { throw 'Server not built: run npm run build in the repo first.' }
if (-not (Test-Path (Join-Path $repoRoot 'web/dist/index.html'))) { throw 'Console not built: run npm run build in the repo first.' }
if ($Listen -notmatch '^127\.0\.0\.1:(\d+)$') { throw 'Listen must be a loopback address (throwaway instance only).' }
$port = $Matches[1]
New-Item -ItemType Directory -Force $DataDir | Out-Null

$envMap = [ordered]@{
  CONTROL_PLANE_BIND = '127.0.0.1'; CONTROL_PLANE_PORT = $port; DATA_DIR = $DataDir
  ARTREKHA_KEYS_DIR = (Join-Path $DataDir 'keys'); POLICY_OUTPUT_DIR = (Join-Path $DataDir 'policy')
  ARTREKHA_STAGE_DIR = $repoRoot; WEB_DIST_DIR = (Join-Path $repoRoot 'web/dist')
  SCOPE_POLICY_FILE = (Join-Path $repoRoot 'scope.example.yaml')
  GATEWAY_STATUS_FILE = (Join-Path $DataDir 'gateway-status.json'); DEPLOYMENT_TARGET = 'docker'
}
$tokens = $null
if ($Mode -eq 'wizard') {
  $envMap.ARTREKHA_AUTH_MODE = 'accounts'
  if ($HostEnv) {
    $hostVars = Get-Content $HostEnv -Raw | ConvertFrom-Json
    foreach ($p in $hostVars.PSObject.Properties) {
      # Never carry credentials into a throwaway console: names ending in _TOKEN/_PASSWORD/_KEY/_SECRET are skipped.
      if ($p.Name -match '^(ARTREKHA_|ENGAGEMENT_TTL)' -and $p.Name -notmatch '(_TOKEN|_TOKENS|_PASSWORD|_KEY|_SECRET)$') { $envMap[$p.Name] = [string]$p.Value }
    }
  }
} else {
  $mk = { [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(16)).ToLower() }
  $tokens = [ordered]@{ operator = (& $mk); approver = (& $mk); viewer = (& $mk) }
  $list = @(
    @{ token = $tokens.operator; role = 'operator'; username = 'operator' }
    @{ token = $tokens.approver; role = 'approver'; username = 'approver' }
    @{ token = $tokens.viewer; role = 'viewer'; username = 'viewer' }
  )
  $envMap.ARTREKHA_AUTH_MODE = 'token'
  $envMap.ARTREKHA_AUTH_TOKENS = ($list | ConvertTo-Json -Compress)
  $envMap.ARTREKHA_SETUP_WIZARD = 'off'
  $envMap.CELL_ID = $CellId
  $envMap.POLICY_HOOK_MODE = 'cell'
}
foreach ($k in $envMap.Keys) { Set-Item -Path "env:$k" -Value $envMap[$k] }
Remove-Item env:ARTREKHA_BOOTSTRAP_USERS, env:ARTREKHA_FEATURES -ErrorAction SilentlyContinue

$log = Join-Path $DataDir 'console.log'
# -WindowStyle exists on Windows only.
$hide = $IsWindows ? @{ WindowStyle = 'Hidden' } : @{}
$proc = Start-Process $Node -ArgumentList 'server/dist/index.js' -WorkingDirectory $repoRoot `
  -RedirectStandardOutput $log -RedirectStandardError (Join-Path $DataDir 'console.err') -PassThru @hide
$deadline = (Get-Date).AddSeconds(40)
do {
  Start-Sleep -Milliseconds 500
  try { $ok = (Invoke-RestMethod "http://$Listen/api/health" -TimeoutSec 2).ok } catch { $ok = $false }
} until ($ok -or $proc.HasExited -or (Get-Date) -gt $deadline)
if (-not $ok) { throw "console did not come up; see $log and $(Join-Path $DataDir 'console.err')" }

[pscustomobject]@{ Pid = $proc.Id; Mode = $Mode; BaseUrl = "http://$Listen"; DataDir = $DataDir; Tokens = $tokens }
