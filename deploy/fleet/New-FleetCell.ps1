#Requires -Version 7.0
# Bash twin: new-fleet-cell.sh (same directory).
<#
.SYNOPSIS
  Provision configuration for one ARTEX cell (one engagement) in the Artrekha fleet.

.DESCRIPTION
  Writes:
    cells/<CellId>.env                      compose env for deploy/fleet/cell/compose.cell.yml
    shared/tyk/apps/mcp-<CellId>.json       Tyk API definition (/mcp/<CellId>/ -> the cell's shim)
  With -InitShared, also writes shared/.env with fresh secrets (only if absent).
  With -RegisterKeys, creates the cell's Tyk key and LiteLLM virtual key via their
  loopback admin APIs and stores them in the cell env. Run that only after the shared
  stack is up, and confirm the payloads against your Tyk/LiteLLM versions first.

.EXAMPLE
  pwsh ./New-FleetCell.ps1 -InitShared
  pwsh ./New-FleetCell.ps1 -Index 1 -CellId cell-01 -Operator bob -Approver carol
  pwsh ./New-FleetCell.ps1 -Index 1 -CellId cell-01 -RegisterKeys
#>
[CmdletBinding(DefaultParameterSetName = 'Cell')]
param(
    [Parameter(ParameterSetName = 'Shared', Mandatory)] [switch] $InitShared,
    [Parameter(ParameterSetName = 'Cell', Mandatory)] [ValidateRange(1, 99)] [int] $Index,
    [Parameter(ParameterSetName = 'Cell', Mandatory)] [ValidatePattern('^[a-z0-9][a-z0-9-]{1,30}$')] [string] $CellId,
    [Parameter(ParameterSetName = 'Cell')] [string] $Operator = 'operator',
    [Parameter(ParameterSetName = 'Cell')] [string] $Approver = 'approver',
    [Parameter(ParameterSetName = 'Cell')] [switch] $RegisterKeys,
    [Parameter(ParameterSetName = 'Cell')] [decimal] $LlmBudgetUsd = 50,
    [Parameter(ParameterSetName = 'Cell')] [ValidatePattern('^\d{1,3}\.\d{1,3}$')] [string] $CellSubnetBase = '10.78',
    [Parameter(ParameterSetName = 'Cell')] [switch] $Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$fleetRoot = $PSScriptRoot

function New-RandomSecret {
    param([int] $ByteCount = 32)
    $secretBytes = [System.Security.Cryptography.RandomNumberGenerator]::GetBytes($ByteCount)
    [Convert]::ToBase64String($secretBytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
}

function Read-EnvFile {
    param([string] $FilePath)
    $envMap = [ordered]@{}
    if (Test-Path -LiteralPath $FilePath) {
        foreach ($envLine in Get-Content -LiteralPath $FilePath) {
            if ($envLine -match '^\s*([A-Z0-9_]+)=(.*)$') { $envMap[$Matches[1]] = $Matches[2] }
        }
    }
    $envMap
}

function Write-EnvFile {
    param([string] $FilePath, [System.Collections.IDictionary] $EnvMap, [string] $Header)
    $outLines = @("# $Header", "# Generated $(Get-Date -Format o). Contains secrets: keep out of git.")
    foreach ($envKey in $EnvMap.Keys) { $outLines += "$envKey=$($EnvMap[$envKey])" }
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $FilePath) | Out-Null
    Set-Content -LiteralPath $FilePath -Value $outLines -Encoding utf8NoBOM
}

if ($InitShared) {
    $sharedEnvPath = Join-Path $fleetRoot 'shared/.env'
    if (Test-Path -LiteralPath $sharedEnvPath) { throw "shared/.env already exists; refusing to overwrite secrets." }
    $sharedMap = Read-EnvFile (Join-Path $fleetRoot 'shared/.env.example')
    $sharedMap['LITELLM_MASTER_KEY'] = "sk-$(New-RandomSecret)"
    $sharedMap['LITELLM_DB_PASSWORD'] = New-RandomSecret
    $sharedMap['TYK_GW_SECRET'] = New-RandomSecret
    $sharedMap['TYK_REDIS_PASSWORD'] = New-RandomSecret
    $sharedMap['FLEET_CONSOLE_TOKENS'] = "$(New-RandomSecret):viewer:fleet-viewer"
    $sharedMap['FLEET_CONSOLE_ADMIN'] = "fleet-admin:admin:$(New-RandomSecret)"
    Write-EnvFile -FilePath $sharedEnvPath -EnvMap $sharedMap -Header 'Artrekha fleet shared services'
    New-Item -ItemType Directory -Force -Path (Join-Path $fleetRoot 'shared/tyk/apps') | Out-Null
    Write-Host "Wrote $sharedEnvPath. Set LLM_API_BASE, LLM_API_KEY and LLM_WORKER_MODEL (and optional RunPod vLLM) before 'up'."
    Write-Host "Fleet console sign-in: user fleet-admin, password in FLEET_CONSOLE_ADMIN in that file."
    return
}

$cellEnvPath = Join-Path $fleetRoot "cells/$CellId.env"
$tykAppPath = Join-Path $fleetRoot "shared/tyk/apps/mcp-$CellId.json"
$existingMap = Read-EnvFile $cellEnvPath

if ($RegisterKeys) {
    if ($existingMap.Count -eq 0) { throw "Run without -RegisterKeys first to create $cellEnvPath." }
    $sharedMap = Read-EnvFile (Join-Path $fleetRoot 'shared/.env')
    $tykPort = $sharedMap['TYK_CONTROL_PORT'] ?? '9696'
    $litellmPort = $sharedMap['LITELLM_ADMIN_PORT'] ?? '4000'

    # Tyk: hot-reload API definitions, then create a key limited to this cell's API.
    $tykHeaders = @{ 'x-tyk-authorization' = $sharedMap['TYK_GW_SECRET'] }
    Invoke-RestMethod -Method Get -Uri "http://127.0.0.1:$tykPort/tyk/reload/group" -Headers $tykHeaders | Out-Null
    $apiRef = "mcp-$CellId"
    $tykKeyBody = @{
        alias              = $CellId
        org_id             = 'artrekha'
        rate               = 30
        per                = 60
        quota_max          = 5000
        quota_renewal_rate = 86400
        expires            = 0
        access_rights      = @{ $apiRef = @{ api_id = $apiRef; api_name = $apiRef; versions = @('Default') } }
    } | ConvertTo-Json -Depth 6
    $tykKeyResp = Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:$tykPort/tyk/keys/create" -Headers $tykHeaders -ContentType 'application/json' -Body $tykKeyBody
    $existingMap['CELL_TYK_KEY'] = $tykKeyResp.key

    # LiteLLM: per-cell virtual key with budget and model allowlist.
    $llmHeaders = @{ Authorization = "Bearer $($sharedMap['LITELLM_MASTER_KEY'])" }
    $llmKeyBody = @{
        key_alias       = $CellId
        models          = @('artex-planner', 'artex-worker', 'artex-fast')
        max_budget      = $LlmBudgetUsd
        budget_duration = '30d'
        rpm_limit       = 60
        metadata        = @{ cell = $CellId }
    } | ConvertTo-Json -Depth 4
    $llmKeyResp = Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:$litellmPort/key/generate" -Headers $llmHeaders -ContentType 'application/json' -Body $llmKeyBody
    $existingMap['CELL_LITELLM_KEY'] = $llmKeyResp.key

    Write-EnvFile -FilePath $cellEnvPath -EnvMap $existingMap -Header "ARTEX cell $CellId"
    Write-Host "Registered Tyk key and LiteLLM virtual key for $CellId in $cellEnvPath."
    Write-Host "In ARTEX (System > MCP) add server: type http, URL http://10.77.0.10:8080/mcp/$CellId/, header 'Authorization: Bearer <CELL_TYK_KEY>'."
    return
}

if ((Test-Path -LiteralPath $cellEnvPath) -and -not $Force) {
    throw "$cellEnvPath exists. Use -Force to regenerate (rotates every cell secret)."
}

$submitterToken = New-RandomSecret
$shimCellToken = New-RandomSecret
$csbOctets = $CellSubnetBase -split '\.'
$csbA = [int]$csbOctets[0]; $csbB = [int]$csbOctets[1]
$cellMap = [ordered]@{
    CELL_ID                       = $CellId
    ARTEX_SRC                     = '../../../../ARTEX'
    ARTEX_VERSION                 = 'v0.7.3.1'
    ARTEX_UI_PORT                 = 18700 + $Index
    CONTROL_PLANE_UI_PORT         = 18800 + $Index
    CELL_WAN_SUBNET               = "$csbA.$($csbB + 2).$Index.0/24"
    CELL_WAN_GW                   = "$csbA.$($csbB + 2).$Index.1"
    CELL_SVC_SUBNET               = "$csbA.$($csbB + 1).$Index.0/24"
    CELL_GW_SVC_IP                = "$csbA.$($csbB + 1).$Index.2"
    CELL_CP_SVC_IP                = "$csbA.$($csbB + 1).$Index.20"
    CELL_DB_SUBNET                = "$csbA.$csbB.$Index.0/24"
    CELL_GW_DB_IP                 = "$csbA.$csbB.$Index.2"
    CELL_DB_IP                    = "$csbA.$csbB.$Index.10"
    CELL_GW_LLM_IP                = "172.31.10.$(100 + $Index)"
    CELL_GW_MCP_IP                = "10.77.1.$Index"
    CELL_SHIM_MCP_IP              = "10.77.2.$Index"
    CELL_CP_RESEARCH_IP           = "172.31.20.$(100 + $Index)"
    ARTEX_DB_PASSWORD             = New-RandomSecret
    ARTEX_SECRET_KEY              = [Convert]::ToBase64String([System.Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
    ARTEX_LLM_MODEL               = 'artex-worker'
    ARTEX_NOISE_PROFILE           = 'quiet'
    CELL_LITELLM_KEY              = ''
    CELL_TYK_KEY                  = ''
    SHIM_CELL_TOKEN               = $shimCellToken
    SUBMITTER_TOKEN               = $submitterToken
    CELL_AUTH_TOKENS              = "${submitterToken}:submitter:osint-shim,$(New-RandomSecret):operator:$Operator,$(New-RandomSecret):approver:$Approver,$(New-RandomSecret):viewer:fleet-viewer"
    ENGAGEMENT_TTL_MINUTES        = 240
    PINNED_PUBKEY_SHA256          = ''
    ARTEX_ENFORCER_URL            = "http://$csbA.$($csbB + 1).$Index.2:8787"
    ARTEX_ENFORCER_USER           = 'ARTEX'
    ARTEX_ENFORCER_PASSWORD       = ''
    ARTEX_ENFORCER_TASK_ID        = ''
    ARTEX_ENFORCER_UNKNOWN_TARGET = 'deny'
    ARTEX_ENFORCER_REMOVE_DRIFT   = 'false'
    SPIDERFOOT_USER               = ''
    SPIDERFOOT_PASS               = ''
}
Write-EnvFile -FilePath $cellEnvPath -EnvMap $cellMap -Header "ARTEX cell $CellId"

$tykTemplate = Get-Content -Raw -LiteralPath (Join-Path $fleetRoot 'cell/tyk-mcp-api.template.json')
$tykApp = $tykTemplate.Replace('__CELL_ID__', $CellId).Replace('__SHIM_URL__', "http://$($cellMap.CELL_SHIM_MCP_IP):8792").Replace('__SHIM_TOKEN__', $shimCellToken)
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $tykAppPath) | Out-Null
Set-Content -LiteralPath $tykAppPath -Value $tykApp -Encoding utf8NoBOM
$null = $tykApp | ConvertFrom-Json  # fail loudly on a broken template

Write-Host "Wrote $cellEnvPath and $tykAppPath."
Write-Host "Steering: append to ARTEX_STEER_EVENT_SINKS in shared/.env (comma-separated): $CellId=http://$($cellMap.CELL_CP_RESEARCH_IP):8790|$submitterToken"
Write-Host "Next (shared stack must be up): pwsh ./New-FleetCell.ps1 -Index $Index -CellId $CellId -RegisterKeys"
Write-Host "Then: docker compose -p artex-$CellId --env-file cells/$CellId.env -f cell/compose.cell.yml up -d --build"
