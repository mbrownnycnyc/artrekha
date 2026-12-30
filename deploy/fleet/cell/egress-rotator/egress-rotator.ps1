#!/usr/bin/env pwsh
# ARTREKHA egress-rotator sidecar launcher (PowerShell 7)
param(
  [switch]$Once,
  [switch]$DryRun,
  [string]$StateFile = $env:EGRESS_STATE_FILE
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($StateFile) {
  $env:EGRESS_STATE_FILE = $StateFile
}

$cliArgs = @("$PSScriptRoot\rotator.mjs")
if ($Once) { $cliArgs += '--once' }
if ($DryRun) { $cliArgs += '--dry-run' }

& node @cliArgs
exit $LASTEXITCODE
