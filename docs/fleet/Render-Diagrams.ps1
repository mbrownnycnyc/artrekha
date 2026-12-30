#Requires -Version 7.0
# Bash twin: render-diagrams.sh (same directory).
<#
.SYNOPSIS
  Render every docs/fleet/*.puml to SVG (and PNG) in docs/fleet/rendered/.
.PARAMETER PlantUmlJar
  Path to a plantuml.jar you trust (C4 diagrams use the bundled stdlib: <C4/...>, no network).
.EXAMPLE
  pwsh docs/fleet/Render-Diagrams.ps1 -PlantUmlJar C:\tools\plantuml\plantuml.jar
#>
param(
    [Parameter(Mandatory)] [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf })] [string] $PlantUmlJar,
    [switch] $Png
)
$ErrorActionPreference = 'Stop'
$diagramDir = $PSScriptRoot
$renderDir = Join-Path $diagramDir 'rendered'
New-Item -ItemType Directory -Force -Path $renderDir | Out-Null
$sourceFiles = Get-ChildItem -LiteralPath $diagramDir -Filter '*.puml' | ForEach-Object FullName
& java -jar $PlantUmlJar -checkonly @sourceFiles
if ($LASTEXITCODE -ne 0) { throw "PlantUML syntax check failed (exit $LASTEXITCODE)" }
& java -jar $PlantUmlJar -tsvg -o $renderDir @sourceFiles
if ($Png) { & java -jar $PlantUmlJar -tpng -o $renderDir @sourceFiles }
Get-ChildItem -LiteralPath $renderDir | Select-Object Name, Length
