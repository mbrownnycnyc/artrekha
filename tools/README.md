# ARTREKHA tools

Every operator script has a PowerShell 7 and a bash twin (same options, same safety guarantees).
The bash twins need bash 4+, and run on Linux including Synology DSM 7.2 over SSH. Run
`chmod +x` once if the executable bit was lost, or call them as `bash <script>`.

| Task | PowerShell | bash |
| --- | --- | --- |
| Delete all data / restore a backup (request applied at the next start: verified backup, tfstate/stage/keys kept; never deletes or kills itself) | `pwsh ./tools/Reset-ArtrekhaData.ps1 -DataDir ./data [-Restore <backup> \| -List \| -Cancel] [-WhatIf] [-Confirm:$false]` | `./tools/reset-artrekha-data.sh --data-dir ./data [--restore <backup> \| --list \| --cancel] [--what-if] [--yes]` |
| Create shared fleet secrets | `pwsh ./deploy/fleet/New-FleetCell.ps1 -InitShared` | `./deploy/fleet/new-fleet-cell.sh --init-shared` |
| Provision a cell | `pwsh ./deploy/fleet/New-FleetCell.ps1 -Index 1 -CellId cell-01 [-Operator bob] [-Approver carol] [-LlmBudgetUsd 50] [-Force]` | `./deploy/fleet/new-fleet-cell.sh --index 1 --cell-id cell-01 [--operator bob] [--approver carol] [--llm-budget-usd 50] [--force]` |
| Register Tyk + LiteLLM keys | `pwsh ./deploy/fleet/New-FleetCell.ps1 -Index 1 -CellId cell-01 -RegisterKeys` | `./deploy/fleet/new-fleet-cell.sh --index 1 --cell-id cell-01 --register-keys` |
| Render fleet diagrams | `pwsh docs/fleet/Render-Diagrams.ps1 -PlantUmlJar plantuml.jar [-Png]` | `./docs/fleet/render-diagrams.sh --plantuml-jar plantuml.jar [--png]` |

Notes: the bash reset tool asks for confirmation unless `--yes` is given (and refuses when stdin is not a
terminal). Generated files are mode 0600. `--what-if` still runs the port guard.
