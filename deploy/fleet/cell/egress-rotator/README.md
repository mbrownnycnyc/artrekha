# ARTREKHA Egress Rotator Sidecar

Runtime sidecar that shares the cell's network namespace (`network_mode: "service:cell-gateway"` in Docker Compose or a container inside the `cell` Pod in Kubernetes) and dynamically swaps nftables cgroup egress rules via atomic `nft -f -` transactions.

## Supported Strategy Modes

- `single`: Pins traffic to the single healthy path.
- `failover`: Uses the first healthy path in priority order, failing over automatically on TCP probe failure.
- `round-robin`: Steps through healthy paths every `rotateAfter` ticks.
- `weighted-random`: Chooses a healthy path pseudo-randomly using optional path weights.
- `timed-rotate`: Rotates across healthy paths when `rotateAfter` seconds elapse.

## Running Manually (Dry Run)

```powershell
pwsh -NoProfile -File .\egress-rotator.ps1 -Once -DryRun -StateFile .\state.json
```

```sh
EGRESS_STATE_FILE=./state.json ./egress-rotator.sh --once --dry-run
```

## Security Posture

- `cap_drop: [ALL]` with only `NET_ADMIN` added so the sidecar can flush/reload `table inet artrekha_egress`.
- `read_only: true` (`readOnlyRootFilesystem: true` in Helm) and `no-new-privileges:true`.
- Only enabled automatically in Compose when at least one strategy uses a rotation/failover mode (`mode !== "single"`), or in Helm when `egressRouter.rotatorEnabled: true`.
