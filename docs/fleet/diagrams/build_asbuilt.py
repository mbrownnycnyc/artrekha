"""Build the as-built ARTREKHA management-layer diagrams (HTML + inline SVG).

Run:  python -I build_asbuilt.py     (from this folder; writes the .html files next to it)

The older diagrams here (fleet-architecture, the C4 set, scope-lifecycle, steering-flow, ...) describe one
ARTEX cell and its shared services and still hold; `build_diagrams.py` builds five of them. These four
cover what runs around the cells: the console and the Docker host, the setup and deploy pipeline, the fleet
repo (version control) and the hosts that were tested. Source of truth: server/src/setup/*, server/src/engine/vcs.ts,
deploy/synology/*.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # python -I does not add the script folder

from diagramkit import Diagram, build_all  # noqa: E402


def console_architecture():
    d = Diagram("artrekha-console-architecture", "ARTREKHA on its host: the console, the Docker socket proxy and what they control",
                "The console runs the API, accounts and the setup wizard. Its runner drives OpenTofu and compose against the Docker engine only through the docker-socket-proxy, on an internal network. State lives in one data root, including the fleet repo, which can be pushed to GitLab. The ARTEX source is mounted read-only and built into each cell.",
                "Architecture - ARTREKHA (as built)", 1160, 560)
    d.vy = 176
    d.zone(216, 208, 856, 264, "HOST: A SYNOLOGY NAS OR LINUX SERVER")
    d.node(40, 232, 112, 64, "Operators", "browser :8790", "EXT", "ext")
    d.node(232, 232, 152, 64, "Console + API", "accounts, RBAC, SoD", "CONSOLE", "focal", "signing, wizard")
    d.node(456, 232, 152, 64, "Runner", "OpenTofu + compose", "RUN", "node", "container guard")
    d.node(680, 232, 152, 64, "docker-socket-proxy", "internal network only", "PROXY", "sec", "engine API allowlist")
    d.node(904, 232, 152, 64, "Docker engine", "the host's own", "ENGINE", "ext")
    d.node(40, 392, 112, 64, "GitLab", "optional remote", "EXT", "ext")
    d.node(232, 392, 152, 64, "Data root", "state, keys, tfstate", "DATA", "node", "fleet repo, secrets")
    d.node(456, 392, 152, 64, "ARTEX source", "read-only mount", "SRC", "ext", "built into each cell")
    d.node(904, 392, 152, 64, "Fleet stacks", "shared + one per cell", "CELLS", "node", "compose projects")
    d.arrow([(152, 264), (232, 264)], "HTTP")
    d.arrow([(384, 264), (456, 264)], "STEPS")
    d.arrow([(608, 264), (680, 264)], "TCP 2375")
    d.arrow([(832, 264), (904, 264)], "SOCKET")
    d.arrow([(308, 296), (308, 392)], "READS, WRITES")
    d.arrow([(232, 424), (152, 424)], "PUSH")
    d.arrow([(532, 296), (532, 392)], "BUILDS FROM")
    d.arrow([(980, 296), (980, 392)], "RUNS")
    d.legend(520, [("focal", "signing and approvals"), ("sec", "boundary to the engine"), ("node", "inside the host"), ("ext", "outside, or the host's own")])
    return d


def setup_deploy():
    d = Diagram("artrekha-setup-deploy", "ARTREKHA setup and deploy: the wizard, step by step",
                "The first-run wizard unlocks with a one-time token, takes the answers, runs preflight (including the nftables gate), builds the images, then plans and applies the shared and cell stacks. Every step shows its exact commands first and runs only after the operator confirms the preview. The container guard checks the plan before it runs.",
                "Data flow - ARTREKHA (as built)", 1160, 560)
    d.vy = 56
    d.node(40, 88, 200, 64, "Unlock", "setup token or loopback", "STEP 1", "node", "token burns on completion")
    d.node(312, 88, 200, 64, "Answers", "target, cell, models, budget", "STEP 2", "node", "no secrets in git")
    d.node(584, 88, 200, 64, "Preflight", "docker, ports, nft gate", "STEP 3", "sec", "fails closed on G2")
    d.node(856, 88, 200, 64, "Build images", "BuildKit via the proxy", "STEP 4", "node", "ARTEX + control plane")
    d.node(856, 248, 200, 64, "Plan + guard", "tofu plan, preview hash", "STEP 5", "focal", "container guard refuses")
    d.node(584, 248, 200, 64, "Apply", "compose up: shared + cell", "STEP 6", "node", "state in data/tfstate")
    d.node(312, 248, 200, 64, "Register + bootstrap", "Tyk and LiteLLM keys", "STEP 7", "node", "ARTEX claim, MCP")
    d.node(40, 248, 200, 64, "Lockdown + verify", "signed LOCKDOWN policy", "STEP 8", "sec", "pin key, noise ceiling")
    d.node(40, 408, 200, 64, "Hand off", "operator + approver tokens", "DONE", "ext", "then the first admin")
    d.arrow([(240, 120), (312, 120)])
    d.arrow([(512, 120), (584, 120)])
    d.arrow([(784, 120), (856, 120)])
    d.arrow([(956, 152), (956, 248)], "CONFIRM PREVIEW")
    d.arrow([(856, 280), (784, 280)])
    d.arrow([(584, 280), (512, 280)])
    d.arrow([(312, 280), (240, 280)])
    d.arrow([(140, 312), (140, 408)], "HAND OFF", kind="accent")
    d.legend(520, [("sec", "fails closed"), ("focal", "plan the operator reviews"), ("node", "step"), ("ext", "outside the wizard"), ("accent-line", "completion")])
    return d


def fleet_repo():
    d = Diagram("artrekha-fleet-repo", "ARTREKHA fleet repo: change, approve, mark applied",
                "Fleet changes are commits in a git repo that ARTREKHA owns. A commit is refused if it contains secrets. A different person approves it with a signed git note. An approved commit can then be marked applied, which tags it. Rendering the infrastructure from the commit is planned, not built yet. The repo can be pushed to GitLab by hand.",
                "Data flow - ARTREKHA (as built)", 1160, 520)
    d.vy = 56
    d.node(40, 88, 112, 64, "Operator", "Fleet > Changes", "EXT", "ext")
    d.node(232, 88, 152, 64, "Edit", "a managed file", "STAGE", "node", "path allowlist")
    d.node(464, 88, 152, 64, "Commit", "author = the user", "COMMIT", "sec", "secret guard refuses")
    d.node(696, 88, 152, 64, "Approve", "a different person", "SOD", "focal", "signed Ed25519")
    d.node(928, 88, 152, 64, "Mark applied", "approved commits only", "APPLY", "node", "does not render IaC yet")
    d.node(464, 232, 152, 64, "Fleet repo", "data/fleet-repo", "GIT", "node", "main, notes, tags")
    d.node(696, 232, 152, 64, "Approval note", "refs/notes", "NOTE", "node", "signature + approver")
    d.node(928, 232, 152, 64, "Applied tag", "applied/<target>/<n>", "TAG", "node", "marks what ran")
    d.node(464, 392, 152, 64, "GitLab", "optional remote", "EXT", "ext", "push mirror, by hand")
    d.arrow([(152, 120), (232, 120)], "CONSOLE")
    d.arrow([(384, 120), (464, 120)], "STAGE")
    d.arrow([(616, 120), (696, 120)], "REVIEW")
    d.arrow([(848, 120), (928, 120)], "APPROVED")
    d.arrow([(540, 152), (540, 232)], "WRITES")
    d.arrow([(772, 152), (772, 232)], "SIGNS")
    d.arrow([(696, 264), (616, 264)], "GIT NOTE")
    d.arrow([(1004, 152), (1004, 232)], "TAGS")
    d.arrow([(1004, 296), (1004, 344), (580, 344), (580, 296)], "TAG", seg=1)
    d.arrow([(500, 296), (500, 392)], "PUSH (OPTIONAL)", dashed=True, side="after")
    d.legend(480, [("sec", "guarded commit"), ("focal", "separation of duties"), ("node", "step or ref"), ("ext", "outside ARTREKHA"), ("dashed", "optional")])
    return d


def hosts():
    d = Diagram("artrekha-hosts", "Where ARTREKHA runs: the gates a host must pass",
                "A candidate host must pass the preflight gates before the wizard deploys cells: a recent Docker engine, nftables inside a container, BuildKit and an ARTEX build, and free ports. A host whose kernel has no nf_tables, as on many NAS models, fails the nftables gate: it can host the console and ANTEX but not cells.",
                "Decision - ARTREKHA", 1272, 520)
    d.vy = 56
    d.node(40, 88, 112, 64, "Host", "NAS or server", "EXT", "ext")
    d.node(224, 88, 152, 64, "Engine", "Docker 24+, compose 2.24+", "G1", "node")
    d.node(432, 88, 152, 64, "nftables", "nft list tables", "G2", "sec", "NET_ADMIN, cells need it")
    d.node(640, 88, 152, 64, "Build", "buildx + the ARTEX image", "G3", "node", "4 GB RAM, 15 GB disk")
    d.node(848, 88, 152, 64, "Ports", "8790 8950 8088, decoys", "G4", "node", "not 80/443/5000/5001")
    d.node(1056, 88, 152, 64, "Deploy cells", "wizard, then verify", "PASS", "focal")
    d.node(432, 248, 152, 64, "No nf_tables", "many NAS kernels", "FAILS G2", "ext", "console + ANTEX only")
    d.arrow([(152, 120), (224, 120)])
    d.arrow([(376, 120), (432, 120)])
    d.arrow([(584, 120), (640, 120)])
    d.arrow([(792, 120), (848, 120)])
    d.arrow([(1000, 120), (1056, 120)])
    d.arrow([(508, 152), (508, 248)], "NO NF_TABLES", kind="accent")
    d.legend(480, [("sec", "gate that blocks cells"), ("focal", "cells deployed"), ("node", "gate"), ("ext", "failed or outside"), ("accent-line", "kernel gap")])
    return d


ALL = (console_architecture, setup_deploy, fleet_repo, hosts)

if __name__ == "__main__":
    raise SystemExit(1 if build_all(ALL) else 0)
