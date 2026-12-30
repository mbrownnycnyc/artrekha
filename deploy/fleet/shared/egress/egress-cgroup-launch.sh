#!/bin/sh
# egress-cgroup-launch.sh -- Launch a tool process inside its designated cgroup slice.
# Called by the ARTEX task runner when ARTREKHA_EGRESS_CGROUPS is set.
#
# Usage: egress-cgroup-launch.sh <tool-name> <command> [args...]
#   e.g.: egress-cgroup-launch.sh nmap nmap -sT -Pn -p 80,443 10.0.0.1
#
# The cell gateway's nftables matches `meta cgroup <classid>` to steer traffic
# from each tool to its assigned egress path (via redsocks or virtual interface).
#
# cgroup v2 classid mapping (must match egressRouter.ts CGROUP_CLASSID):
#   nmap       0x10001  artrekha-nmap.slice
#   nuclei     0x10002  artrekha-nuclei.slice
#   bbot       0x10003  artrekha-bbot.slice
#   spiderfoot 0x10004  artrekha-spiderfoot.slice
#   curl       0x10005  artrekha-curl.slice
#   httpx      0x10006  artrekha-httpx.slice
#   ffuf       0x10007  artrekha-ffuf.slice
#   gobuster   0x10008  artrekha-gobuster.slice
#   artex      0x10009  artrekha-artex.slice

set -eu

TOOL="$1"
shift

CGROUP_BASE="/sys/fs/cgroup"
SLICE_NAME="artrekha-${TOOL}.slice"
SLICE_PATH="${CGROUP_BASE}/${SLICE_NAME}"

# Map tool name to classid (decimal).
case "$TOOL" in
  nmap)       CLASSID=65537 ;;
  nuclei)     CLASSID=65538 ;;
  bbot)       CLASSID=65539 ;;
  spiderfoot) CLASSID=65540 ;;
  curl)       CLASSID=65541 ;;
  httpx)      CLASSID=65542 ;;
  ffuf)       CLASSID=65543 ;;
  gobuster)   CLASSID=65544 ;;
  artex)      CLASSID=65545 ;;
  *)
    # Unknown tool: run without cgroup assignment (uses default route).
    exec "$@"
    ;;
esac

# Create the cgroup slice if it does not exist.
if [ ! -d "$SLICE_PATH" ]; then
  mkdir -p "$SLICE_PATH"
fi

# Write the net_cls classid so nftables `meta cgroup` can match this process.
if [ -f "${SLICE_PATH}/net_cls.classid" ]; then
  echo "$CLASSID" > "${SLICE_PATH}/net_cls.classid"
fi

# Move the current shell (and its child) into the slice, then exec the tool.
echo $$ > "${SLICE_PATH}/cgroup.procs"
exec "$@"
