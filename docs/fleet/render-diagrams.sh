#!/usr/bin/env bash
# Bash twin of Render-Diagrams.ps1.
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: render-diagrams.sh --plantuml-jar PATH [--png]

Render every docs/fleet/*.puml to SVG (and PNG with --png) in docs/fleet/rendered/.
PATH is a plantuml.jar you trust (C4 diagrams use the bundled stdlib, no network).
Needs java on PATH.
EOF
}

die() {
  printf 'ERROR: %s\n' "$*" >&2
  exit 1
}

jar=""
png=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --plantuml-jar) [ "$#" -ge 2 ] || die "--plantuml-jar needs a value"; jar="$2"; shift 2 ;;
    --plantuml-jar=*) jar="${1#*=}"; shift ;;
    --png) png=1; shift ;;
    --help|-h) usage; exit 0 ;;
    *) usage >&2; die "unknown option: $1" ;;
  esac
done
[ -n "$jar" ] || { usage >&2; die "--plantuml-jar is required"; }
[ -f "$jar" ] || die "plantuml jar not found: $jar"
command -v java >/dev/null 2>&1 || die "java not found on PATH"

diagram_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
render_dir="$diagram_dir/rendered"
mkdir -p -- "$render_dir"
shopt -s nullglob
sources=("$diagram_dir"/*.puml)
shopt -u nullglob
[ "${#sources[@]}" -gt 0 ] || die "no .puml files in $diagram_dir"

java -jar "$jar" -checkonly "${sources[@]}" || die "PlantUML syntax check failed"
java -jar "$jar" -tsvg -o "$render_dir" "${sources[@]}"
if [ "$png" = 1 ]; then
  java -jar "$jar" -tpng -o "$render_dir" "${sources[@]}"
fi
ls -l -- "$render_dir"
