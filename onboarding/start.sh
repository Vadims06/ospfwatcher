#!/usr/bin/env bash
# Deploys every watcher of this checkout. Run at boot by
# topolograph-ospfwatcher.service: the veth, netns and GRE of a containerlab
# topology do not survive a reboot.
# With watcher folders as arguments, only those are deployed and the others keep running.
set -uo pipefail
cd "$(dirname "$0")/.."

status=0
if [ $# -gt 0 ]; then
    configs=("${@/%//config.yml}")
else
    configs=(watcher/watcher[0-9]*/config.yml)
fi
for config in "${configs[@]}"; do
    [ -e "$config" ] || continue
    # Its old topology may still run; configure.sh stops it first
    [ ! -e "$(dirname "$config")/.pending-stop" ] || continue
    containerlab deploy --reconfigure -t "$config" || status=1
done
exit $status
