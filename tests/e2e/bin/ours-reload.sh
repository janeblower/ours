#!/bin/sh
# Reloads ours with another of the scenario's configurations: ours-reload.sh <name>.yaml
set -e
cp "/scenario/$1" /run/proxy/config.yaml
exec pkill -HUP -x ours
