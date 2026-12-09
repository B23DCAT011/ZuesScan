#!/bin/sh
# Stop the Acme lab and delete its containers, networks and volumes (its database too).
set -eu
cd "$(dirname "$0")/../.."
docker compose -p zues-acme -f compose.yaml -f lab/acme/compose.acme.yaml down -v --remove-orphans
