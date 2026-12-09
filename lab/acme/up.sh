#!/bin/sh
# Start the Acme hard lab: the service (compose.yaml) + Acme's networks and machines
# (lab/acme/compose.acme.yaml), as the Compose project zues-acme. On the first run, make
# an operator token (printed once) and download the CVE data of the lab's products.
#
#     sh lab/acme/up.sh        then: sh lab/acme/score.sh
#     sh lab/acme/down.sh      stop it and delete its data
set -eu
cd "$(dirname "$0")/../.."
export MSYS_NO_PATHCONV=1  # Git Bash on Windows: keep container paths as they are
compose() { docker compose -p zues-acme -f compose.yaml -f lab/acme/compose.acme.yaml "$@"; }

if [ -n "$(docker compose -p zues-lab ps -q 2>/dev/null)" ]; then
  echo "The first lab (zues-lab) is running and holds port 8000: sh lab/down.sh first." >&2
  exit 1
fi
[ -f lab/acme/service.toml ] || cp lab/acme/service.example.toml lab/acme/service.toml
# The token first: the services read service.toml when they start. (Restarting the
# worker afterwards would lose the routes that worker-route gave it.)
compose build
if ! grep -q '^\[\[tokens\]\]' lab/acme/service.toml; then
  out="$(compose run --rm --no-deps web token --name acme-admin --role operator)"
  printf '\n%s\n' "$(printf '%s\n' "$out" | sed -n '/^\[\[tokens\]\]/,$p')" >> lab/acme/service.toml
  echo
  echo "Dashboard: http://127.0.0.1:8000"
  echo "Operator token (shown once, not stored anywhere):"
  printf '%s\n' "$out" | sed -n 's/.*keep it secret): //p'
fi
compose up -d

# Real CVE data, for the lab's products only (a few minutes; NVD_API_KEY makes it faster):
# NVD, CISA KEV, EPSS, and the Debian tracker that the authenticated check needs.
if ! compose exec -T web test -s /data/zues-cve.db; then
  echo
  echo "Downloading CVE data for the lab's products..."
  compose exec -T -e NVD_API_KEY="${NVD_API_KEY:-}" web zues cve sync --cache /data/zues-cve.db \
    --product cpe:2.3:a:apache:http_server \
    --product cpe:2.3:a:openbsd:openssh \
    --product cpe:2.3:a:grafana:grafana \
    --product cpe:2.3:a:f5:nginx --product cpe:2.3:a:nginx:nginx \
    --product cpe:2.3:a:postgresql:postgresql \
    --debian bookworm
fi
echo
echo "Acme is up. Scan it and score the result: sh lab/acme/score.sh"
