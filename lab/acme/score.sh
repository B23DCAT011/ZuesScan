#!/bin/sh
# Scan the Acme lab once (every target) and score the runs against the answer key
# (lab/acme/expected.json). After lab/acme/up.sh.
#
#     sh lab/acme/score.sh           scan now, then score
#     sh lab/acme/score.sh --last    score the latest runs again, without scanning
#
# Exit 0 only with a full score. The scorecard is also kept in lab/acme/scorecard.txt.
set -eu
cd "$(dirname "$0")/../.."
export MSYS_NO_PATHCONV=1
compose() { docker compose -p zues-acme -f compose.yaml -f lab/acme/compose.acme.yaml "$@"; }
py() { compose exec -T worker python "$@"; }

since=0
if [ "${1:-}" != "--last" ]; then
  since="$(py -c 'from zues_scan.storage import Storage
with Storage("/data/zues.db") as s:
    r = s.list_runs(limit=1)
    print(r[0].id if r else 0)')"
  for target in acme-names acme-dmz acme-internal acme-secure; do
    compose exec -T worker zues enqueue "$target" --config /config/service.toml --operator scorer
  done
  # One worker scans one target at a time: about 10-20 minutes in all.
  py /config/score.py --since "$since" --wait 5400
fi
# The decoy's packet log, read after the scans: a packet to a decoy fails the score.
compose logs --no-log-prefix decoy > lab/acme/decoy.log
status=0
py /config/score.py --since "$since" --decoy-log - < lab/acme/decoy.log > lab/acme/scorecard.txt || status=$?
grep -v '^ZUES_SCORE ' lab/acme/scorecard.txt
exit "$status"
