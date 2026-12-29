#!/bin/sh
# Runs the election on Docker Compose.
#   ./run.sh          everything, from the setup to both checkers
#   ./run.sh open     only the setup and four days. Then vote at http://localhost:8080
#   ./run.sh finish   the other six days, the count and the checkers
#   ./run.sh proofs   the ProVerif proofs
#   ./run.sh clean    remove the election and all its data
set -eu
cd "$(dirname "$0")"
dc() { docker compose --progress quiet "$@"; }
tool() { dc run --rm "$@"; }
step() { printf '\n--- %s\n' "$1"; }

if [ ! -f .env ]; then
  umask 077
  for k in SERVICE_KEY DB_PASSWORD HSM_PIN; do echo "$k=$(od -An -N20 -tx1 /dev/urandom | tr -d ' \n')"; done > .env
fi
mkdir -p out

open() {
  step "start 5 auditors, 12 key-holders, 3 mixers, the log, the ballot box and 6 databases"
  dc build log printer web
  dc up -d
  step "setup: the parties make their keys together, and the cards are printed"
  tool election setup
  step "days 1 to 4"
  tool election vote 4
}

finish() {
  step "auditor 2 goes down for days 5 to 8"
  dc stop auditor2 auditor2-db
  tool election vote 8
  step "auditor 2 is back for days 9 and 10"
  dc start auditor2-db auditor2
  tool election vote 10
  tool election close

  step "six of the twelve key-holders are gone: the count must refuse"
  dc stop holder1 holder2 holder3 holder4 holder5 holder6
  if tool election count; then echo "FAIL: six key-holders could count"; exit 1; fi
  step "one comes back, which makes seven"
  dc start holder6
  tool election count
  dc start holder1 holder2 holder3 holder4 holder5

  step "two separate checkers read the public record"
  tool election export
  java=$(tool check-java check /out/record.json) || { echo "$java"; exit 1; }
  echo "$java"
  go=$(tool check-go /check /out/record.json) || { echo "$go"; exit 1; }
  echo "$go" | sed '$d'
  j=$(echo "$java" | tail -1 | tr -d '\r'); g=$(echo "$go" | tail -1 | tr -d '\r')
  same=$(dc exec -T web node -e 'require("assert").deepStrictEqual(...process.argv.slice(1).map((x) => JSON.parse(x)))' "$j" "$g" 2>&1) || { echo "FAIL: the checkers differ: $same"; exit 1; }
  echo "both checkers give the same result"

  step "copies of the record that someone changed: both checkers must refuse"
  for f in changed-body dropped-ballot changed-result; do
    for c in "check-java check" "check-go /check"; do
      if o=$(tool $c /out/$f.json); then echo "FAIL: $c accepted $f"; exit 1; fi
      echo "$f, ${c%% *}: $(echo "$o" | grep FAIL)"
    done
  done
  step "done. Alert emails are at http://localhost:8025"
}

case "${1:-all}" in
  all) open; finish ;;
  open) open ;;
  finish) finish ;;
  proofs) dc build proofs; tool proofs ;;
  clean) dc --profile tools down -v ;;
  *) sed -n '2,8p' "$0"; exit 2 ;;
esac
