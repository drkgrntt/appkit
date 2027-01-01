#!/usr/bin/env bash
# Deploys apps to the home server, by hand: scripts/deploy.sh <app>...
#
# It refuses to start unless every named app's local HEAD is origin/main and that
# commit's test workflow passed. Then it deploys them one at a time and stops at
# the first failure. PROJECTS_DIR overrides where the local repos are.
set -euo pipefail

HOST=debian
APPS="desk job-tracker pipeline ledger"
PROJECTS_DIR="${PROJECTS_DIR:-$HOME/projects}"

die() {
	echo "deploy: $*" >&2
	exit 1
}

[ $# -gt 0 ] || die "usage: deploy.sh <app>...  (apps: $APPS)"

for app in "$@"; do
	case " $APPS " in
	*" $app "*) ;;
	*) die "unknown app '$app' (apps: $APPS)" ;;
	esac
done

# Check every app before touching the server.
shas=()
for app in "$@"; do
	dir="$PROJECTS_DIR/$app"
	[ -d "$dir/.git" ] || die "$app: no git repo at $dir"
	git -C "$dir" fetch --quiet origin main || die "$app: could not fetch origin/main"
	head=$(git -C "$dir" rev-parse HEAD)
	main=$(git -C "$dir" rev-parse origin/main)
	[ "$head" = "$main" ] || die "$app: local HEAD ${head:0:7} is not origin/main ${main:0:7}"
	# The newest run for this commit: a re-run that failed counts.
	run=$(cd "$dir" && gh run list --workflow test.yml --branch main --event push \
		--commit "$head" --limit 1 --json status,conclusion \
		--jq '.[] | .status + " " + .conclusion') || die "$app: could not ask GitHub about CI"
	[ -n "$run" ] || die "$app: no CI run for ${head:0:7}"
	[ "$run" = "completed success" ] || die "$app: CI for ${head:0:7} is '$run', not success"
	echo "$app: ${head:0:7} is on origin/main and passed CI"
	shas+=("$head")
done

i=0
for app in "$@"; do
	sha=${shas[$i]}
	i=$((i + 1))
	echo "== $app: deploying ${sha:0:7} on $HOST"
	# Every command that could read stdin gets /dev/null: stdin is this script.
	ssh "$HOST" bash -s -- "$app" "$sha" <<'REMOTE' || die "$app: deploy failed, stopping"
set -euo pipefail
app=$1
sha=$2
cd "$HOME/sites/$app"

git pull --ff-only </dev/null
now=$(git rev-parse HEAD)
if [ "$now" != "$sha" ]; then
	echo "server is at ${now:0:7} after pulling, not the checked ${sha:0:7}; nothing built" >&2
	exit 1
fi

# Only the PORT line is read. .env is never printed.
port=$(sed -n "s/^PORT=[\"']\{0,1\}\([0-9]\{1,5\}\)[\"']\{0,1\}[[:space:]]*$/\1/p" .env | tail -n 1)
if [ -z "$port" ]; then
	echo "no PORT=<number> line in .env" >&2
	exit 1
fi

since=$(date -u +%Y-%m-%dT%H:%M:%SZ)
docker compose up -d --build </dev/null

code=
for _ in $(seq 1 30); do
	code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "http://127.0.0.1:$port/login" </dev/null || true)
	[ "$code" = 200 ] && break
	sleep 2
done

logs=$(docker compose logs --no-color --since "$since" web </dev/null)
if [ "$code" != 200 ]; then
	echo "/login on port $port answered '$code', not 200. Last log lines:" >&2
	tail -n 40 <<<"$logs" >&2
	exit 1
fi
if grep -E 'ERROR|panic' <<<"$logs" >&2; then
	echo "errors in the logs since this deploy (above)" >&2
	exit 1
fi
echo "/login answers 200 and the logs are clean"
REMOTE
	echo "== $app: done"
done
