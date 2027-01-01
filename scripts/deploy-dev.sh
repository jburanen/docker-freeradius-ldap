#!/usr/bin/env bash
# Deploy a commit to the development host: build it there, start it, check it,
# and go back to the previous version if a check fails.
#
# Usage: scripts/deploy-dev.sh [branch, tag or commit]   (default: HEAD)
#
# The commit must be on GitHub: the host fetches it from there. Changes that are
# not committed are not deployed.
#
# Here: copy deploy/dev-host.env.example to deploy/dev-host.env (git-ignored).
# On the host: a git clone with a .env whose COMPOSE_FILE includes
# docker-compose.build.yml, after docker-compose.yml or, without the web panel,
# docker-compose.headless.yml. An account to test with goes into .env.check there
# (git-ignored, chmod 600, values without quotes). Without it, the checks only
# show that the server answers, not that a good password gets in:
#   CHECK_USER=someone-in-the-admin-group
#   CHECK_PASSWORD=...
# Headless, there is no panel to check: that account is only tried with RADIUS,
# and DEV_URL is not used.
#
# Going back restores the code and images, not the stored rules and clients.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="$ROOT/deploy/dev-host.env"
die() { echo "$*" >&2; exit 1; }

(( $# <= 1 )) || die "usage: $0 [branch, tag or commit]"
[[ "${1:-}" != -* ]] || die "usage: $0 [branch, tag or commit]"
[[ -f "$ENV_FILE" ]] || die "missing $ENV_FILE (copy dev-host.env.example)"
# shellcheck disable=SC1090
source "$ENV_FILE"
: "${DEV_SSH_HOST:?}" "${DEV_DEPLOY_DIR:?}" "${DEV_SSH_BIN:=ssh}" "${DEV_URL:=}"

cd "$ROOT"
git fetch -q origin
sha=$(git rev-parse -q --verify "${1:-HEAD}^{commit}") || die "no such commit: $1"
[[ -n $(git branch -r --contains "$sha") ]] || die "${sha:0:7} is not on GitHub: push it first"
if [[ -n $(git status --porcelain --untracked-files=no) ]]; then
  echo "note: your uncommitted changes are not deployed"
fi
echo "deploying $(git log -1 --format='%h %s' "$sha")"

said=$(mktemp)
trap 'rm -f "$said"' EXIT
"$DEV_SSH_BIN" -o BatchMode=yes -o ConnectTimeout=10 "$DEV_SSH_HOST" \
  "bash -s -- $sha $(printf '%q' "$DEV_DEPLOY_DIR")" <<'ON_THE_HOST' | tee "$said"
set -euo pipefail
IMAGES=(freeradius-ldap freeradius-ldap-admin)
LOG=$(mktemp)
trap 'rm -f "$LOG"' EXIT

quiet() { "$@" > "$LOG" 2>&1 < /dev/null || { tail -n 30 "$LOG" >&2; return 1; }; }

# By service: the container had another name in 1.8.1 and older.
admin() { docker compose ps -q radius-admin < /dev/null; }

# radiusd runs, and unless it is headless, the panel answers and the account in
# .env.check can sign in.
check_panel() {
  docker exec -i "${CHECK[@]}" "$(admin)" python - <<'PY'
import http.cookiejar, json, os, re, subprocess, sys, time
import urllib.parse, urllib.request

URL = "http://127.0.0.1:8080"
user, password = os.environ.get("CHECK_USER"), os.environ.get("CHECK_PASSWORD")


def check():
    r = subprocess.run([sys.executable, "/app/ctl.py", "status"], input="{}",
                       capture_output=True, text=True, timeout=20)
    status = json.loads(r.stdout)["data"]
    if not status["running"]:
        raise ValueError("radiusd is not running")
    if not status.get("ui", True):  # older versions always have a panel
        return "radiusd runs, headless"
    web = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    page = web.open(URL + "/login", timeout=10).read().decode()
    if not user:
        return "the panel answers"
    data = {"_csrf": re.search(r'name="_csrf" value="(\w+)"', page)[1],
            "username": user, "password": password}
    page = web.open(URL + "/login", urllib.parse.urlencode(data).encode(), timeout=20)
    if "Log out" not in page.read().decode():
        raise ValueError(f"{user} cannot sign in to the panel")
    return f"{user} can sign in to the panel"


end = time.monotonic() + 40
while True:
    try:
        print("ok:", check())
        break
    except Exception as exc:
        if time.monotonic() > end:
            sys.exit(f"FAILED: {type(exc).__name__}: {exc}")
        time.sleep(2)
PY
}

# The answer of the RADIUS server to the account in .env.check, with a wrong
# password if $1 is "wrong". Secrets go through stdin, so that no process list
# shows them.
ask_radius() {
  docker exec -i "${CHECK[@]}" -e WRONG="$1" "$(admin)" python - <<'PY' |
import ipaddress, json, os, subprocess, sys
r = subprocess.run([sys.executable, "/app/ctl.py", "export"], input='{"secrets": true}',
                   capture_output=True, text=True, timeout=20)
here = ipaddress.ip_address("127.0.0.1")
found = [(net.prefixlen, c["secret"]) for c in json.loads(r.stdout)["data"]["clients"]
         if c.get("enabled", True) for cidr in c["cidrs"]
         if here in (net := ipaddress.ip_network(cidr, strict=False))]
print(max(found)[1] if found else "")
password = os.environ.get("CHECK_PASSWORD", "none")
if os.environ["WRONG"] == "wrong":
    password = "not-" + password
quote = lambda v: '"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"'
print(f'User-Name = {quote(os.environ.get("CHECK_USER", "deploy-check"))}, '
      f'User-Password = {quote(password)}, Message-Authenticator = 0x00')
PY
    docker exec -i freeradius sh -c '
      IFS= read -r secret; [ -n "$secret" ] || { echo no-client; exit; }
      umask 077; f=$(mktemp); printf "%s\n" "$secret" > "$f"
      /opt/bin/radclient -x -r 2 -t 5 -S "$f" 127.0.0.1:1812 auth 2>&1 |
        grep -o "Received Access-[A-Z][a-z]*" | head -n 1
      rm -f "$f"'
}

check_radius() {
  local want=$1 how=$2 answer="" i
  for i in 1 2 3 4 5; do
    answer=$(ask_radius "$how") || answer="an error"
    if [[ "$answer" == no-client ]]; then
      echo "skipped: no client profile includes 127.0.0.1, so RADIUS was not asked"
      return 0
    fi
    if [[ "$answer" == "Received $want" ]]; then
      echo "ok: RADIUS answers ${answer#Received } to a $how password"
      return 0
    fi
    sleep "$i"
  done
  echo "FAILED: RADIUS gave ${answer:-no answer} to a $how password, not $want" >&2
  return 1
}

check() {
  check_panel || return 1
  if (( ${#CHECK[@]} )); then check_radius Access-Accept good || return 1; fi
  check_radius Access-Reject wrong
}

go_back() {
  echo "going back to ${before:0:7}" >&2
  git checkout -q --detach "$before"
  local image
  for image in "${IMAGES[@]}"; do docker tag "$image:previous" "$image:dev"; done
  if quiet docker compose up -d --no-build && check; then
    echo "the previous version is running again" >&2
  else
    echo "the previous version fails too: look at the host" >&2
  fi
}

main() {
  local sha=$1 before image service
  cd "$2"
  exec 9> .git/deploy.lock
  flock -n 9 || { echo "another deployment is running" >&2; exit 1; }
  CHECK=()
  if [[ -f .env.check ]]; then CHECK=(--env-file .env.check); fi
  [[ -z $(git status --porcelain --untracked-files=no) ]] \
    || { echo "files were changed on the host:" >&2; git status -s -uno >&2; exit 1; }
  before=$(git rev-parse HEAD)
  git fetch -q --prune origin
  git cat-file -e "$sha^{commit}"

  # What runs now, to go back to.
  for image in "${IMAGES[@]}"; do docker tag "$image:dev" "$image:previous"; done

  git checkout -q --detach "$sha"
  COMMIT=$(git rev-parse HEAD)
  export COMMIT
  echo "building"
  if ! quiet docker compose build; then
    git checkout -q --detach "$before"
    for image in "${IMAGES[@]}"; do docker tag "$image:previous" "$image:dev"; done
    echo "FAILED: the build. ${before:0:7} is still running" >&2
    exit 1
  fi
  echo "starting"
  if ! { quiet docker compose up -d --no-build && check; }; then
    for service in freeradius radius-admin; do
      echo "--- log of $service" >&2
      docker compose logs --no-log-prefix --tail 10 "$service" >&2 < /dev/null || true
    done
    go_back
    echo "FAILED: ${sha:0:7} was not deployed" >&2
    exit 1
  fi
  echo "deployed ${sha:0:7} (before: ${before:0:7})"
}

main "$@"
ON_THE_HOST

if [[ -n "$DEV_URL" ]] && ! grep -qx "ok: radiusd runs, headless" "$said"; then
  curl -fsS -m 15 -o /dev/null "$DEV_URL/login" \
    || die "it runs, but $DEV_URL does not answer from here"
  echo "ok: $DEV_URL"
fi
