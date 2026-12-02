#!/usr/bin/env bash
# End-to-end check of a built website image:
#   smoke.sh <image> [port]
# Starts the container, then checks the health endpoint, the page content,
# security headers, the 404 page, that it runs as non-root, and that the page
# has no inline scripts/styles (the CSP would block them).
set -euo pipefail

IMAGE=${1:?usage: smoke.sh <image> [port]}
PORT=${2:-18080}
VERSION=$(cat "$(dirname "$0")/../VERSION")
NAME=fw-gui-website-smoke-$$
BASE=http://127.0.0.1:${PORT}

cleanup() { docker rm -f "$NAME" > /dev/null 2>&1 || true; }
trap cleanup EXIT

docker run -d --name "$NAME" -p "${PORT}:8080" "$IMAGE" > /dev/null

for _ in $(seq 1 30); do
  curl -fsS "$BASE/healthz" > /dev/null 2>&1 && break
  sleep 0.5
done
if ! curl -fsS "$BASE/healthz" > /dev/null 2>&1; then
  echo "FAIL container did not become healthy"; docker logs "$NAME" 2>&1 | tail -20; exit 1
fi

fail=0
check() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; fail=1; fi; }

PAGE=$(curl -fsS "$BASE/")
HEADERS=$(curl -fsSI "$BASE/")

check "healthz returns ok"         '[ "$(curl -fsS "$BASE/healthz")" = "ok" ]'
check "home page 200"              '[ "$(curl -s -o /dev/null -w "%{http_code}" "$BASE/")" = 200 ]'
check "links to the demo"          'grep -q "https://demo.fw-gui.com/user_registration" <<< "$PAGE"'
check "shows site version"         'grep -q "v${VERSION}" <<< "$PAGE"'
check "hero headline"               'grep -q "See your VyOS firewall" <<< "$PAGE"'
check "feature cards"               '[ "$(grep -o "class=\"card[ \"]" <<< "$PAGE" | wc -l)" -ge 6 ]'
check "tour screenshots"            '[ "$(grep -o "role=\"tabpanel\"" <<< "$PAGE" | wc -l)" -ge 4 ]'
check "contact form present"       'grep -q "id=\"contact-form\"" <<< "$PAGE"'
check "no inline script"           '! grep -Eq "<script>|<script [^>]*>[^<]" <<< "$PAGE"'
check "no inline style"            '! grep -Eqi "<style|style=" <<< "$PAGE"'
check "CSP header"                 'grep -qi "^content-security-policy: default-src .self." <<< "$HEADERS"'
check "html revalidates"           'grep -qi "^cache-control: no-cache" <<< "$HEADERS"'
check "nosniff header"             'grep -qi "^x-content-type-options: nosniff" <<< "$HEADERS"'
check "no nginx version leak"      '! grep -Eqi "^server: nginx/[0-9]" <<< "$HEADERS"'
check "unknown path 404"           '[ "$(curl -s -o /dev/null -w "%{http_code}" "$BASE/nope")" = 404 ]'
check "404 page is ours"           'curl -s "$BASE/nope" | grep -q "Page not found"'
check "css served"                 'css=$(grep -Eo "/css/site[^\"]*\.css" <<< "$PAGE" | head -1); [ -n "$css" ] && curl -fsSI "$BASE$css" | grep -qi "immutable"'
check "runs as non-root"           '[ "$(docker exec "$NAME" id -u)" != 0 ]'

# Every local asset the page references must exist.
for path in $(grep -Eo '(src|href|data-full)="/[^"#]*"' <<< "$PAGE" | sed -E 's/^[a-z-]+="//; s/"$//' | sort -u); do
  check "asset $path" '[ "$(curl -s -o /dev/null -w "%{http_code}" "$BASE$path")" = 200 ]'
done

exit $fail
