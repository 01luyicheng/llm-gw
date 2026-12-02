#!/bin/bash
set -u

GW_DIR=/opt/llm-gw
CONFIG=$GW_DIR/config.json
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

KEY=$(python3 -c "import json; print(json.load(open('$CONFIG'))['upstream_api_key'])")
TARGET="https://182.92.245.176:1920/v1/models"

fetch_api() {
  local repo=$1
  local path=$2
  local out=$3
  curl -sSLk --retry 2 --connect-timeout 8 --max-time 45 \
    "https://api.github.com/repos/$repo/contents/$path" -o "$TMP/api.json" || return
  python3 - "$TMP/api.json" "$out" <<'PY' || true
import base64, json, sys
try:
    data=json.load(open(sys.argv[1]))
    open(sys.argv[2], "wb").write(base64.b64decode(data["content"]))
except Exception:
    pass
PY
}

fetch_api "monosans/proxy-list" "proxies/http.txt" "$TMP/monosans_http.txt"
fetch_api "monosans/proxy-list" "proxies/socks5.txt" "$TMP/monosans_socks5.txt"
fetch_api "TheSpeedX/PROXY-List" "http.txt" "$TMP/speedx_http.txt"
fetch_api "TheSpeedX/PROXY-List" "socks5.txt" "$TMP/speedx_socks5.txt"
fetch_api "roosterkid/openproxylist" "HTTPS_RAW.txt" "$TMP/rooster_http.txt"
fetch_api "roosterkid/openproxylist" "SOCKS5_RAW.txt" "$TMP/rooster_socks5.txt"

grep -Eh '^[A-Za-z0-9_.:-]+:[0-9]+$' \
  "$TMP"/monosans_http.txt "$TMP"/speedx_http.txt "$TMP"/rooster_http.txt 2>/dev/null |
  sed 's#^#http://#' | sort -u > "$TMP/http.txt" || true

grep -Eh '^[A-Za-z0-9_.:-]+:[0-9]+$' \
  "$TMP"/monosans_socks5.txt "$TMP"/speedx_socks5.txt "$TMP"/rooster_socks5.txt 2>/dev/null |
  sed 's#^#socks5h://#' | sort -u > "$TMP/socks5.txt" || true

grep -Eh '^[A-Za-z0-9_.:-]+:[0-9]+$' \
  "$TMP"/proxifly_socks4.txt 2>/dev/null |
  sed 's#^#socks4a://#' | sort -u > "$TMP/socks4.txt" || true

cat "$TMP/http.txt" "$TMP/socks5.txt" "$TMP/socks4.txt" 2>/dev/null |
  shuf | head -n 3000 > "$TMP/all.txt"

[ -s "$TMP/all.txt" ] || { echo "proxy sources unavailable; keeping current pool"; exit 0; }

test_one() {
  proxy=$1
  code=$(curl -sk --connect-timeout 5 --max-time 14 \
    --proxy "$proxy" "$TARGET" \
    -H "Authorization: Bearer $KEY" -o /dev/null -w "%{http_code}" 2>/dev/null || true)
  [ "$code" = "200" ] && echo "$proxy"
}
export -f test_one
export TARGET KEY

xargs -P 120 -n 1 bash -c 'test_one "$@"' _ < "$TMP/all.txt" \
  > "$TMP/working.txt" 2>/dev/null || true

python3 - "$CONFIG" "$TMP/working.txt" <<'PY'
import json, os, sys
config_path, working_path = sys.argv[1:]
cfg = json.load(open(config_path))
working = []
seen = set()
for line in open(working_path):
    value = line.strip()
    if value and value not in seen:
        seen.add(value)
        working.append(value)

old = [x for x in cfg.get("egresses", []) if x != "direct"]
for value in old:
    if value not in seen and len(working) < 600:
        working.append(value)

cfg["egresses"] = ["direct"] + working[:600]
cfg["max_attempts"] = min(12, max(6, len(cfg["egresses"])))
cfg["wait_free_timeout"] = 120
tmp = config_path + ".tmp"
with open(tmp, "w") as fh:
    json.dump(cfg, fh, indent=1)
os.replace(tmp, config_path)
print("egresses:", len(cfg["egresses"]), "working:", len(working))
PY

curl -sk --max-time 10 -X POST http://127.0.0.1:8000/admin/reload \
  -H "Authorization: Bearer $(python3 -c "import json; print(json.load(open('$CONFIG'))['gateway_key'])")" \
  -o /dev/null
