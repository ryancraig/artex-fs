#!/usr/bin/env bash
# Verify the built Lantern container image for supply-chain safety and tools.
set -euo pipefail

IMAGE="${1:-infrashift/lantern:v0.1.0-dev}"

docker run --rm --network none --shm-size=1g --entrypoint /bin/sh "$IMAGE" -c '
  set -eu
  sha256sum /app/lantern /app/lantern-gate
  binary_strings=$(mktemp)
  trap "rm -f \"$binary_strings\"" EXIT HUP INT TERM
  strings /app/lantern > "$binary_strings"
  for m in verifyCaptcha tomicdd congdonglinux; do
    if grep -q "$m" "$binary_strings"; then
      echo "FOUND: $m"
      exit 1
    else
      status=$?
      if [ "$status" -ne 1 ]; then
        exit "$status"
      fi
      echo "absent: $m"
    fi
  done
  id
  node --version
  ssh -V
  openssl version
  playwright-mcp --version
  playwright-cli --version
  node -e "const {chromium}=require(\"/usr/local/lib/node_modules/@playwright/mcp/node_modules/playwright\"); (async()=>{const b=await chromium.launch({headless:true,args:[\"--no-sandbox\"]});const p=await b.newPage();await p.setContent(\"<title>ok</title>\");if(await p.title()!==\"ok\")process.exit(1);await b.close();console.log(\"browser: ok\")})().catch(e=>{console.error(e);process.exit(1)})"
  scan_output=$(nmap -sS -p 8787 127.0.0.1)
  printf "%s\n" "$scan_output" | tail -3
  ls -l /app/lantern /app/lantern-gate /app/start.sh /usr/bin/chromium
'
docker image inspect "$IMAGE" --format 'image id: {{.Id}}'
