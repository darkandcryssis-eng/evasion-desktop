#!/usr/bin/env bash
set -euo pipefail

dir=${1:?cache directory required}
cd "$dir"
previous=$(readlink current || true)
stage=$(mktemp -d .geo-XXXXXXXX)
trap 'rm -rf -- "$stage" .next' EXIT

month=$(date -u +%Y-%m)
for candidate in "$month" "$(date -u -d "$month-01 -1 month" +%Y-%m)"; do
  version="dbip-$candidate"
  if [ "$previous" = "$version" ]; then
    exit 0
  fi
  ok=1
  for kind in asn city; do
    if ! curl -fsSL --retry 2 --max-time 180 "https://download.db-ip.com/free/dbip-$kind-lite-$candidate.mmdb.gz" -o "$stage/$kind.gz" ||
       ! gzip -dc "$stage/$kind.gz" > "$stage/$kind.mmdb"; then
      ok=0
      break
    fi
    rm "$stage/$kind.gz"
  done
  if [ "$ok" = 1 ]; then
    chmod 755 "$stage"
    if [ -d "$version" ]; then
      rm -rf -- "$version"
    fi
    mv -- "$stage" "$version"
    ln -s "$version" .next
    mv -Tf .next current
    case "$previous" in dbip-????-??) rm -rf -- "$previous";; esac
    exit 0
  fi
done
echo 'DB-IP Lite download failed; existing databases are unchanged' >&2
exit 1
