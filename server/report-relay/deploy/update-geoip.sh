#!/usr/bin/env bash
set -euo pipefail

dir=${1:?cache directory required}
cd "$dir"
rm -f -- .changed
previous=$(readlink current || true)
stage=$(mktemp -d .geo-XXXXXXXX)
trap 'rm -rf -- "$stage" .next' EXIT

month=$(date -u +%Y-%m)
for candidate in "$month" "$(date -u -d "$month-01 -1 month" +%Y-%m)"; do
  version="dbip-$candidate"
  case "$previous" in
    "$version"|"$version"-*)
      if [ -r current/asn.mmdb ] && [ -r current/city.mmdb ]; then exit 0; fi ;;
  esac
  ok=1
  for kind in asn city; do
    if ! curl -q -fsSL --retry 2 --max-time 180 --max-filesize 134217728 \
       "https://download.db-ip.com/free/dbip-$kind-lite-$candidate.mmdb.gz" -o "$stage/$kind.gz" ||
       ! (ulimit -f 524288; gzip -dc "$stage/$kind.gz" > "$stage/$kind.mmdb"); then
      ok=0
      break
    fi
    rm "$stage/$kind.gz"
  done
  if [ "$ok" = 1 ] && /opt/evasion-report-relay/report-relay verify-geoip "$stage/asn.mmdb" "$stage/city.mmdb"; then
    changed=1
    if cmp -s "$stage/asn.mmdb" current/asn.mmdb && cmp -s "$stage/city.mmdb" current/city.mmdb; then
      changed=0
    fi
    version="$version-${stage##*-}"
    chmod 755 "$stage"
    chmod 644 "$stage/asn.mmdb" "$stage/city.mmdb"
    mv -- "$stage" "$version"
    ln -s "$version" .next
    mv -Tf .next current
    if [ "$changed" = 1 ]; then touch .changed; fi
    case "$previous" in dbip-????-??|dbip-????-??-????????)
      if [[ "$previous" != */* ]]; then rm -rf -- "$previous"; fi ;;
    esac
    exit 0
  fi
done
echo 'DB-IP Lite download failed; existing databases are unchanged' >&2
exit 1
