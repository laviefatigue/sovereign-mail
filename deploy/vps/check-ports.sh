#!/usr/bin/env bash
# Read-only host port auditor.
# Exits non-zero if any TCP listener binds a public address not marked 'yes' in /etc/sovereign-mail/ports.registry,
# or if forbidden legacy mail / internal frontdoor ports (465, 587, 993, 8088, 8089) bind on the host.
set -euo pipefail

REG="${1:-/etc/sovereign-mail/ports.registry}"
if [ ! -r "$REG" ]; then
  echo "ERROR: cannot read port registry $REG (run with sudo)" >&2
  exit 1
fi

bad=0
while read -r addr; do
  [ -n "$addr" ] || continue
  port="${addr##*:}"
  host="${addr%:*}"

  case "$port" in
    465|587|993|8088|8089)
      echo "FORBIDDEN-HOST-PORT $addr (must never be published on host)"
      bad=1
      continue
      ;;
  esac

  line="$(awk -v p="$port" '$1 == p && $1 !~ /^#/' "$REG")"
  case "$host" in
    127.0.0.1|\[::1\]|127.0.0.53*|127.0.0.54*)
      if [ -z "$line" ] && [ "$port" != "53" ]; then
        echo "UNLISTED-LOCAL $addr"
        bad=1
      else
        echo "ok-local $addr"
      fi
      continue
      ;;
  esac

  if [ -z "$line" ]; then
    echo "UNLISTED-PUBLIC $addr"
    bad=1
  elif ! awk '{print $4}' <<<"$line" | grep -qx 'yes'; then
    echo "NOT-PUBLIC-IN-REGISTRY $addr"
    bad=1
  else
    owner="$(awk '{print $3}' <<<"$line")"
    echo "ok-public $addr ($owner)"
  fi
done < <(ss -tlnH | awk '{print $4}' | sort -u)

exit "$bad"
