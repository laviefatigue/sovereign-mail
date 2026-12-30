#!/usr/bin/env bash
# Resolve regional Amazon SES SMTP IPv4/IPv6 addresses and update nftables @ses_smtp4 / @ses_smtp6 sets.
# Fails closed without flushing existing sets if DNS resolution returns empty.
# Usage: sudo /opt/sovereign-mail-host/ses-allow.sh [aws-region]
set -euo pipefail

if [ -f /etc/sovereign-mail/ses.env ]; then
  # shellcheck source=/dev/null
  . /etc/sovereign-mail/ses.env
fi

REGION="${1:-${SES_REGION:-us-west-2}}"
if [[ ! "$REGION" =~ ^[a-z]{2}-[a-z]+-[0-9]+$ ]]; then
  echo "ERROR: invalid AWS region: $REGION" >&2
  exit 1
fi

ENDPOINT="email-smtp.${REGION}.amazonaws.com"

if command -v dig >/dev/null 2>&1; then
  V4="$(dig +short A "$ENDPOINT" | grep -E '^[0-9.]+$' | sort -u || true)"
  V6="$(dig +short AAAA "$ENDPOINT" | grep ':' | sort -u || true)"
else
  V4="$(getent ahostsv4 "$ENDPOINT" | awk '{print $1}' | grep -E '^[0-9.]+$' | sort -u || true)"
  V6="$(getent ahostsv6 "$ENDPOINT" | awk '{print $1}' | grep ':' | grep -v '^::ffff:' | sort -u || true)"
fi

if [ -z "$V4" ]; then
  echo "ERROR: no IPv4 addresses resolved for $ENDPOINT; leaving existing nftables sets untouched." >&2
  exit 1
fi

nft flush set inet sovereign_mail ses_smtp4
for addr in $V4; do
  nft add element inet sovereign_mail ses_smtp4 "{ $addr }"
done

nft flush set inet sovereign_mail ses_smtp6
for addr in $V6; do
  nft add element inet sovereign_mail ses_smtp6 "{ $addr }"
done

echo "$ENDPOINT: $(printf '%s\n' $V4 | wc -l) IPv4, $( [ -n "$V6" ] && printf '%s\n' $V6 | wc -l || echo 0 ) IPv6 allowed"
