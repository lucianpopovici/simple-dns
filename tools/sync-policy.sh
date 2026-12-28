#!/bin/sh
# Copy the active response policy of this instance to others (README, "Copying
# policy to other instances").
#
#   sync-policy.sh HOST[:PORT]...        each argument is a peer's Valkey
#
# The source is DNS_VALKEY_HOST/_PORT (default 127.0.0.1:6379); one
# DNS_VALKEY_PASSWORD serves the source and every peer. A peer that already has
# the same text active is left alone. Needs tools/policy-test (make
# policy-tools), or POLICY_TOOL naming it.
set -eu

if [ $# -eq 0 ]; then
    echo "usage: $0 HOST[:PORT]..." >&2
    exit 2
fi
tool=${POLICY_TOOL:-$(dirname "$0")/policy-test}

# No active version, or one that cannot be read whole, stops here: nothing is
# sent to any peer.
want=$("$tool" show active)

failed=0
for peer; do
    host=${peer%:*}
    port=6379
    case $peer in *:*) port=${peer##*:} ;; esac
    on_peer() { DNS_VALKEY_HOST=$host DNS_VALKEY_PORT=$port "$tool" "$@"; }
    if [ "$(on_peer show active 2>/dev/null)" = "$want" ]; then
        echo "$peer: up to date"
    elif out=$(printf '%s\n' "$want" | on_peer put -) &&
        ver=$(printf '%s\n' "$out" | sed -n 's/^stored version //p') &&
        on_peer activate "$ver"; then
        printf '%s\n' "$out" | sed '/^stored version /d' # warnings, if any
        echo "$peer: updated"
    else
        echo "$peer: FAILED" >&2
        failed=1
    fi
done
exit $failed
