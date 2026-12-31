#!/bin/sh
# Copy the active response policy of this instance to others, and check that
# they enforce it (README, "Copying policy to other instances").
#
#   sync-policy.sh PEER...        each argument is a peer's Valkey:
#                                 HOST, HOST:PORT, IPv6 or [IPv6]:PORT
#
# The source is DNS_VALKEY_HOST/_PORT (default 127.0.0.1:6379); one
# DNS_VALKEY_PASSWORD serves the source and every peer. A peer that already has
# the same text active is not written to, but is checked all the same. Exits
# non-zero if any peer could not be updated or does not enforce the policy.
# With DNS_VALKEY_TLS_CA the peers are reached over TLS too, unless
# DNS_VALKEY_PEER_TLS_CA names another CA file for them, or "none" (an SSH tunnel).
# Needs tools/policy-test (make policy-tools), or POLICY_TOOL naming it.
set -eu

if [ $# -eq 0 ]; then
    echo "usage: $0 PEER...   (HOST, HOST:PORT, IPv6 or [IPv6]:PORT)" >&2
    exit 2
fi
tool=${POLICY_TOOL:-$(dirname "$0")/policy-test}
peer_ca=${DNS_VALKEY_PEER_TLS_CA:-${DNS_VALKEY_TLS_CA:-}}
[ "$peer_ca" != none ] || peer_ca=''
wait=${POLICY_SYNC_WAIT:-5} # seconds for a peer's daemons to pick a version up

# No active version, or one that cannot be read whole, stops here: nothing is
# sent to any peer.
want=$("$tool" show active)
here=$("$tool" settings)
case $here in
"enabled 1"*) checked=1 ;;
*)
    checked=0
    echo "policy is off on this instance: copying without checking the peers" >&2
    ;;
esac

# With an instances line every instance needs a name of its own.
named=0
if printf '%s\n' "$want" | grep -q '^[[:space:]]*instances[[:space:]]'; then
    named=1
fi
instance_of() { printf '%s\n' "$1" | sed -n 's/^instance //p'; }
seen=" $(instance_of "$here") "

failed=0
problem() {
    echo "$peer: PROBLEM: $1" >&2
    failed=1
}

# The peer has the text; does it act on it?
check_peer() {
    if ! there=$(on_peer settings 2>/dev/null); then
        problem "its settings cannot be read"
        return
    fi
    case $there in
    "enabled 1"*) ;;
    *)
        problem "policy is not enabled there (config:policy_enabled)"
        return
        ;;
    esac
    for d in dnsd resolverd; do
        a=$(printf '%s\n' "$here" | sed -n "s/^default $d //p")
        b=$(printf '%s\n' "$there" | sed -n "s/^default $d //p")
        [ "$a" = "$b" ] || problem "the $d default is '$b' there, '$a' here"
    done
    if [ "$named" = 1 ]; then
        name=$(instance_of "$there")
        case $name:$seen in
        -:*) ;; # unset: the daemons' report says so
        *" $name "*) problem "config:policy_instance '$name' is also another instance's" ;;
        esac
        seen="$seen$name "
    fi
    if ! out=$(on_peer status --wait "$wait" 2>&1); then
        while IFS= read -r line; do
            problem "$line"
        done <<EOF
$out
EOF
    fi
}

for peer; do
    port=6379
    case $peer in
    \[*\]:*)
        host=${peer#\[}
        host=${host%%\]*}
        port=${peer##*\]:}
        ;;
    \[*\])
        host=${peer#\[}
        host=${host%\]}
        ;;
    *:*:*) host=$peer ;;
    *:*)
        host=${peer%:*}
        port=${peer##*:}
        ;;
    *) host=$peer ;;
    esac
    case $port in
    '' | *[!0-9]*)
        echo "$peer: FAILED: '$port' is not a port" >&2
        failed=1
        continue
        ;;
    esac
    on_peer() { DNS_VALKEY_TLS_CA=$peer_ca DNS_VALKEY_SENTINELS='' DNS_VALKEY_HOST=$host DNS_VALKEY_PORT=$port "$tool" "$@"; }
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
        continue
    fi
    if [ "$checked" = 1 ]; then
        check_peer
    fi
done
exit $failed
