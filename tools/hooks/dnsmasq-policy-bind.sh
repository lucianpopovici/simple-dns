#!/bin/sh
# Example dnsmasq lease hook for policy:bind:<ip> (CLAUDE-policy.md Add 6).
#   dnsmasq.conf:  dhcp-script=/usr/local/lib/simple-dns/dnsmasq-policy-bind.sh
# dnsmasq calls it as: add|old|del MAC ADDRESS [HOSTNAME], with the lease length
# in the environment. DEVICES lists "mac user device role" per line; only listed
# hardware is bound, since a host name is whatever the client says it is.
POLICY_BIND=${POLICY_BIND:-/usr/local/bin/policy-bind}
DEVICES=${DEVICES:-/etc/simple-dns/devices}

action=$1
mac=$2
ip=$3

case "$action" in
del)
    exec "$POLICY_BIND" remove "$ip"
    ;;
add | old)
    line=$(awk -v m="$mac" 'tolower($1) == tolower(m) { print $2, $3, $4; exit }' "$DEVICES")
    # An unlisted device must not inherit the previous holder's identity.
    [ -n "$line" ] || exec "$POLICY_BIND" remove "$ip"
    read -r user device role <<EOF
$line
EOF
    ttl=${DNSMASQ_TIME_REMAINING:-3600}
    exec "$POLICY_BIND" add "$ip" --ttl "$ttl" --user "$user" --device "$device" \
        ${role:+--role "$role"} --source dhcp
    ;;
esac
