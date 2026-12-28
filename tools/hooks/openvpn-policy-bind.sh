#!/bin/sh
# Example OpenVPN hook for policy:bind:<ip> (CLAUDE-policy.md Add 6).
#   server.conf:  script-security 2
#                 client-connect    /usr/local/lib/simple-dns/openvpn-policy-bind.sh
#                 client-disconnect /usr/local/lib/simple-dns/openvpn-policy-bind.sh
# The user is the certificate's common name. The TTL bounds what a missed
# disconnect can leave behind; set it to the longest session you allow.
POLICY_BIND=${POLICY_BIND:-/usr/local/bin/policy-bind}
TTL=${POLICY_BIND_TTL:-86400}

rc=0
for ip in "$ifconfig_pool_remote_ip" "$ifconfig_pool_remote_ip6"; do
    [ -n "$ip" ] || continue
    case "$script_type" in
    client-connect)
        "$POLICY_BIND" add "$ip" --ttl "$TTL" --user "$common_name" --source vpn || rc=1
        ;;
    client-disconnect)
        "$POLICY_BIND" remove "$ip" || rc=1
        ;;
    esac
done
exit $rc
