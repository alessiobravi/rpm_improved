#!/bin/sh
# Wazuh active response: ask RPM Improved to block a source.
#
# Install on the Wazuh MANAGER:
#
#     cp rpm-ban.sh /var/ossec/active-response/bin/
#     chmod 750 /var/ossec/active-response/bin/rpm-ban.sh
#     chown root:wazuh /var/ossec/active-response/bin/rpm-ban.sh
#
# and give it somewhere to send and something to send with:
#
#     printf 'RPM_URL=https://rpm.example.net\nRPM_TOKEN=rpm_...\n' \
#       > /var/ossec/etc/rpm-ban.conf
#     chmod 640 /var/ossec/etc/rpm-ban.conf
#     chown root:wazuh /var/ossec/etc/rpm-ban.conf
#
# The token is made in the panel under API tokens with the "ban" scope
# and NOTHING else. That scope can block and clear an address and can
# do nothing else -- it cannot read a certificate, edit a host, or
# apply a configuration. Give a system outside this installation the
# smallest thing that does the job.
#
# Then in ossec.conf:
#
#     <command>
#       <name>rpm-ban</name>
#       <executable>rpm-ban.sh</executable>
#       <timeout_allowed>yes</timeout_allowed>
#     </command>
#
#     <active-response>
#       <command>rpm-ban</command>
#       <location>local</location>
#       <rules_id>110004,110005</rules_id>
#       <timeout>14400</timeout>
#     </active-response>
#
# 110004 is a critical attack, 110005 is one address attacking twenty
# times in a minute. Both are decisions a correlator can make and a
# single proxy cannot.
#
# Wazuh calls this with "add" when the rule fires and "delete" when the
# timeout expires, so the ban lifts by itself. RPM also gives every ban
# its own expiry, because a ban placed by an automated thing with no
# end is how a false positive becomes permanent.

set -u

CONF=${RPM_BAN_CONF:-/var/ossec/etc/rpm-ban.conf}
LOG=${RPM_BAN_LOG:-/var/ossec/logs/active-responses.log}

say() { printf '%s %s: %s\n' "$(date '+%Y/%m/%d %H:%M:%S')" "rpm-ban" "$1" >> "$LOG"; }

[ -r "$CONF" ] || { say "no configuration at $CONF"; exit 1; }
# shellcheck source=/dev/null
. "$CONF"
: "${RPM_URL:?RPM_URL is not set in $CONF}"
: "${RPM_TOKEN:?RPM_TOKEN is not set in $CONF}"

# Wazuh sends the alert as JSON on stdin for a 1.x-or-later AR, and the
# older form passes positional arguments. Read both so this works
# wherever it is dropped in.
INPUT=$(cat 2>/dev/null)

json_field() {
	printf '%s' "$INPUT" | sed -n 's/.*"'"$1"'"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -1
}

ACTION=$(json_field command)
[ -n "$ACTION" ] || ACTION=${1:-}
IP=$(json_field srcip)
[ -n "$IP" ] || IP=${3:-}
RULE=$(json_field id)
DESC=$(json_field description)

[ -n "$IP" ] || { say "no source address in the alert; nothing to do"; exit 0; }
case "$IP" in
	127.*|::1|10.*|192.168.*) say "refusing to act on $IP: it is not a public address"; exit 0 ;;
esac

case "$ACTION" in
	add)      PATH_=/api/v1/sources/ban ;;
	delete)   PATH_=/api/v1/sources/allow ;;
	*)        say "unknown action '${ACTION:-none}'"; exit 1 ;;
esac

REASON=${DESC:-"Wazuh active response"}
BODY=$(printf '{"value":"%s","duration":"4h","reason":"%s","rule":"wazuh rule %s"}' \
	"$IP" "$(printf '%s' "$REASON" | sed 's/"/\\"/g')" "${RULE:-unknown}")

CODE=$(curl -s -o /tmp/rpm-ban.out -w '%{http_code}' --max-time 10 \
	-X POST "$RPM_URL$PATH_" \
	-H "Authorization: Bearer $RPM_TOKEN" \
	-H 'Content-Type: application/json' \
	-H 'X-RPM-CSRF: 1' \
	--data "$BODY" 2>/dev/null)

case "$CODE" in
	200) say "$ACTION $IP (rule ${RULE:-unknown}) accepted" ;;
	401|403) say "$ACTION $IP refused: the token was rejected or lacks the ban scope" ;;
	*)   say "$ACTION $IP failed: HTTP ${CODE:-none} $(head -c 200 /tmp/rpm-ban.out 2>/dev/null)" ;;
esac
rm -f /tmp/rpm-ban.out
exit 0
