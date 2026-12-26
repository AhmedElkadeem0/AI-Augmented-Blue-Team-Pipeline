#!/bin/sh
# Makes the lab VM send its logon, sudo and audit logs to Blue by syslog (TCP). Run: lab/forward_logs.sh [--remove]
# Only new lines are sent. If Blue is away the VM keeps up to 10,000 lines and never blocks a logon.
set -eu
cd "$(dirname "$0")"
VM=192.168.56.20 BLUE=192.168.56.1 FILE=/etc/rsyslog.d/60-blue.conf
on() { ssh -i secrets/id_ed25519 -o IdentitiesOnly=yes -o UserKnownHostsFile=secrets/known_hosts -o BatchMode=yes -o ConnectTimeout=5 "labadmin@$VM" "$@"; }
if [ "${1:-}" = --remove ]; then
  on "sudo rm -f $FILE && sudo systemctl restart rsyslog" </dev/null && echo "The VM no longer sends logs."; exit
fi
on "sudo tee $FILE >/dev/null && sudo rsyslogd -N1 2>&1 | grep -i error && { sudo rm -f $FILE; exit 1; }; sudo systemctl restart rsyslog" <<CONF
module(load="imfile")
ruleset(name="blue") {
  action(type="omfwd" target="$BLUE" port="5514" protocol="tcp" template="RSYSLOG_ForwardFormat"
         queue.type="LinkedList" queue.size="10000" queue.timeoutEnqueue="0" action.resumeRetryCount="-1" action.resumeInterval="5")
}
input(type="imfile" File="/var/log/audit/audit.log" Tag="audit" freshStartTail="on" ruleset="blue")
auth,authpriv.* call blue
CONF
echo "The VM sends its logs to $BLUE port 5514."
