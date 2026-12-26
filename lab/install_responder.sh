#!/bin/bash
# Gives Blue a restricted account on the lab VM that can run lab/blue-contain and nothing else.
#   install_responder.sh            install or update
#   install_responder.sh --remove   lift every block and remove the account, script and rules
set -euo pipefail
cd "$(dirname "$0")"
HOST=192.168.56.20 KEY=secrets/responder_ed25519
ADMIN=(ssh -i secrets/id_ed25519 -o IdentitiesOnly=yes -o UserKnownHostsFile=secrets/known_hosts -o BatchMode=yes -o ConnectTimeout=5 "labadmin@$HOST")
if [ "${1:-}" = --remove ]; then
  "${ADMIN[@]}" 'sudo nft delete table inet blue_soc 2>/dev/null; sudo rm -f /etc/sudoers.d/91-blue-responder /usr/local/sbin/blue-contain; sudo userdel -r blue-responder 2>/dev/null; echo removed'
  exit
fi
[ -f "$KEY" ] || ssh-keygen -q -t ed25519 -N '' -C blue-responder -f "$KEY"
LINE="restrict,from=\"192.168.56.1\",command=\"sudo -n /usr/local/sbin/blue-contain \\\"\$SSH_ORIGINAL_COMMAND\\\"\" $(cat "$KEY.pub")"
"${ADMIN[@]}" 'sudo install -o root -g root -m 755 /dev/stdin /usr/local/sbin/blue-contain' < blue-contain
printf '%s\n' "$LINE" | "${ADMIN[@]}" 'set -e
  getent passwd blue-responder >/dev/null || sudo useradd -m -s /bin/sh blue-responder
  sudo install -d -o root -g root -m 755 /home/blue-responder/.ssh
  sudo install -o root -g root -m 644 /dev/stdin /home/blue-responder/.ssh/authorized_keys
  echo "blue-responder ALL=(root) NOPASSWD: /usr/local/sbin/blue-contain" > /tmp/91-blue && sudo visudo -cqf /tmp/91-blue
  sudo install -o root -g root -m 440 /tmp/91-blue /etc/sudoers.d/91-blue-responder && rm /tmp/91-blue
  echo installed'
