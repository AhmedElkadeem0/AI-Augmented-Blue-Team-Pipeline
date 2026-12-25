#!/bin/bash
# Creates one new Ubuntu lab VM. It never changes an existing VM.
# Internet (NAT) is attached only during installation, then removed.
set -euo pipefail
cd "$(dirname "$0")"
VM=blue-lab-ubuntu
ISO=${1:?usage: create_vm.sh path/to/ubuntu-24.04-live-server-amd64.iso}
if VBoxManage list vms | grep -q "^\"$VM\" "; then echo "$VM already exists. Nothing changed."; exit 1; fi
sed "s|__SSH_KEY__|$(cat secrets/id_ed25519.pub)|" user-data.template > secrets/user-data
VBoxManage createvm --name "$VM" --ostype Ubuntu24_LTS_64 --register || VBoxManage createvm --name "$VM" --ostype Ubuntu_64 --register
VBoxManage modifyvm "$VM" --memory 2048 --cpus 2 --vram 16 --graphicscontroller vmsvga --rtc-use-utc on --audio-enabled off \
  --nic1 nat --nic2 hostonly --host-only-adapter2 vboxnet0
DISK="$(VBoxManage showvminfo "$VM" --machinereadable | sed -n 's/^CfgFile="\(.*\)\/[^/]*"$/\1/p')/$VM.vdi"
VBoxManage createmedium disk --filename "$DISK" --size 20480
VBoxManage storagectl "$VM" --name SATA --add sata --controller IntelAhci --portcount 2
VBoxManage storageattach "$VM" --storagectl SATA --port 0 --device 0 --type hdd --medium "$DISK"
VBoxManage storageattach "$VM" --storagectl SATA --port 1 --device 0 --type dvddrive --medium emptydrive
VBoxManage unattended install "$VM" --iso="$ISO" --user=labadmin --full-user-name="Lab Admin" --user-password-file=secrets/password \
  --hostname=blue-lab-ubuntu.lab.local --no-install-additions --script-template=secrets/user-data --start-vm=headless
echo "Installing. The VM powers itself off when finished."
for _ in $(seq 240); do
  sleep 10
  state=$(VBoxManage showvminfo "$VM" --machinereadable | sed -n 's/^VMState="\(.*\)"/\1/p')
  [ "$state" = running ] || break
done
[ "$state" = poweroff ] || { echo "Stopped in state: $state"; exit 1; }
sleep 3
for port in $(VBoxManage showvminfo "$VM" --machinereadable | sed -n 's/^"SATA-\([0-9]*\)-0"=".*\.\(iso\|viso\)"$/\1/p'); do
  VBoxManage storageattach "$VM" --storagectl SATA --port "$port" --device 0 --type dvddrive --medium emptydrive --forceunmount
done
VBoxManage modifyvm "$VM" --nic1 none
VBoxManage startvm "$VM" --type headless
SSH="ssh -i secrets/id_ed25519 -o IdentitiesOnly=yes -o UserKnownHostsFile=secrets/known_hosts -o StrictHostKeyChecking=accept-new -o ConnectTimeout=5"
for _ in $(seq 36); do
  if $SSH labadmin@192.168.56.20 'hostname; systemctl is-active auditd ssh rsyslog'; then echo READY; exit 0; fi
  sleep 5
done
echo "VM started but SSH does not answer"; exit 1
