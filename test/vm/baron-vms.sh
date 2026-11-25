#!/usr/bin/env bash
# Disposable Ubuntu 24.04 test VMs for Baron Frappe Manager (KVM/libvirt, qemu:///system, default NAT network).
#
#   test/vm/baron-vms.sh create        download+verify the cloud image, create both VMs, wait for cloud-init, snapshot "clean"
#   test/vm/baron-vms.sh create-2204   (Phase 4d.0) also create baron-test-2204 (Ubuntu 22.04 + Docker) with snapshot "clean"
#   test/vm/baron-vms.sh create-build  (Phase 4d) also create baron-test-build (Ubuntu 24.04 + Docker, 8 GB, 4 vCPU, 80 GB)
#   test/vm/baron-vms.sh reset [vm]    revert VM(s) to the "clean" snapshot (repeatable tests)
#   test/vm/baron-vms.sh status        state + IP of each VM
#   test/vm/baron-vms.sh env           print BARON_VM_* variables for the VM integration tests
#   test/vm/baron-vms.sh destroy       delete both VMs and their volumes (asks for confirmation)
#
# VMs (only these names are ever touched):
#   baron-test-docker  Docker Engine installed from Docker's official apt repository (independent of Baron)
#   baron-test-clean   no Docker — target for Baron's "Install Docker" flow
#   baron-test-2204    Ubuntu 22.04 (host Python 3.10) + Docker — OS/Docker compatibility of baron-helper (optional)
#   baron-test-build   Ubuntu 24.04 + Docker, 8 GB / 4 vCPU / 80 GB — Frappe image builds (Phase 4d). Reset only when named
#                      explicitly (`reset baron-test-build`), so the other suites never wait for it.
# Both: user "baron" (sudo REQUIRES a password), SSH key login only, 4 GB RAM, 2 vCPU, 30 GB disk.
# Keys/passwords: ~/.local/share/baron-test-vms (0700). Nothing is written to ~/.ssh.
# Each VM's ed25519 host key is generated here and injected via cloud-init: its fingerprint is the out-of-band reference.
set -euo pipefail

CONN="qemu:///system"
POOL="default"
STATE="${BARON_VM_STATE:-$HOME/.local/share/baron-test-vms}"
IMG_URL="https://cloud-images.ubuntu.com/noble/current"
IMG_NAME="noble-server-cloudimg-amd64.img"
BASE_VOL="baron-noble-base.qcow2"
JAMMY_URL="https://cloud-images.ubuntu.com/jammy/current"
JAMMY_IMG="jammy-server-cloudimg-amd64.img"
JAMMY_VOL="baron-jammy-base.qcow2"
v() { virsh -c "$CONN" "$@"; }
VMS=(baron-test-docker baron-test-clean)
# The 22.04 VM joins reset/status/env only once it exists.
v dominfo baron-test-2204 >/dev/null 2>&1 && VMS+=(baron-test-2204)
ALL=("${VMS[@]}")
v dominfo baron-test-build >/dev/null 2>&1 && ALL+=(baron-test-build)

ensure_state() {
  install -d -m 0700 "$STATE"
  [ -f "$STATE/id_ed25519" ] || ssh-keygen -q -t ed25519 -N '' -C baron-test-vms -f "$STATE/id_ed25519"
  [ -f "$STATE/sudo_password" ] || (umask 077; openssl rand -base64 18 | tr -d '/+=' > "$STATE/sudo_password")
}

fetch_image() { # [$1 url, $2 image, $3 base volume] — defaults: Ubuntu 24.04
  local IMG_URL=${1:-$IMG_URL} IMG_NAME=${2:-$IMG_NAME} BASE_VOL=${3:-$BASE_VOL}
  local d="$STATE/image"; install -d -m 0700 "$d"
  if [ ! -f "$d/$IMG_NAME.verified" ]; then
    echo "== downloading $IMG_NAME + SHA256SUMS(.gpg)"
    curl -fsSL --proto '=https' -o "$d/SHA256SUMS.$IMG_NAME" "$IMG_URL/SHA256SUMS"
    curl -fsSL --proto '=https' -o "$d/SHA256SUMS.$IMG_NAME.gpg" "$IMG_URL/SHA256SUMS.gpg"
    if [ -f /usr/share/keyrings/ubuntu-cloudimage-keyring.gpg ]; then
      gpgv --keyring /usr/share/keyrings/ubuntu-cloudimage-keyring.gpg "$d/SHA256SUMS.$IMG_NAME.gpg" "$d/SHA256SUMS.$IMG_NAME"
      echo "== SHA256SUMS signature OK (Ubuntu cloud image key)"
    else
      echo "!! ubuntu-cloudimage-keyring not found; checksum only"
    fi
    curl -fL --proto '=https' -o "$d/$IMG_NAME" "$IMG_URL/$IMG_NAME"
    (cd "$d" && grep " \*\?$IMG_NAME\$" "SHA256SUMS.$IMG_NAME" | sha256sum -c -)
    touch "$d/$IMG_NAME.verified"
  fi
  if ! v vol-info --pool "$POOL" "$BASE_VOL" >/dev/null 2>&1; then
    echo "== uploading base image to libvirt pool"
    local size; size=$(stat -c %s "$d/$IMG_NAME")
    v vol-create-as "$POOL" "$BASE_VOL" "$size" --format qcow2 >/dev/null
    v vol-upload --pool "$POOL" "$BASE_VOL" "$d/$IMG_NAME"
  fi
}

hostkey() { # $1 vm — pre-generated ed25519 host key, so its fingerprint is known out-of-band (like a provider console)
  [ -f "$STATE/$1-hostkey" ] || ssh-keygen -q -t ed25519 -N '' -C "$1" -f "$STATE/$1-hostkey"
}

user_data() { # $1 = vm name, $2 = with docker (1/0)
  local hash; hash=$(openssl passwd -6 "$(cat "$STATE/sudo_password")")
  hostkey "$1"
  cat <<EOF
#cloud-config
hostname: $1
ssh_pwauth: false
ssh_keys:
  ed25519_private: |
$(sed 's/^/    /' "$STATE/$1-hostkey")
  ed25519_public: $(cut -d' ' -f1,2 "$STATE/$1-hostkey.pub")
disable_root: true
users:
  - name: baron
    groups: [sudo]
    shell: /bin/bash
    lock_passwd: false
    passwd: '$hash'
    ssh_authorized_keys:
      - $(cat "$STATE/id_ed25519.pub")
package_update: false
EOF
  if [ "$2" = 1 ]; then
    cat <<'EOF'
runcmd:
  - [bash, -c, "set -e; apt-get update; apt-get install -y ca-certificates curl; install -m 0755 -d /etc/apt/keyrings; curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc; chmod a+r /etc/apt/keyrings/docker.asc; echo \"deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo $VERSION_CODENAME) stable\" > /etc/apt/sources.list.d/docker.list; apt-get update; apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin; usermod -aG docker baron"]
EOF
  fi
}

create_vm() { # $1 name, $2 docker flag, [$3 base volume, $4 osinfo, $5 memory MiB, $6 vcpus, $7 disk]
  local name=$1 base=${3:-$BASE_VOL} osinfo=${4:-ubuntu24.04} mem=${5:-4096} cpus=${6:-2} disk=${7:-30G}
  if v dominfo "$name" >/dev/null 2>&1; then echo "== $name exists"; return; fi
  echo "== creating $name"
  local seed="$STATE/$name-seed"; rm -rf "$seed"; install -d -m 0700 "$seed"
  user_data "$name" "$2" > "$seed/user-data"
  printf 'instance-id: %s\nlocal-hostname: %s\n' "$name-$(date +%s)" "$name" > "$seed/meta-data"
  xorriso -as mkisofs -quiet -output "$seed/seed.iso" -volid cidata -joliet -rock "$seed/user-data" "$seed/meta-data"
  v vol-create-as "$POOL" "$name.qcow2" "$disk" --format qcow2 --backing-vol "$base" --backing-vol-format qcow2 >/dev/null
  v vol-create-as "$POOL" "$name-seed.iso" "$(stat -c %s "$seed/seed.iso")" --format raw >/dev/null
  v vol-upload --pool "$POOL" "$name-seed.iso" "$seed/seed.iso"
  local pooldir; pooldir=$(v pool-dumpxml "$POOL" | sed -n 's:.*<path>\(.*\)</path>.*:\1:p' | head -1)
  virt-install --connect "$CONN" --name "$name" --memory "$mem" --vcpus "$cpus" --osinfo "$osinfo" \
    --disk "path=$pooldir/$name.qcow2,format=qcow2,bus=virtio" \
    --disk "path=$pooldir/$name-seed.iso,device=cdrom" \
    --network network=default,model=virtio --graphics none --noautoconsole --import >/dev/null
}

ip_of() { v domifaddr "$1" --source lease 2>/dev/null | awk '/ipv4/ {split($4,a,"/"); print a[1]; exit}'; }

ssh_vm() { # $1 vm, rest = command
  local ip; ip=$(ip_of "$1"); shift
  ssh -i "$STATE/id_ed25519" -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=5 \
      -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR "baron@$ip" "$@"
}

wait_ready() { # $1 vm
  echo -n "== waiting for $1 (cloud-init)"
  for _ in $(seq 1 120); do
    if [ -n "$(ip_of "$1")" ] && ssh_vm "$1" 'cloud-init status --wait >/dev/null 2>&1; cloud-init status' 2>/dev/null | grep -qE 'done|disabled'; then
      echo " ready ($(ip_of "$1"))"; return
    fi
    echo -n "."; sleep 5
  done
  echo; echo "!! $1 not ready"; exit 1
}

snapshot_clean() { # $1 vm — shut down for a consistent internal snapshot, then start again
  v snapshot-info "$1" clean >/dev/null 2>&1 && { echo "== $1 already has snapshot 'clean'"; return; }
  ssh_vm "$1" 'sudo -n true 2>/dev/null; true' >/dev/null || true
  v shutdown "$1" >/dev/null
  for _ in $(seq 1 60); do v domstate "$1" | grep -q 'shut off' && break; sleep 2; done
  # Detach the cloud-init seed so reverts do not re-run user-data with a new instance id.
  local cd; cd=$(v domblklist "$1" | awk '/seed\.iso/ {print $1}')
  [ -n "$cd" ] && v change-media "$1" "$cd" --eject --config >/dev/null 2>&1 || true
  v snapshot-create-as "$1" clean "clean state for Baron tests" >/dev/null
  echo "== $1: snapshot 'clean' created"
  v start "$1" >/dev/null
}

case "${1:-}" in
  create)
    ensure_state; fetch_image
    create_vm baron-test-docker 1
    create_vm baron-test-clean 0
    for vm in "${VMS[@]}"; do wait_ready "$vm"; done
    ssh_vm baron-test-docker 'docker version --format "Docker {{.Server.Version}}"; docker compose version'
    for vm in "${VMS[@]}"; do snapshot_clean "$vm"; done
    for vm in "${VMS[@]}"; do wait_ready "$vm"; done
    ;;
  create-2204)
    ensure_state; fetch_image "$JAMMY_URL" "$JAMMY_IMG" "$JAMMY_VOL"
    create_vm baron-test-2204 1 "$JAMMY_VOL" ubuntu22.04
    wait_ready baron-test-2204
    ssh_vm baron-test-2204 'lsb_release -ds; python3 --version; docker version --format "Docker {{.Server.Version}}"; docker compose version'
    snapshot_clean baron-test-2204
    wait_ready baron-test-2204
    ;;
  create-build)
    ensure_state; fetch_image
    create_vm baron-test-build 1 "$BASE_VOL" ubuntu24.04 8192 4 80G
    wait_ready baron-test-build
    ssh_vm baron-test-build 'sudo -n true 2>/dev/null; lsb_release -ds; nproc; free -g | head -2; df -h / | tail -1; docker version --format "Docker {{.Server.Version}}"; docker buildx version'
    snapshot_clean baron-test-build
    wait_ready baron-test-build
    ;;
  reset)
    for vm in "${2:-${VMS[@]}}"; do
      [[ " ${ALL[*]} " == *" $vm "* ]] || { echo "refusing: $vm is not a Baron test VM"; exit 2; }
      echo "== reverting $vm to 'clean'"
      v snapshot-revert "$vm" clean --running --force >/dev/null
    done
    for vm in "${2:-${VMS[@]}}"; do wait_ready "$vm"; done
    ;;
  status)
    for vm in "${ALL[@]}"; do printf '%-20s %-10s %s\n' "$vm" "$(v domstate "$vm" 2>/dev/null || echo missing)" "$(ip_of "$vm")"; done
    ;;
  env)
    echo "BARON_VM_KEY=$STATE/id_ed25519"
    echo "BARON_VM_SUDO_PASSWORD_FILE=$STATE/sudo_password"
    echo "BARON_VM_DOCKER_IP=$(ip_of baron-test-docker)"
    echo "BARON_VM_CLEAN_IP=$(ip_of baron-test-clean)"
    echo "BARON_VM_DOCKER_FP=$(ssh-keygen -lf "$STATE/baron-test-docker-hostkey.pub" | awk '{print $2}')"
    echo "BARON_VM_CLEAN_FP=$(ssh-keygen -lf "$STATE/baron-test-clean-hostkey.pub" | awk '{print $2}')"
    if [[ " ${VMS[*]} " == *" baron-test-2204 "* ]]; then
      echo "BARON_VM_2204_IP=$(ip_of baron-test-2204)"
      echo "BARON_VM_2204_FP=$(ssh-keygen -lf "$STATE/baron-test-2204-hostkey.pub" | awk '{print $2}')"
    fi
    if [[ " ${ALL[*]} " == *" baron-test-build "* ]]; then
      echo "BARON_VM_BUILD_IP=$(ip_of baron-test-build)"
      echo "BARON_VM_BUILD_FP=$(ssh-keygen -lf "$STATE/baron-test-build-hostkey.pub" | awk '{print $2}')"
    fi
    ;;
  ssh)
    shift; vm=$1; shift; ssh_vm "$vm" "$@"
    ;;
  destroy)
    read -r -p "Delete VMs ${VMS[*]} and their disks? Type 'delete': " a; [ "$a" = delete ] || exit 1
    for vm in "${VMS[@]}"; do
      v destroy "$vm" >/dev/null 2>&1 || true
      v undefine "$vm" --snapshots-metadata --remove-all-storage >/dev/null 2>&1 || true
      v vol-delete --pool "$POOL" "$vm-seed.iso" >/dev/null 2>&1 || true
    done
    ;;
  *) sed -n '2,15p' "$0"; exit 1 ;;
esac
