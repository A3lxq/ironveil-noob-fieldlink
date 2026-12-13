#!/usr/bin/env bash
# remote-provision.sh — runs INSIDE the guest (invoked by provision.sh
# over SSH as ctfbuilder, with sudo). Native build: compiles the same
# fieldlinkd.c this box's own Docker build compiles, no Docker anywhere
# -- a direct translation of docker/entrypoint.sh. Idempotent.
#
# Flags are STATIC (same convention as every other VM on this
# platform): derived once from a fixed release secret at provisioning
# time, baked into this image -- not per-deployment-secret like the
# Docker build. Reuses the box's own real flags/generate_flags.py
# verbatim (scp'd in by provision.sh), so there's exactly one place
# the HMAC formula lives, not two.
set -euo pipefail

: "${RELEASE_SECRET:?RELEASE_SECRET must be passed in (never hardcode it here -- this script is public)}"
export CTF_SECRET="$RELEASE_SECRET"
SVC_PASSWORD="Fathom-Veil-9!"  # fixed/narrative -- same value fieldlinkd's CONFIG frame leaks (matches the Docker build exactly)

flag() { python3 /tmp/generate_flags.py "$1"; }

echo "[*] Initializing Ironveil Systems FieldLink unit..."

echo "== Compiling fieldlinkd =="
sudo gcc -O2 -o /opt/fieldlinkd /tmp/fieldlinkd.c -lssl -lcrypto
sudo strip /opt/fieldlinkd

echo "== Binary-patching flag 2 into the compiled fieldlinkd =="
sudo python3 - "$(flag 2)" <<'PYEOF'
import sys
real_flag = sys.argv[1].encode()
assert len(real_flag) == 15, f"flag must be exactly 15 bytes, got {len(real_flag)}"
placeholder = b"HLC{XXXXXXXXXX}"
with open("/opt/fieldlinkd", "rb") as f:
    data = f.read()
assert placeholder in data, "placeholder not found in binary -- build changed?"
data = data.replace(placeholder, real_flag)
with open("/opt/fieldlinkd", "wb") as f:
    f.write(data)
PYEOF
sudo chmod 755 /opt/fieldlinkd

echo "== svc_fieldlink account (also the SSH foothold) =="
sudo id -u svc_fieldlink >/dev/null 2>&1 || sudo useradd -m -s /bin/bash svc_fieldlink
echo "svc_fieldlink:${SVC_PASSWORD}" | sudo chpasswd

echo "== svc_fieldlink's home: SSH foothold (flag 6) + privesc hint (flag 7) =="
HOME_DIR="/home/svc_fieldlink"
flag 6 | sudo tee "$HOME_DIR/user.txt" >/dev/null

sudo tee "$HOME_DIR/notes.txt" >/dev/null <<EOF
To-do:
- Stop reusing the field-unit password for this account's own login.
- Ops gave me passwordless sudo on 'awk' ages ago so I can grep
  through log exports without bugging IT for root. Never got around
  to asking for anything narrower.

Flag 7: $(flag 7)
EOF
sudo chown -R svc_fieldlink:svc_fieldlink "$HOME_DIR"
sudo chmod 600 "$HOME_DIR/user.txt"
sudo chmod 644 "$HOME_DIR/notes.txt"

echo "== A root-only log, reachable via the 'awk' GTFOBins trick (flag 8) =="
sudo mkdir -p /var/log
sudo tee /var/log/fieldlink_ops.log >/dev/null <<EOF
[ops] field unit key rotation still pending change-control approval
[ops] svc_fieldlink password unchanged since provisioning

Flag 8: $(flag 8)
EOF
sudo chown root:root /var/log/fieldlink_ops.log
sudo chmod 600 /var/log/fieldlink_ops.log

echo "== sudoers: svc_fieldlink may run 'awk' as root, no password =="
echo "svc_fieldlink ALL=(ALL) NOPASSWD: /usr/bin/awk" | sudo tee /etc/sudoers.d/svc_fieldlink >/dev/null
sudo chmod 440 /etc/sudoers.d/svc_fieldlink

echo "== Post-escalation checkpoint (flag 9) + final root flag (flag 10) =="
sudo mkdir -p /root
sudo tee /root/audit_notes.txt >/dev/null <<EOF
This unit was flagged for the proprietary-crypto review the moment
Wren's engagement started. Nobody got to it before you did.

Flag 9: $(flag 9)
EOF
sudo chmod 600 /root/audit_notes.txt

flag 10 | sudo tee /root/root.txt >/dev/null
sudo chmod 600 /root/root.txt

echo "== systemd unit for fieldlinkd =="
sudo tee /etc/systemd/system/fieldlinkd.service >/dev/null <<EOF
[Unit]
Description=Ironveil FieldLink daemon
After=network.target

[Service]
Environment=CTF_SECRET=${RELEASE_SECRET}
ExecStart=/opt/fieldlinkd
Restart=always
User=root

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload
sudo systemctl enable fieldlinkd
sudo systemctl restart fieldlinkd

echo "== Enabling SSH password auth for svc_fieldlink only (everyone else stays key-only) =="
sudo tee /etc/ssh/sshd_config.d/90-svc-fieldlink-password-auth.conf >/dev/null <<'EOF'
Match User svc_fieldlink
    PasswordAuthentication yes
EOF
sudo chmod 644 /etc/ssh/sshd_config.d/90-svc-fieldlink-password-auth.conf
sudo sshd -t

# Same sshd socket-activation gotcha confirmed elsewhere on this
# platform: kill any stray listener before restarting, or roughly half
# of new connections can be served by a stale process running an old
# sshd_config.
sudo pkill -9 -f 'sshd: /usr/sbin/sshd -D \[listener\]' 2>/dev/null || true
sleep 1
sudo systemctl restart ssh
sudo systemctl enable ssh

echo "Done."
