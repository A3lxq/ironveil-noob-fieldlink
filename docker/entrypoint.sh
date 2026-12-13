#!/bin/bash
set -e

: "${CTF_SECRET:?CTF_SECRET must be set}"
export CTF_SECRET

flag() { python3 /opt/generate_flags.py "$1"; }

SVC_PASSWORD="Fathom-Veil-9!"  # fixed/narrative -- same value fieldlinkd's CONFIG frame leaks, discoverable only by recovering the XOR key first

echo "[*] Initializing Ironveil Systems FieldLink unit..."

# --- Binary-patch flag 2 into the compiled fieldlinkd, now that -------
# --- CTF_SECRET is actually known (it wasn't at image-build time) -----
python3 - "$(flag 2)" <<'PYEOF'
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
chmod 755 /opt/fieldlinkd

# --- Linux account (also the SSH foothold) ------------------------------
if ! id svc_fieldlink &>/dev/null; then
    useradd -m -s /bin/bash svc_fieldlink
fi
echo "svc_fieldlink:${SVC_PASSWORD}" | chpasswd

mkdir -p /run/sshd

# --- svc_fieldlink's home: SSH foothold (flag 6) + privesc hint (flag 7) -
HOME_DIR="/home/svc_fieldlink"
echo "$(flag 6)" > "$HOME_DIR/user.txt"

cat << EOF > "$HOME_DIR/notes.txt"
To-do:
- Stop reusing the field-unit password for this account's own login.
- Ops gave me passwordless sudo on 'awk' ages ago so I can grep
  through log exports without bugging IT for root. Never got around
  to asking for anything narrower.

Flag 7: $(flag 7)
EOF
chown -R svc_fieldlink:svc_fieldlink "$HOME_DIR"
chmod 600 "$HOME_DIR/user.txt"
chmod 644 "$HOME_DIR/notes.txt"

# --- A root-only log, reachable via the 'awk' GTFOBins trick before ---
# --- going for a full root shell (flag 8) -------------------------------
mkdir -p /var/log
cat << EOF > /var/log/fieldlink_ops.log
[ops] field unit key rotation still pending change-control approval
[ops] svc_fieldlink password unchanged since provisioning

Flag 8: $(flag 8)
EOF
chown root:root /var/log/fieldlink_ops.log
chmod 600 /var/log/fieldlink_ops.log

# --- sudoers: svc_fieldlink may run 'awk' as root, no password ---------
cat << 'EOF' > /etc/sudoers.d/svc_fieldlink
svc_fieldlink ALL=(ALL) NOPASSWD: /usr/bin/awk
EOF
chmod 440 /etc/sudoers.d/svc_fieldlink

# --- Post-escalation checkpoint (flag 9) + final root flag (flag 10) --
mkdir -p /root
cat << EOF > /root/audit_notes.txt
This unit was flagged for the proprietary-crypto review the moment
Wren's engagement started. Nobody got to it before you did.

Flag 9: $(flag 9)
EOF
chmod 600 /root/audit_notes.txt

echo "$(flag 10)" > /root/root.txt
chmod 600 /root/root.txt

ssh-keygen -A

service ssh start
exec /opt/fieldlinkd
