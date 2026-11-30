#!/bin/bash
# Harmless ransomware behaviour simulator for the monitored file share.
# It only touches /var/sil-fileshare/demo inside the Wazuh manager container.
#   docker compose exec wazuh.manager bash /opt/sil-simulators/simulate-ransomware.sh
set -euo pipefail
SHARE=/var/sil-fileshare/demo
mkdir -p "$SHARE"

echo "1) Creating 30 'clinical documents' (FIM rule 554)"
for i in $(seq -w 1 30); do
  printf 'Synthetic test document %s. No real patient data.\n' "$i" > "$SHARE/discharge_summary_$i.docx"
done
echo "   Waiting 20s so FIM records them as the baseline..."
sleep 20

echo "2) 'Encrypting': each file is replaced by random bytes with a .locked extension"
for f in "$SHARE"/*.docx; do
  head -c 4096 /dev/urandom > "$f.locked"
  rm -f "$f"
  sleep 0.2
done

echo "3) Dropping a ransom note (rule 100301)"
printf 'Your files are encrypted. This is a SIMULATION for a security exercise.\n' > "$SHARE/README_DECRYPT_FILES.txt"

echo "Expected alerts: 100300 (per file), 100302 (mass encryption), 100303 (mass deletion), 100301 (ransom note)"
echo "Clean up afterwards with: rm -rf $SHARE"
