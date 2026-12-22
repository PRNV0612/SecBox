#!/bin/sh
# Generate harmless decoy documents so file-activity scenarios have realistic
# targets. Pure text/random bytes; no real user data.
set -e
D=/home/deploy/Documents
mkdir -p "$D"/reports "$D"/invoices "$D"/photos
for i in $(seq 1 40); do
  head -c $((2000 + i * 500)) /dev/urandom | base64 > "$D/reports/report_$i.txt"
  printf 'Invoice #%04d\nAmount: %d.00\nCustomer: Example Corp\n' "$i" $((i * 37)) > "$D/invoices/inv_$i.csv"
done
for i in $(seq 1 20); do head -c $((5000 + i * 1000)) /dev/urandom > "$D/photos/img_$i.jpg"; done
printf 'root:x:0:0:root:/root:/bin/bash\ndeploy:x:1000:1000::/home/deploy:/bin/bash\n' > "$D/backup_passwd.txt"
mkdir -p /home/deploy/.ssh && head -c 1600 /dev/urandom | base64 > /home/deploy/.ssh/id_rsa.decoy
echo "decoys ready: $(find "$D" -type f | wc -l) files"
