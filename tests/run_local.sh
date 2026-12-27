#!/usr/bin/env bash
# Run tests/eval.sh without sudo and without internet, in a private network namespace
# (unshare -rn: we are "root" only inside it). It gets its own loopback with:
#   TCP 22, 80, 443 open    UDP 53 open
#   port 24 DROPPED, port 25 REJECTED (ICMP admin-prohibited), ports 100-199 DROPPED
# The google.fr items are skipped (no internet in here).
cd "$(dirname "$0")/.." || exit 1
exec unshare -rn bash -c '
ip link set lo up
for p in 22 80 443; do
    python3 -c "import socket,time; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((\"127.0.0.1\", $p)); s.listen(); time.sleep(3600)" &
done
python3 -c "import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((\"127.0.0.1\", 53))
while True:
    d, a = s.recvfrom(512)
    if len(d) >= 12: s.sendto(b\"ok\", a)" & # like a real DNS server: no reply to an invalid request
nft add table inet ft
nft add chain inet ft in "{ type filter hook input priority 0; }"
nft add rule inet ft in tcp dport { 24, 100-199 } drop
nft add rule inet ft in udp dport { 24, 100-199 } drop
nft add rule inet ft in tcp dport 25 reject with icmp type admin-prohibited
sleep 0.5
TARGET=127.0.0.1 REMOTE= SPEED_TARGET=127.0.0.1 SPEED_PORTS=100-199 tests/eval.sh
status=$?
kill $(jobs -p) 2>/dev/null
exit $status
'
