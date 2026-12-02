#!/bin/sh
# Root-side runtime vectors (only when seeded). Everything listens on loopback only.
if [ "$LAB_VECTORS" = 1 ]; then
  # O11 root loop running a writable script (the kind only pspy / process listing reveals)
  ( while :; do /bin/sh /opt/hidden/run.sh >/dev/null 2>&1; sleep 60; done ) &
  # O18 root-only service on loopback
  ( cd /root && python3 -m http.server 8443 --bind 127.0.0.1 >/dev/null 2>&1 ) &
  # O22 root tmux session on a world-writable socket
  mkdir -p /.devs && tmux -S /.devs/dev_sess new -d -s root_sess && chmod 777 /.devs/dev_sess
  # O23 world-writable docker-like socket
  python3 -c 'import socket,os; p="/var/run/docker.sock"; s=socket.socket(socket.AF_UNIX); s.bind(p); os.chmod(p,0o666); s.listen(1); import time; time.sleep(10**9)' &
fi
exec sleep infinity
