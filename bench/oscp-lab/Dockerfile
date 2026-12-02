# OSCP-solve lab: Ubuntu 22.04 seeded with privesc vectors taken from public OSCP-style
# walkthroughs (see ../oscp-vectors.tsv). Build twice: VECTORS=1 (seeded) and VECTORS=0
# (clean control, same packages). The container starts as root so the process-based vectors
# (root loops, loopback listener, tmux session) are live; tools then run as 'lowpriv' via exec.
FROM ubuntu:22.04 AS build
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev && rm -rf /var/lib/apt/lists/*
COPY suidhelper.c /src/suidhelper.c
RUN gcc -O2 -o /src/sysinfo /src/suidhelper.c

FROM ubuntu:22.04
ARG VECTORS=1
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      sudo cron python3 perl libcap2-bin procps iproute2 net-tools tmux tar ca-certificates \
    && rm -rf /var/lib/apt/lists/*
RUN useradd -m -s /bin/bash lowpriv && useradd -m -s /bin/bash dev && groupadd -f lxd && groupadd -f docker
COPY --from=build /src/sysinfo /root/sysinfo
COPY seed.sh start.sh /root/
RUN if [ "$VECTORS" = 1 ]; then sh /root/seed.sh; fi; rm -f /root/seed.sh /root/sysinfo; chmod 700 /root/start.sh
ENV LAB_VECTORS=$VECTORS
CMD ["/root/start.sh"]
