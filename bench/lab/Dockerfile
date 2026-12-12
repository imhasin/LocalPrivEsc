# Seeded privesc lab: Ubuntu 22.04 with 15 known vectors for user 'lowpriv'.
# Build twice: VECTORS=1 (seeded) and VECTORS=0 (clean control, same packages).
FROM ubuntu:22.04
ARG VECTORS=1
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      sudo cron python3 perl libcap2-bin procps iproute2 net-tools nfs-common ca-certificates \
    && rm -rf /var/lib/apt/lists/*
RUN useradd -m -s /bin/bash lowpriv && groupadd -f docker
COPY seed.sh /root/seed.sh
RUN if [ "$VECTORS" = 1 ]; then sh /root/seed.sh; fi; rm -f /root/seed.sh
USER lowpriv
WORKDIR /home/lowpriv
