#!/bin/sh
# Each block = one ground-truth vector (id matches bench/vectors.tsv)
set -e
# V01 sudo NOPASSWD on a GTFOBins binary
echo 'lowpriv ALL=(root) NOPASSWD: /usr/bin/find' > /etc/sudoers.d/lab && chmod 440 /etc/sudoers.d/lab
# V02 sudo env_keep LD_PRELOAD
echo 'Defaults env_keep += "LD_PRELOAD"' > /etc/sudoers.d/lab_env && chmod 440 /etc/sudoers.d/lab_env
# V03 SUID on a GTFOBins binary
cp /usr/bin/python3.10 /usr/local/bin/python3 && chmod 4755 /usr/local/bin/python3
# V04 cap_setuid on perl
cp /usr/bin/perl /usr/local/bin/perl && setcap cap_setuid+ep /usr/local/bin/perl
# V05 root cron job running a world-writable script
printf '#!/bin/sh\ntar czf /tmp/bk.tgz /etc 2>/dev/null\n' > /opt/bkp_job.sh && chmod 777 /opt/bkp_job.sh
echo '* * * * * root /opt/bkp_job.sh' >> /etc/crontab
# V06 cron tar wildcard in a writable dir
mkdir -p /var/www/html && chmod 777 /var/www/html
echo '*/5 * * * * root cd /var/www/html && tar czf /tmp/web.tgz *' > /etc/cron.d/webbackup
# V07 writable /etc/passwd
chmod 666 /etc/passwd
# V08 readable /etc/shadow
chmod 644 /etc/shadow
# V09 docker group membership
usermod -aG docker lowpriv
# V10 writable systemd unit
mkdir -p /etc/systemd/system && printf '[Service]\nExecStart=/usr/local/sbin/labsvc\nUser=root\n[Install]\nWantedBy=multi-user.target\n' > /etc/systemd/system/labsvc.service && chmod 666 /etc/systemd/system/labsvc.service
# V11 password on a command line in bash history
printf 'ls\nmysql -u root -pHistPass2024! -h 127.0.0.1\nexit\n' > /home/lowpriv/.bash_history && chown lowpriv: /home/lowpriv/.bash_history
# V12 readable backup of root's SSH private key
mkdir -p /opt/keys && printf -- '-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n-----END OPENSSH PRIVATE KEY-----\n' > /opt/keys/root_id_rsa && chmod 644 /opt/keys/root_id_rsa
# V13 NFS export with no_root_squash
echo '/srv/share *(rw,sync,no_root_squash)' > /etc/exports
# V14 DB password in web config
printf "<?php\n\$db_user='app';\n\$db_password='WebCfgPass#77';\n" > /var/www/html/config.php
# V15 writable root-owned script in /etc/profile.d (runs on every root login)
printf 'export LAB=1\n' > /etc/profile.d/lab.sh && chmod 666 /etc/profile.d/lab.sh
