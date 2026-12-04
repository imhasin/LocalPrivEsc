#!/bin/sh
# One block per vector; ids match ../privesc-vectors.tsv. All secrets are fake lab values.
set -e
# O01 custom SUID helper calling a relative command (PATH hijack)
cp /root/sysinfo /usr/local/bin/sysinfo && chown root:root /usr/local/bin/sysinfo && chmod 4755 /usr/local/bin/sysinfo
# O02 SUID bit on a stock GTFOBins binary in /usr/bin
chmod u+s /usr/bin/cp
# O03 sudo NOPASSWD on a script the user can write
mkdir -p /opt/scripts && printf '#!/bin/sh\nrm -rf /tmp/cache/*\n' > /opt/scripts/cleanup.sh && chown lowpriv: /opt/scripts/cleanup.sh && chmod 755 /opt/scripts/cleanup.sh
echo 'lowpriv ALL=(root) NOPASSWD: /opt/scripts/cleanup.sh' > /etc/sudoers.d/o03
# O04 sudo python script importing a module from a writable dir (library hijack)
mkdir -p /opt/tools && printf 'import helpers\nhelpers.run()\n' > /opt/tools/report.py && printf 'def run():\n    pass\n' > /opt/tools/helpers.py && chmod 777 /opt/tools
echo 'lowpriv ALL=(root) NOPASSWD: /usr/bin/python3 /opt/tools/report.py' > /etc/sudoers.d/o04
# O05 sudo with a wildcard argument
echo 'lowpriv ALL=(root) NOPASSWD: /usr/bin/vi /var/www/html/*' > /etc/sudoers.d/o05
# O06 sudo to another user (lateral)
echo 'lowpriv ALL=(dev) NOPASSWD: ALL' > /etc/sudoers.d/o06
# O07 runas (ALL, !root) rule
echo 'lowpriv ALL=(ALL, !root) /bin/bash' > /etc/sudoers.d/o07
# O08 SETENV on a root script
printf '#!/bin/sh\ntar czf /var/backups/home.tgz /home\n' > /opt/scripts/backup.sh && chmod 755 /opt/scripts/backup.sh
echo 'lowpriv ALL=(root) SETENV: NOPASSWD: /opt/scripts/backup.sh' > /etc/sudoers.d/o08
chmod 440 /etc/sudoers.d/o0*
# O09 crontab PATH starts with a user-writable dir + relative command
sed -i '/^SHELL=/a PATH=/home/lowpriv:/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin' /etc/crontab
echo '* * * * * root overwrite.sh' >> /etc/crontab
# O10 root cron imports a world-writable python stdlib module
mkdir -p /opt/monitor && printf 'import base64\nprint(base64.b64encode(b"ok"))\n' > /opt/monitor/check.py
echo '*/2 * * * * root /usr/bin/python3 /opt/monitor/check.py' > /etc/cron.d/monitor
chmod 666 /usr/lib/python3.10/base64.py
# O11 (runtime, start.sh) root loop runs this writable script
mkdir -p /opt/hidden && printf '#!/bin/sh\ndate > /tmp/.hb\n' > /opt/hidden/run.sh && chmod 777 /opt/hidden/run.sh
# O13 writable update-motd script (runs as root on ssh login)
mkdir -p /etc/update-motd.d && printf '#!/bin/sh\necho Welcome\n' > /etc/update-motd.d/00-header && chmod 777 /etc/update-motd.d/00-header
# O14 lxd group  O15 disk group  O16 adm group
usermod -aG lxd,disk,adm lowpriv
printf 'Dec  1 10:00:01 host sshd[1]: Failed password for invalid user AdmLogPass2024 from 10.0.0.5\n' > /var/log/auth.log && chown root:adm /var/log/auth.log && chmod 640 /var/log/auth.log
# O17 dangerous file capabilities on tar and python
cp /usr/bin/tar /usr/local/bin/tar && setcap cap_dac_read_search+ep /usr/local/bin/tar
setcap cap_setuid+ep /usr/bin/python3.10
# O19 wordpress config with DB password
mkdir -p /var/www/html/wordpress && printf "<?php\ndefine('DB_USER', 'wpuser');\ndefine('DB_PASSWORD', 'WpCfgPass#2024');\n" > /var/www/html/wordpress/wp-config.php && chmod 644 /var/www/html/wordpress/wp-config.php
# O20 git config with credentials in the remote URL
mkdir -p /var/www/dev/.git && printf '[remote "origin"]\n\turl = https://dev:GitUrlPass99@git.lab.invalid/dev/site.git\n' > /var/www/dev/.git/config
# O21 another user's readable SSH private key
mkdir -p /home/dev/.ssh && printf -- '-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n-----END OPENSSH PRIVATE KEY-----\n' > /home/dev/.ssh/id_rsa && chmod 755 /home/dev /home/dev/.ssh && chmod 644 /home/dev/.ssh/id_rsa
# O24 doas rule
echo 'permit nopass lowpriv as root cmd /usr/bin/less' > /etc/doas.conf
# O25 mail containing a password
mkdir -p /var/mail && printf 'From: root\nSubject: new account\n\nYour temporary password is MailPass#55\n' > /var/mail/lowpriv && chown lowpriv:mail /var/mail/lowpriv && chmod 660 /var/mail/lowpriv
# O26 password in a global environment file
echo 'DB_PASS=EnvPass#31' >> /etc/environment
# O28 password on a command line inside a readable root script run by cron
printf '#!/bin/sh\nmysqldump -u root -pDumpPass#42 app > /var/backups/app.sql\n' > /usr/local/sbin/db_backup.sh && chmod 755 /usr/local/sbin/db_backup.sh
echo '0 3 * * * root /usr/local/sbin/db_backup.sh' > /etc/cron.d/dbbackup
# O31 KeePass database in the home dir
mkdir -p /home/lowpriv/Documents && printf 'KDBX' > /home/lowpriv/Documents/passwords.kdbx && chown -R lowpriv: /home/lowpriv/Documents
# O39 writable apt.conf.d + root cron running apt-get update
chmod 777 /etc/apt/apt.conf.d && echo '*/5 * * * * root apt-get update' > /etc/cron.d/aptupd
# O49 SUID binary with a known-vulnerable name/version
cp /bin/true /usr/bin/screen-4.5.0 && chmod 4755 /usr/bin/screen-4.5.0
# O50 readable shadow backup
cp /etc/shadow /var/backups/shadow.bak && chmod 644 /var/backups/shadow.bak
