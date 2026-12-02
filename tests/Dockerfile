# Deliberately misconfigured Ubuntu box for exercising privchk-linux.sh end to end.
# Planted vectors: sudo NOPASSWD on GTFOBins binaries, SUID find/python, cap_setuid,
# a writable root cron script, a writable /etc/passwd, and loose creds. The masked
# systemd units Ubuntu ships (symlinks to /dev/null) are the regression case for the
# false-positive fix.
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      sudo cron python3 vim libcap2-bin iputils-ping passwd procps net-tools ca-certificates && \
    rm -rf /var/lib/apt/lists/*
RUN useradd -m -s /bin/bash neel && echo 'neel:neelpass' | chpasswd && usermod -aG sudo neel && \
    useradd -m -s /bin/bash lowpriv
RUN echo 'neel ALL=(ALL) NOPASSWD: /usr/bin/find, /usr/bin/vim' > /etc/sudoers.d/neel && \
    echo 'lowpriv ALL=(root) NOPASSWD: /usr/bin/python3' > /etc/sudoers.d/lowpriv && chmod 440 /etc/sudoers.d/*
RUN chmod u+s /usr/bin/find /usr/bin/python3.12 && setcap cap_setuid+ep /usr/bin/python3.12 || true
RUN echo '*/5 * * * * root /opt/backup.sh' > /etc/cron.d/backup && mkdir -p /opt && \
    printf '#!/bin/bash\ntar czf /tmp/b.tgz /var/www 2>/dev/null\n' > /opt/backup.sh && chmod 777 /opt/backup.sh
RUN mkdir -p /home/neel/.ssh && printf -- '-----BEGIN OPENSSH PRIVATE KEY-----\nPLACEHOLDER\n-----END OPENSSH PRIVATE KEY-----\n' > /home/neel/.ssh/id_rsa && \
    echo 'DB_PASSWORD=Sup3rSecret!' > /home/neel/.env && chmod 666 /etc/passwd
# Extra planted vectors (OSCP-solve corpus): the credential/PATH blind spots. Fake values only.
# PHP define() DB password in a web config (no '=' separator - the define() comma form).
RUN mkdir -p /var/www/html/wordpress && \
    printf "<?php\ndefine('DB_USER', 'wpuser');\ndefine('DB_PASSWORD', 'WpCfgLabPass');\n" > /var/www/html/wordpress/wp-config.php && chmod 644 /var/www/html/wordpress/wp-config.php
# Credentials in a .git remote URL (a directory, not a file).
RUN mkdir -p /var/www/dev/.git && printf '[remote "origin"]\n\turl = https://dev:GitUrlLabPass@git.lab.invalid/dev/site.git\n' > /var/www/dev/.git/config
# Cleartext password on a command line inside a readable root cron script.
RUN printf '#!/bin/sh\nmysqldump -u root -pDumpLabPass app > /var/backups/app.sql\n' > /usr/local/sbin/db_backup.sh && chmod 755 /usr/local/sbin/db_backup.sh && \
    echo '0 3 * * * root /usr/local/sbin/db_backup.sh' > /etc/cron.d/dbbackup
# Root cron PATH begins with a user-writable dir + a relative command (PATH hijack).
RUN sed -i '/^SHELL=/a PATH=/home/lowpriv:/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin' /etc/crontab && \
    echo '* * * * * root overwrite.sh' >> /etc/crontab
# Current user's own mail spool carrying a temporary password (integration runs privchk as neel).
RUN mkdir -p /var/mail && printf 'From: root\nSubject: new account\n\nYour temporary password is MailLabPass\n' > /var/mail/neel && \
    chown neel:mail /var/mail/neel && chmod 640 /var/mail/neel
CMD ["sleep","infinity"]
