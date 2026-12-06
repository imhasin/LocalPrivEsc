#!/bin/sh
# privchk-linux.sh - Linux privilege-escalation ENUMERATION checker (read-only, report-only)
#
# Enumerates local misconfigurations / likely privesc vectors and reports them,
# prioritised (CRIT > HIGH > MED > LOW > INFO). It never exploits, never modifies
# the system, never writes outside its own temp dir (and -o FILE if you ask).
# POSIX sh, standard tools only (find/grep/awk/sed/ps/id/uname...). No install needed.
#
# Inspired by: linPEAS, LinEnum, linux-smart-enumeration (lse), linuxprivchecker,
# BeRoot, pspy (process watch). See README.md.
#
# Usage: sh privchk-linux.sh [-h] [-n] [-d] [-F] [-v] [-w SECS] [-o FILE]

VERSION="2.2.0"

# ----------------------------------------------------------------- options
# Default output is FLAGGED-ONLY (the priority summary). Pass -v for full detail too.
COLOR=auto; DEEP=0; VERBOSE=0; WATCH=0; OUTFILE=""; MAXOUT=150; JSONOUT=0; REPORTMD=0
usage() {
cat <<'EOF'
privchk-linux.sh - Linux privesc enumeration (report only, no exploitation)

  -h, --help      this help
  -n              no colour (default: colour only when stdout is a terminal)
  -c              force colour (use with: ... | less -R)
  -d              deep mode: also grep config/web/home dirs for password-like strings (slower)
  -F              full output: do not truncate long lists (default cut at 150 lines/list)
  -v              verbose: also print the full per-section detail (raw enumeration), not just findings
  -w SECS         watch for short-lived processes (cron/timers) for SECS seconds (pspy-style, ps polling)
  -o FILE         also save the report to FILE (colour stripped)
  -j, --json      emit ONE JSON document (the shared privchk/imhasin finding schema) on stdout
                  instead of the human table - every check still runs, nothing extra is collected
  -r, --report    emit a Markdown findings report on stdout (SysReptor/Obsidian-paste friendly)
                  instead of the human table

Default (no -v): only the prioritised findings table is printed. Every check still runs -
-v doesn't change what's collected, only what's printed. -j/-r replace that table's FORMAT only
(still every check's findings) - don't combine -j and -r, -j wins if both are given.

Env: PRIVCHK_SUDOPASS=<password>  if you know the user's password, 'sudo -l' is run with it.
Severity: CRIT = directly usable / near-certain vector, HIGH = strong lead, MED = worth a look,
          LOW = context, INFO = facts.

NOISE / VISIBILITY (this all runs locally in your own shell - "noise" here means host-based
logging/EDR, not network IDS):
  Quiet (plain reads of normal files/paths): most of sections 1, 3, 4, 6, 7, 9, 10, 11.
  Likely to show up in host logs/EDR: any `sudo`/`sudo -l` invocation (section 2 - sudo command
  auditing, auth logs), reading /etc/shadow or SAM-equivalent files, the broad SUID/capability
  filesystem walk (`find /` across the whole disk - section 3), the `-d`/deep recursive grep of
  home/web/config dirs (section 8 - lots of file-open events in a short time), and `-w SECS`
  (section 5 - repeated `ps` polling every second for SECS seconds looks like process-monitoring
  behaviour to an EDR). Everything else is a handful of normal-looking reads.
EOF
}
# translate long-opt aliases to short options before getopts (POSIX getopts has no long-opt
# support) - rebuild "$@" one argument at a time so values containing spaces/quotes survive intact
_oldc=$#; _i=0
while [ "$_i" -lt "$_oldc" ]; do
  _i=$((_i + 1))
  _a=$1; shift
  case $_a in
    --help) _a=-h ;;
    --json) _a=-j ;;
    --report) _a=-r ;;
  esac
  set -- "$@" "$_a"
done
while getopts "hncdFvjrw:o:" _o; do
  case $_o in
    h) usage; exit 0 ;;
    n) COLOR=no ;;
    c) COLOR=yes ;;
    d) DEEP=1 ;;
    F) MAXOUT=1000000 ;;
    v) VERBOSE=1 ;;
    j) JSONOUT=1 ;;
    r) REPORTMD=1 ;;
    w) WATCH=$OPTARG ;;
    o) OUTFILE=$OPTARG ;;
    *) usage; exit 2 ;;
  esac
done
SUMMARY_ONLY=1; [ "$VERBOSE" = 1 ] && SUMMARY_ONLY=0
case $WATCH in ''|*[!0-9]*) echo "-w needs a number" >&2; exit 2 ;; esac

# ----------------------------------------------------------------- setup
umask 077
START_TS=$(date +%s 2>/dev/null)
# fallback: no -p, so an existing (possibly attacker-planted) dir or symlink makes mkdir fail
T=$(mktemp -d 2>/dev/null) || { T=/tmp/privchk.$$.$(date +%s 2>/dev/null); mkdir -m 700 "$T" || exit 1; }
trap 'rm -rf "$T"' EXIT
trap 'exit 130' INT TERM
BODY=$T/body; FINDINGS=$T/findings; : > "$BODY"; : > "$FINDINGS"
# internal field delimiter for the FINDINGS record file: NOT a tab. POSIX read/awk -F treat a
# run of IFS-whitespace characters (space/tab/newline) as ONE delimiter and silently drop empty
# fields between them, which would misalign columns whenever a field (e.g. an empty hint/link) is
# empty. 0x1F (ASCII Unit Separator) is not whitespace, so empty fields are preserved correctly,
# and scrub() already deletes every 0x00-0x08/0x0B-0x1F/0x7F byte from all finding() text before
# it is stored, so this byte is guaranteed to never occur inside a field's own content.
US=$(printf '\037')
SECTION=""
PATH="$PATH:/sbin:/usr/sbin:/usr/local/sbin:/usr/local/bin"

if [ "$COLOR" = auto ]; then if [ -t 1 ]; then COLOR=yes; else COLOR=no; fi; fi
if [ "$COLOR" = yes ]; then
  ESC=$(printf '\033')
  C_RST="${ESC}[0m"; C_BLD="${ESC}[1m"; C_DIM="${ESC}[2m"; C_UL="${ESC}[4m"
  C_CRIT="${ESC}[1;97;41m"; C_HIGH="${ESC}[1;31m"; C_MED="${ESC}[1;33m"
  C_LOW="${ESC}[36m"; C_INFO="${ESC}[32m"; C_SEC="${ESC}[1;97;44m"
  C_LINK="${ESC}[4;36m"; C_HDR="${ESC}[1;97;44m"
else
  C_RST=""; C_BLD=""; C_DIM=""; C_UL=""; C_CRIT=""; C_HIGH=""; C_MED=""; C_LOW=""; C_INFO=""; C_SEC=""; C_LINK=""; C_HDR=""
fi
bar() { # bar [width]   - draws a horizontal rule using box-drawing chars, plain '-' if no colour
  _w=${1:-70}
  if [ "$COLOR" = yes ]; then printf '%s' "$C_DIM"; _c='─'; else _c='-'; fi
  _i=0; while [ "$_i" -lt "$_w" ]; do printf '%s' "$_c"; _i=$((_i + 1)); done
  [ "$COLOR" = yes ] && printf '%s' "$C_RST"
  printf '\n'
}

ME=$(id -un 2>/dev/null); MYUID=$(id -u 2>/dev/null)
IAMROOT=0; [ "$MYUID" = 0 ] && IAMROOT=1
HAVE_WRITABLE=0
find /dev/null -writable >/dev/null 2>&1 && HAVE_WRITABLE=1

# ----------------------------------------------------------------- helpers
has() { command -v "$1" >/dev/null 2>&1; }
# writable by current user (always false when root: -w is always true for uid 0)
wr() { [ "$IAMROOT" = 0 ] && [ -w "$1" ]; }
sevtag() {
  case $1 in
    CRIT) printf '%s[CRIT]%s' "$C_CRIT" "$C_RST" ;;
    HIGH) printf '%s[HIGH]%s' "$C_HIGH" "$C_RST" ;;
    MED)  printf '%s[MED ]%s' "$C_MED" "$C_RST" ;;
    LOW)  printf '%s[LOW ]%s' "$C_LOW" "$C_RST" ;;
    *)    printf '%s[INFO]%s' "$C_INFO" "$C_RST" ;;
  esac
}
section() {
  SECTION=$1
  printf '[*] %s\n' "$1" >&2
  printf '\n%s %s %s\n' "$C_SEC" "$1" "$C_RST" >> "$BODY"
}
# strip C0 control chars (ESC, BEL, CR, ...; tab/newline kept) from enumerated data: file names,
# cron lines, history files etc. are writable by other users and must not inject terminal escapes
scrub() { tr -d '\000-\010\013-\037\177'; }
note() { printf '  %s\n' "$*" | scrub >> "$BODY"; }
# auto-derive a search/reference link when none was given explicitly:
# CVE ids -> NVD; otherwise nothing (GTFOBins links are already inline in the hint text)
autolink() {
  _al=$(printf '%s %s' "$1" "$2" | grep -o -E 'CVE-[0-9]{4}-[0-9]+' | head -n 1)
  [ -n "$_al" ] && printf 'https://nvd.nist.gov/vuln/detail/%s' "$_al"
}
# --------------------------------------------------- shared finding schema helpers (-j/-r)
# ISO-8601 UTC timestamp for generated_at/timestamp fields
iso_ts() { date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date +%Y-%m-%dT%H:%M:%SZ 2>/dev/null; }
# CRIT/HIGH/MED/LOW/INFO -> the shared schema's lowercase severity tiers
sevmap() {
  case $1 in
    CRIT) echo critical ;;
    HIGH) echo high ;;
    MED)  echo medium ;;
    LOW)  echo low ;;
    *)    echo info ;;
  esac
}
# slugify "text" -> lowercase, hyphen-separated, ASCII-only, <=60 chars, never empty - the generic
# fallback for ftype() below when no more specific check-category pattern matches.
slugify() {
  _sl=$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]' | sed -e 's/[^a-z0-9]/-/g' -e 's/-\{2,\}/-/g' -e 's/^-//' -e 's/-$//')
  _sl=$(printf '%s' "$_sl" | cut -c1-60)
  [ -n "$_sl" ] && printf '%s' "$_sl" || printf 'finding'
}
# ftype "title" -> a stable slug naming the kind of check that fired (the shared schema's
# "finding_type"). Finding titles are free text built from many call sites that share a handful of
# generic templates ("<X> is WRITABLE", "<X> is readable", "GTFOBins binary", ...) with the
# specific thing (a path, a group, a CVE) filled in - so this matches on the generic template
# FIRST, then narrows using a keyword that is always present in that template's dynamic part
# (sudoers/shadow/cron/systemd/...), and only falls back to a fully generic slugify() of the whole
# title when nothing more specific matches. Every title still gets a reasonable, non-empty type.
ftype() {
  _ti=$1
  case $_ti in
    *[Ww][Rr][Ii][Tt][Aa][Bb][Ll][Ee]*)
      case $_ti in
        *sudoers*)                                   echo sudoers-writable ;;
        *doas*)                                       echo doas-writable ;;
        *[Ss]hadow*)                                   echo shadow-writable ;;
        *passwd*)                                      echo passwd-writable ;;
        *"/etc/group"*)                                echo group-writable ;;
        *[Cc]ron*)                                     echo cron-writable ;;
        *"systemd unit"*|*"Unit "*|*"unit "*|*"Init script"*|*"Service binary"*) echo writable-service-unit ;;
        *SUID*|*SGID*)                                 echo suid-sgid-writable ;;
        *"socket"*)                                    echo writable-socket ;;
        *authorized_keys*|*".ssh"*)                    echo ssh-writable ;;
        *core_pattern*|*modprobe*|*binfmt_misc*|*release_agent*) echo kernel-abuse-surface-writable ;;
        *"rules directory"*|*"rules.d"*)               echo rules-dir-writable ;;
        *PATH*)                                        echo path-hijack-writable ;;
        *"Root process"*|*"root process"*)              echo root-process-writable-target ;;
        *directory*|*Directory*)                        echo writable-directory ;;
        *)                                              echo writable-file ;;
      esac ;;
    *[Rr][Ee][Aa][Dd][Aa][Bb][Ll][Ee]*|*READABLE*)
      case $_ti in
        *[Ss]hadow*)                                   echo shadow-readable ;;
        *"account DB"*)                                echo account-db-backup-readable ;;
        *sudoers*)                                      echo sudoers-readable ;;
        *doas*)                                         echo doas-readable ;;
        *"/root "*|*"/root"*)                            echo root-home-readable ;;
        *"private key"*)                                echo ssh-private-key-readable ;;
        *"credential container"*)                       echo credential-container-readable ;;
        *"credential-like content"*)                    echo credential-file-readable ;;
        *"history file"*)                               echo history-file-readable ;;
        *"Mail spool"*)                                 echo mail-spool-readable ;;
        *"cloud/orchestrator config"*)                  echo cloud-config-readable ;;
        *"home is readable"*)                           echo other-home-readable ;;
        *"environ"*)                                    echo process-environ-readable ;;
        *)                                              echo readable-sensitive-path ;;
      esac ;;
    *"GTFOBins binary"*)
      case $_ti in
        sudo*)                                          echo sudo-gtfobins ;;
        SUID*)                                           echo suid-gtfobins ;;
        *)                                               echo gtfobins-match ;;
      esac ;;
    "User is in group"*|"Notable group"*)               echo privileged-group-member ;;
    "Cron ("*"which YOU can write"*)                     echo cron-target-writable ;;
    "Cron ("*"references missing"*)                      echo cron-missing-target-writable-dir ;;
    "Cron ("*"references writable dir"*)                 echo cron-writable-dir-reference ;;
    "Cron ("*"relative command"*)                        echo cron-relative-command ;;
    "Cron script"*"cleartext credential"*)               echo cron-script-cleartext-credential ;;
    sudo:*NOPASSWD*ALL*)                                 echo sudo-nopasswd-all ;;
    sudo:*)                                              echo sudo-rule ;;
    "sudo rule has SETENV"*)                             echo sudo-setenv ;;
    "sudo rule contains a wildcard"*)                    echo sudo-wildcard ;;
    "sudo rule uses non-absolute command"*)              echo sudo-relative-command ;;
    "sudo rule"*)                                        echo sudo-rule-misconfig ;;
    "sudo keeps LD_PRELOAD"*)                            echo sudo-env-keep-dangerous ;;
    "sudo Defaults"*)                                    echo sudo-defaults-weak ;;
    "sudo -l needs a password")                          echo sudo-needs-password ;;
    "File capability"*cap_setuid*|"File capability"*cap_setgid*) echo capability-setuid-gtfobins ;;
    "File capability"*)                                  echo capability-dangerous ;;
    "Non-standard SUID binary"*)                         echo suid-nonstandard ;;
    SUID*"owned by"*|SGID*"with group"*)                 echo suid-sgid-ownership ;;
    "Process has a full capability set"*)                echo full-capability-set ;;
    *"NOPASSWD"*|*"Extra uid-0"*|*"Password hash stored"*|*"Empty password field"*) echo passwd-shadow-weakness ;;
    *"PAM nullok"*)                                      echo pam-nullok ;;
    *"pam_permit.so"*)                                   echo pam-permit-bypass ;;
    *"no_root_squash"*|*"no_all_squash"*)                 echo nfs-no-root-squash ;;
    *"Credentials in /etc/fstab"*)                       echo fstab-credentials ;;
    *"Wildcard (*)"*tar*|*"Wildcard (*)"*rsync*)          echo cron-wildcard-injection ;;
    *"Wildcard (*)"*)                                     echo cron-wildcard ;;
    *"Short-lived ROOT process"*)                        echo root-process-observed ;;
    *"Secret-like"*)                                      echo secret-like-value ;;
    *"ssh-agent socket"*)                                echo ssh-agent-socket-accessible ;;
    *"Repository metadata dir"*)                          echo repo-metadata-dir ;;
    *"Credentials in a git remote URL"*)                  echo git-remote-url-credentials ;;
    *"own mail spool mentions credentials"*)              echo own-mail-credential ;;
    *"Services bound to loopback"*)                      echo loopback-only-service ;;
    *"MySQL/MariaDB"*"no password"*)                      echo mysql-no-auth ;;
    *"PostgreSQL"*"no password"*|*"PostgreSQL"*"no authentication"*) echo postgres-no-auth ;;
    *"Redis"*"no authentication"*)                        echo redis-no-auth ;;
    *"docker daemon"*)                                    echo docker-daemon-accessible ;;
    *"docker.sock present"*)                              echo docker-sock-present ;;
    *"Inside a Docker container"*)                        echo docker-container-detected ;;
    *"Kubernetes service-account token"*)                  echo k8s-serviceaccount-token ;;
    *"NoNewPrivs is set"*)                                echo nonewprivs-set ;;
    *CVE-*)                                               echo "$(printf '%s' "$_ti" | grep -o -E 'CVE-[0-9]{4}-[0-9]+' | head -n 1 | tr '[:upper:]' '[:lower:]')" ;;
    "Very old kernel"*)                                   echo kernel-outdated ;;
    "Running as root"*)                                   echo running-as-root ;;
    *"limits.conf"*|*"limits.d"*)                         echo limits-conf-writable ;;
    *"SELinux is Permissive"*)                            echo selinux-permissive ;;
    *) slugify "$_ti" ;;
  esac
}
# json_esc "value" -> stdout: the value made safe to embed inside a JSON string (caller supplies
# the surrounding double quotes). No jq/python dependency - pure awk (already required by this
# script) plus the existing scrub() helper. scrub() strips every C0 control byte except tab/
# newline (the same scrubbing already applied to all enumerated data before it is shown anywhere);
# backslash and double-quote are escaped first (order matters, else the backslashes this helper
# inserts for \t would themselves be re-escaped), then the remaining tab/newline get their JSON
# short escapes. Bytes >=0x80 (every byte of a multi-byte UTF-8 character) never match these
# single-byte ASCII patterns, so multi-byte text passes through byte-for-byte unmodified.
json_esc() {
  printf '%s\n' "$1" | scrub | awk '
    BEGIN { n = 0 }
    { line = $0
      gsub(/\\/, "\\\\", line); gsub(/"/, "\\\"", line); gsub(/\t/, "\\t", line)
      if (n > 0) printf "\\n"
      printf "%s", line
      n++
    }'
}
# finding SEV "title" "detail (multi-line ok)" "why / what to try" ["search/reference link"]
finding() {
  _s=$1; _t=$(printf '%s' "$2" | scrub); _d=$(printf '%s' "$3" | scrub); _h=$(printf '%s' "$4" | scrub); _lk=$5
  [ -z "$_lk" ] && _lk=$(autolink "$_t" "$_h")
  _tc=$(printf '%s' "$_t" | tr '\t\n' '  '); _hc=$(printf '%s' "$_h" | tr '\t\n' '  '); _lkc=$(printf '%s' "$_lk" | tr '\t\n' '  ')
  # collapsed, length-capped single-line copy of the detail for -j/-r (the full multi-line $_d is
  # still written verbatim to BODY below for the human -v view); cap guards against an unbounded
  # detail blob (a huge file/line) turning the structured output into a memory/time sink
  _dc=$(printf '%s' "$_d" | tr '\t\n' '  ' | cut -c1-2000)
  _ftc=$(ftype "$_tc")
  printf "%s$US%s$US%s$US%s$US%s$US%s$US%s\n" "$_s" "$SECTION" "$_tc" "$_dc" "$_hc" "$_lkc" "$_ftc" >> "$FINDINGS"
  printf '  %s %s\n' "$(sevtag "$_s")" "$_t" >> "$BODY"
  if [ -n "$_d" ]; then printf '%s\n' "$_d" | head -n "$MAXOUT" | sed 's/^/        /' >> "$BODY"; fi
  if [ -n "$_h" ]; then printf '        %s->%s %s\n' "$C_DIM" "$C_RST" "$_h" >> "$BODY"; fi
  if [ -n "$_lk" ]; then printf '        %s   search:%s %s%s%s\n' "${C_DIM}${C_UL}" "$C_RST" "$C_LINK" "$_lk" "$C_RST" >> "$BODY"; fi
}
# show "label"  (stdin = lines; printed truncated, nothing if empty)
show() {
  _f=$T/show.$$; scrub > "$_f"
  [ -s "$_f" ] || return 0
  printf '  %s%s%s\n' "$C_BLD" "$1" "$C_RST" >> "$BODY"
  _n=$(wc -l < "$_f" | tr -d ' ')
  head -n "$MAXOUT" "$_f" | sed 's/^/    /' >> "$BODY"
  if [ "$_n" -gt "$MAXOUT" ]; then
    printf '    ... %s more lines (rerun with -F for everything)\n' "$((_n - MAXOUT))" >> "$BODY"
  fi
  return 0
}
# run a command quietly for show
try() { "$@" 2>/dev/null; }

# version compare (digits and dots; 'p1' style suffixes become extra numeric fields)
vercmp() {
  awk -v a="$1" -v b="$2" 'BEGIN{na=split(a,x,/[^0-9]+/);nb=split(b,y,/[^0-9]+/);n=(na>nb)?na:nb;
    for(i=1;i<=n;i++){p=x[i]+0;q=y[i]+0;if(p<q){print -1;exit}if(p>q){print 1;exit}}print 0}'
}
ver_ge() { [ "$(vercmp "$1" "$2")" -ge 0 ]; }
ver_lt() { [ "$(vercmp "$1" "$2")" -lt 0 ]; }

# Network filesystem mount points (NFS/CIFS/FUSE-remote/etc.) are a real stall risk: a stale or
# slow mount can make a plain `find /` hang for a very long time instead of erroring out. Build
# the extra -prune clauses once from /proc/mounts so every full-disk find below skips them.
NETFS_PRUNE=""
if [ -r /proc/mounts ]; then
  while read -r _nfs_dev _nfs_mnt _nfs_fstype _nfs_rest; do
    case $_nfs_fstype in
      nfs|nfs4|cifs|smb3|smbfs|fuse.sshfs|davfs|ncpfs|afs|ceph|glusterfs|9p)
        NETFS_PRUNE="$NETFS_PRUNE -o -path $_nfs_mnt" ;;
    esac
  done < /proc/mounts
fi
# Wrap a command with `timeout` when it exists, as a backstop against any other kind of hang
# (a weird FUSE mount, a dead device node, etc.) that mount-type filtering alone wouldn't catch.
# Falls back to running it unwrapped on a target that lacks coreutils' timeout.
tmo() {
  if has timeout; then timeout "$@"; else shift; "$@"; fi
}
# find from / skipping pseudo filesystems, container storage, and network mounts; time-boxed
ffind() {
  tmo 25 find / \( -path /proc -o -path /sys -o -path /dev -o -path /run -o -path /snap \
            -o -path /var/lib/docker -o -path /var/lib/containers $NETFS_PRUNE \) -prune -o "$@" 2>/dev/null
}
# files/dirs under given roots writable by me (find -writable if present, else test loop)
writable_under() { # TYPE root...
  _ty=$1; shift
  _roots=""
  for _r in "$@"; do [ -e "$_r" ] && _roots="$_roots $_r"; done
  [ -n "$_roots" ] || return 0
  [ "$IAMROOT" = 1 ] && return 0
  if [ "$HAVE_WRITABLE" = 1 ]; then
    # shellcheck disable=SC2086
    find $_roots -type "$_ty" -writable 2>/dev/null
  else
    # shellcheck disable=SC2086
    find $_roots -type "$_ty" 2>/dev/null | while IFS= read -r _p; do [ -w "$_p" ] && printf '%s\n' "$_p"; done
  fi
}

# GTFOBins-style binaries (partial list - confirm at gtfobins.github.io)
GTFO="bash sh dash zsh csh tcsh ksh ash busybox env nice ionice taskset strace ltrace gdb find vim vi view vimdiff rvim rview nvim nano pico ed emacs
less more most man awk gawk mawk nawk perl python python2 python3 ruby irb pry lua php node nodejs tclsh wish expect jjs rlwrap
tar zip unzip 7z 7za rsync scp ssh sftp ftp tftp nmap socat nc ncat netcat curl wget aria2c lwp-download
git docker podman lxc nsenter unshare capsh systemctl journalctl service run-parts start-stop-daemon
cp mv dd tee install chmod chown chgrp ln xxd base64 base32 od hexdump head tail cat sort cut uniq tac nl fold pr shuf split rev tr
grep egrep fgrep sed ed diff cmp comm look strings xargs timeout time watch flock stdbuf setarch script screen tmux
openssl mysql psql sqlite3 sqlite redis-cli mongo gcc cc g++ make ld ld.so as ar gimp
apt apt-get dpkg yum dnf rpm zypper pip pip3 easy_install npm yarn gem bundle composer cpan
mount umount ar bpftrace busctl cpulimit crash csvtool dialog dig doas dmesg eqn ghc jq logsave ltrace multitail mtr neofetch
nohup pg pic rpm runscript ssh-keygen tcpdump troff ul update-alternatives uudecode uuencode w3m xmodmap xz zsoelim
knife puppet ansible-playbook terraform kubectl helm anacron at batch mail mutt apache2 nginx
agetty facter hping3 ip iptables openvpn minicom"
is_gtfo() { for _g in $GTFO; do [ "$_g" = "$1" ] && return 0; done; return 1; }
# base name without version suffix: python3.11 -> python3 , vim.basic -> vim
gbase() {
  _b=${1##*/}
  is_gtfo "$_b" && { printf '%s' "$_b"; return 0; }
  _b2=$(printf '%s' "$_b" | sed 's/[-_.]*[0-9][0-9.]*$//; s/\.\(basic\|tiny\|gtk\|nox\)$//')
  is_gtfo "$_b2" && { printf '%s' "$_b2"; return 0; }
  return 1
}
# SUID/SGID binaries that ship by default on mainstream distros (not suspicious by themselves)
DEFAULT_SUID="mount umount su passwd chsh chfn gpasswd newgrp sudo sudoedit fusermount fusermount3 ping ping6 unix_chkpwd ssh-keysign
dbus-daemon-launch-helper chage expiry polkit-agent-helper-1 Xorg.wrap newuidmap newgidmap mount.nfs mount.cifs mount.ecryptfs_private
pam_timestamp_check unix2_chkpwd traceroute6.iputils snap-confine pkexec at crontab wall write ssh-agent mlocate locate plocate
bsd-write dotlockfile mail-lock mail-unlock mail-touchlock utempter staprun userhelper usernetctl netreport lockdev
ksu vmware-user-suid-wrapper VBoxHeadless VBoxSDL VBoxNetAdpCtl VBoxNetDHCP VBoxNetNAT VBoxVolInfo VBoxBalloonCtrl VBoxAutostart
procmail sendmail.sendmail postdrop postqueue exim4 ssh-keysign opiepasswd unix_update chsh.ubuntu gpg-agent
Xorg X lppasswd ntfs-3g fusermount3 firejail cgexec abrt-action-install-debuginfo-to-abrt-cache"
is_default_suid() { for _g in $DEFAULT_SUID; do [ "$_g" = "$1" ] && return 0; done; return 1; }

# ================================================================= CHECKS
chk_system() {
  section "1. System, identity, kernel"
  { id; echo "user=$ME uid=$MYUID"; uname -a; echo "hostname: $(hostname 2>/dev/null)"; } | show "Identity / kernel"
  { cat /etc/os-release 2>/dev/null | head -n 6; cat /etc/issue 2>/dev/null | head -n 2; } | show "Distribution"
  { date; try uptime; echo "arch: $(uname -m)"; echo "SHELL=$SHELL"; echo "PATH=$PATH"; } | show "Misc"
  if [ "$IAMROOT" = 1 ]; then
    finding INFO "Running as root (uid 0)" "" "Writable-path checks are skipped (everything is writable for root). Re-run as the low-priv user for those."
  fi

  # --- group memberships worth knowing
  for g in $(id -Gn 2>/dev/null); do
    case $g in
      docker) finding CRIT "User is in group 'docker'" "" "docker run -v /:/mnt --rm -it alpine chroot /mnt sh  == root on host [GTFOBins docker]" ;;
      lxd|lxc) finding CRIT "User is in group '$g'" "" "Import an image, create privileged container with host / mounted -> root (GTFOBins lxd)" ;;
      disk) finding CRIT "User is in group 'disk'" "" "Raw read/write of block devices: debugfs /dev/sdaX -> read /etc/shadow, root's key" ;;
      shadow) finding HIGH "User is in group 'shadow'" "" "/etc/shadow is readable -> crack hashes (hashcat/john)" ;;
      root) finding HIGH "User is in group 'root'" "" "Look for group-writable root-owned files: find / -group root -perm -g=w 2>/dev/null" ;;
      sudo|wheel|admin) finding HIGH "User is in group '$g'" "" "sudo is allowed for this user - need their password (sudo -l, reuse creds found below)" ;;
      adm) finding MED "User is in group 'adm'" "" "Can read /var/log: look for creds, tokens, cron output in logs" ;;
      staff) finding MED "User is in group 'staff'" "" "May write /usr/local/{bin,sbin}: PATH hijack if root/cron calls binaries without full path" ;;
      libvirt|libvirtd|kvm) finding MED "User is in group '$g'" "" "VM management rights - can often reach host/guest disks" ;;
      lpadmin|video|plugdev|netdev|sambashare|fuse|ssl-cert) finding LOW "Notable group '$g'" "" "" ;;
    esac
  done

  # --- kernel / software version hints (distro kernels backport fixes: always confirm)
  KR=$(uname -r 2>/dev/null); KV=$(printf '%s' "$KR" | sed 's/[^0-9.].*//')
  DISTRO_K=0; case $KR in *-*) DISTRO_K=1 ;; esac
  if [ -n "$KV" ]; then
    KSEV=HIGH; [ "$DISTRO_K" = 1 ] && KSEV=MED
    if ver_ge "$KV" 2.6.22 && ver_lt "$KV" 4.8.3; then
      finding "$KSEV" "Kernel $KR in Dirty COW range (CVE-2016-5195: 2.6.22 - 4.8.2)" "" "Check distro backport (uname -a vs vendor advisory); searchsploit 'dirty cow'"
    fi
    if ver_ge "$KV" 5.8 && ver_lt "$KV" 5.16.11; then
      _bp=0
      { ver_ge "$KV" 5.10.102 && ver_lt "$KV" 5.11; } && _bp=1
      { ver_ge "$KV" 5.15.25 && ver_lt "$KV" 5.16; } && _bp=1
      [ "$_bp" = 0 ] && finding "$KSEV" "Kernel $KR in Dirty Pipe range (CVE-2022-0847: 5.8 - 5.16.10)" "" "Fixed in 5.10.102 / 5.15.25 / 5.16.11; distro kernels may be patched"
    fi
    if ver_ge "$KV" 5.11 && ver_lt "$KV" 6.2; then
      finding LOW "Kernel $KR in overlayfs range of CVE-2023-0386 (5.11 - 6.1.x)" "" "Only relevant if overlayfs+userns available and unpatched - verify distro advisory"
    fi
    if ver_lt "$KV" 3.0; then
      finding "$KSEV" "Very old kernel $KR" "" "Many public local exploits: searchsploit linux kernel $KV; check compilers on target (gcc) or compile on Kali"
    fi
    case $(cat /etc/os-release 2>/dev/null) in
      *[Uu]buntu*)
        if ver_lt "$KV" 5.11; then finding LOW "Ubuntu kernel $KR < 5.11: CVE-2021-3493 (overlayfs) candidate" "" "Ubuntu-specific; confirm with advisory"; fi
        # GameOver(lay): CVE-2023-2640 / CVE-2023-32629, Ubuntu-patched overlayfs + unprivileged
        # userns. The public version matrix is Ubuntu-ABI-specific (a patched build keeps the same
        # 5.19.0/6.2.0 major.minor), so this flags the PRECONDITION (overlayfs available + unprivileged
        # user namespaces allowed) rather than claiming a version match, to avoid a false CRIT on an
        # already-patched kernel.
        _userns_ok=0; _un=$(cat /proc/sys/kernel/unprivileged_userns_clone 2>/dev/null)
        case $_un in 1|'') _userns_ok=1 ;; esac   # '' = sysctl absent = not gated by this Debian/Ubuntu knob
        _overlay_ok=0
        { [ -r /proc/filesystems ] && grep -q overlay /proc/filesystems; } 2>/dev/null && _overlay_ok=1
        if [ "$_userns_ok" = 1 ] && [ "$_overlay_ok" = 1 ]; then
          finding LOW "Ubuntu + overlayfs + unprivileged user namespaces allowed (precondition for GameOver(lay), CVE-2023-2640/CVE-2023-32629)" "" "Exploitability is Ubuntu-kernel-ABI-specific, not a clean version range - confirm with 'apt changelog linux-image-\$(uname -r)' / Ubuntu security notices before relying on it; mitigation is kernel.unprivileged_userns_clone=0"
        fi
        ;;
    esac
  fi
  if has sudo; then
    SV=$(sudo -V 2>/dev/null | head -n 1 | sed 's/.*[Vv]ersion //' | awk '{print $1}')
    if [ -n "$SV" ]; then
      note "sudo version: $SV"
      if { ver_ge "$SV" 1.8.2 && ver_lt "$SV" 1.8.32; } || { ver_ge "$SV" 1.9.0 && ver_lt "$SV" 1.9.5.2; }; then
        finding HIGH "sudo $SV in Baron Samedit range (CVE-2021-3156: 1.8.2-1.8.31p2, 1.9.0-1.9.5p1)" "" "Heap overflow via sudoedit -s; check with: sudoedit -s '\\' \$(python3 -c 'print(\"A\"*30)')"
      fi
      if ver_ge "$SV" 1.9.14 && ver_lt "$SV" 1.9.17.1; then
        finding HIGH "sudo $SV in chroot range (CVE-2025-32463: 1.9.14 - 1.9.17)" "" "'sudo --chroot' (-R) loads nsswitch.conf from a user-controlled dir -> root; fixed 1.9.17p1"
      fi
    fi
  fi
  if has pkexec; then
    PV=$(pkexec --version 2>/dev/null | awk '{print $NF}')
    if [ -n "$PV" ]; then
      note "pkexec version: $PV"
      if ver_lt "$PV" 0.120 && [ -u "$(command -v pkexec)" ]; then
        finding HIGH "pkexec $PV is SUID and < 0.120 (PwnKit CVE-2021-4034 candidate)" "" "Distros backport fixes under old version numbers; check package changelog (apt changelog policykit-1 / rpm -q --changelog polkit)"
      fi
    fi
  fi
  if has screen; then
    case $(screen -v 2>/dev/null) in
      *4.5.0*) [ -u "$(command -v screen)" ] && finding HIGH "screen 4.5.0 is SUID (local root exploit exists)" "" "searchsploit 'GNU Screen 4.5.0'" ;;
    esac
  fi

  # --- hardening knobs (context)
  {
    for f in /proc/sys/kernel/randomize_va_space /proc/sys/kernel/yama/ptrace_scope /proc/sys/kernel/dmesg_restrict \
             /proc/sys/kernel/kptr_restrict /proc/sys/vm/mmap_min_addr /proc/sys/kernel/unprivileged_userns_clone \
             /proc/sys/user/max_user_namespaces /proc/sys/kernel/unprivileged_bpf_disabled; do
      [ -r "$f" ] && printf '%s = %s\n' "$f" "$(cat "$f" 2>/dev/null)"
    done
  } | show "Kernel hardening sysctls (ptrace_scope=0 -> sudo token / process injection ideas; userns -> userns-based exploits)"
  [ "$(cat /proc/sys/kernel/yama/ptrace_scope 2>/dev/null)" = 0 ] && \
    finding LOW "ptrace_scope = 0 (any process of same uid can be ptraced)" "" "Inject into own-uid processes (e.g. a shell holding a sudo timestamp / creds in memory)"
  { try env | grep -i -E 'pass|pwd|secret|token|api[_-]?key|credential|aws_|ssh_auth' | sed 's/=.*/=<value hidden: see: env>/' ; } | show "Env vars with secret-like names"
  try env | grep -v '^PRIVCHK_' | grep -i -E '^[A-Za-z_]*(pass|pwd|secret|token|api[_-]?key|credential)[A-Za-z_]*=' >/dev/null && \
    finding MED "Secret-like environment variables present" "$(try env | grep -v '^PRIVCHK_' | grep -i -E '^[A-Za-z_]*(pass|pwd|secret|token|api[_-]?key|credential)[A-Za-z_]*=' | head -n 10)" "Try them as passwords for other users / services"
  # tools available (for compiling / transferring)
  _tools=""
  for t in gcc cc make python python2 python3 perl ruby php lua node nc ncat netcat socat wget curl ssh scp tftp ftp base64 xxd openssl sqlite3 git docker mysql psql; do
    has "$t" && _tools="$_tools $t"
  done
  note "Tools on host:$_tools"
  note "Next: confirm any CRIT/HIGH kernel/sudo/pkexec version lead against the distro's own changelog before relying on it (backports keep old-looking version strings) - apt changelog <pkg> / rpm -q --changelog <pkg>; searchsploit <kernel version>"
}

chk_sudo() {
  section "2. Sudo / doas rights"
  if ! has sudo; then note "sudo not installed"; else
    if [ -n "$PRIVCHK_SUDOPASS" ]; then
      # password goes in on stdin (never argv); the old '</dev/null' here overrode the pipe
      SUDOOUT=$(printf '%s\n' "$PRIVCHK_SUDOPASS" | sudo -S -p '' -l 2>&1)
      note "sudo -l run using password from PRIVCHK_SUDOPASS"
    else
      SUDOOUT=$(sudo -n -l 2>&1 </dev/null)
    fi
    case $SUDOOUT in
      *"may run the following"*)
        printf '%s\n' "$SUDOOUT" | show "sudo -l"
        _rules=$(printf '%s\n' "$SUDOOUT" | awk '/may run the following commands/{f=1;next} f&&NF')
        printf '%s\n' "$_rules" > "$T/rules"
        while IFS= read -r line; do
          [ -n "$line" ] || continue
          # (runas) TAGS: cmd, cmd...
          ru=$(printf '%s' "$line" | sed -n 's/^[[:space:]]*(\([^)]*\)).*/\1/p')
          cmds=$(printf '%s' "$line" | sed 's/^[[:space:]]*([^)]*)//; s/\(NOPASSWD\|PASSWD\|SETENV\|NOSETENV\|NOEXEC\|EXEC\|LOG_INPUT\|LOG_OUTPUT\|MAIL\|NOMAIL\|FOLLOW\|NOFOLLOW\):[[:space:]]*//g')
          np=pw; case $line in *NOPASSWD*) np=nopasswd ;; esac
          root_target=0; case $ru in *ALL*|*root*) root_target=1 ;; esac
          case $line in *SETENV*) finding HIGH "sudo rule has SETENV: $line" "" "sudo can keep your env: LD_PRELOAD / PYTHONPATH / PATH tricks run code as the target user" ;; esac
          trimmed=$(printf '%s' "$cmds" | tr -d ' ')
          if [ "$trimmed" = ALL ]; then
            if [ "$root_target" = 1 ] && [ "$np" = nopasswd ]; then
              finding CRIT "sudo: ($ru) NOPASSWD: ALL" "$line" "sudo su -  /  sudo /bin/bash  -> root immediately"
            elif [ "$root_target" = 1 ]; then
              finding HIGH "sudo: ($ru) ALL (password required, but sudo -l worked)" "$line" "You can run anything as root with the password you used: sudo su -"
            else
              finding HIGH "sudo: run ALL as user ($ru)" "$line" "sudo -u $ru /bin/bash -> lateral move"
            fi
            continue
          fi
          printf '%s\n' "$cmds" | tr ',' '\n' | while IFS= read -r c; do
            c=$(printf '%s' "$c" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')
            [ -n "$c" ] || continue
            ( set -f
              set -- $c
              bin=$1
              case $bin in /*) ;; ALL|\!*) exit 0 ;; esac
              sv=HIGH; [ "$root_target" = 1 ] && [ "$np" = nopasswd ] && sv=CRIT
              if gb=$(gbase "$bin"); then
                finding "$sv" "sudo ($ru) $np: $bin is a GTFOBins binary ($gb)" "$line" "sudo $bin ... -> shell/file read/write (https://gtfobins.github.io/gtfobins/$gb/#sudo)"
              fi
              if [ -e "$bin" ] && wr "$bin"; then
                finding CRIT "sudo rule runs $bin which YOU can write" "$line" "Replace/append payload in $bin, then sudo $bin"
              fi
              for arg in "$@"; do
                case $arg in /*) [ -f "$arg" ] && wr "$arg" && finding CRIT "sudo rule: argument/script $arg is writable by you" "$line" "Edit $arg, then run it through sudo" ;; esac
              done
              case $c in
                *\**) finding HIGH "sudo rule contains a wildcard: $c" "$line" "Wildcards match extra args / path traversal (e.g. /bin/cat /var/log/../../etc/shadow); try injecting options" ;;
              esac
              case $bin in
                /*) bd=$(dirname "$bin"); if [ ! -e "$bin" ] && wr "$bd"; then finding HIGH "sudo rule target $bin missing but dir $bd writable" "$line" "Create $bin yourself" ; fi ;;
                *) finding MED "sudo rule uses non-absolute command: $bin" "$line" "Resolved via secure_path normally; check sudoers Defaults" ;;
              esac
            )
          done
        done < "$T/rules"
        ;;
      *"password is required"*|*"a terminal is required"*|*"no tty present"*)
        finding INFO "sudo -l needs a password" "" "Retry with known creds: PRIVCHK_SUDOPASS=... sh privchk-linux.sh  (or run 'sudo -l' by hand)" ;;
      *"not allowed to run sudo"*|*"is not in the sudoers"*|*"may not run sudo"*)
        note "User cannot use sudo" ;;
      *) printf '%s\n' "$SUDOOUT" | head -n 5 | show "sudo -l (unexpected output)" ;;
    esac
    printf '%s\n' "$SUDOOUT" | grep -E 'env_keep|LD_PRELOAD|LD_LIBRARY_PATH|!env_reset|!authenticate|timestamp_timeout|insults|!requiretty|secure_path' | show "sudo Defaults (interesting)"
    printf '%s\n' "$SUDOOUT" | grep -E 'LD_PRELOAD|LD_LIBRARY_PATH' >/dev/null && \
      finding HIGH "sudo keeps LD_PRELOAD / LD_LIBRARY_PATH (env_keep)" "" "Build a shared object with a constructor, sudo LD_PRELOAD=./x.so <allowed cmd>  [GTFOBins/sudo notes]"
    printf '%s\n' "$SUDOOUT" | grep -F '!env_reset' >/dev/null && \
      finding HIGH "sudo Defaults !env_reset" "" "User environment is preserved: LD_PRELOAD / PATH / PYTHONPATH tricks"
    printf '%s\n' "$SUDOOUT" | grep -F '!authenticate' >/dev/null && \
      finding HIGH "sudo Defaults !authenticate" "" "sudo never asks for a password for this user"
  fi
  # sudoers files
  for f in /etc/sudoers; do
    [ -r "$f" ] && [ "$IAMROOT" = 0 ] && finding HIGH "$f is readable by you" "$(grep -v -E '^\s*(#|$)' "$f" 2>/dev/null | head -n 40)" "Read the rules: who may run what"
    wr "$f" && finding CRIT "$f is WRITABLE" "" "Add: $ME ALL=(ALL) NOPASSWD: ALL"
  done
  if [ -d /etc/sudoers.d ]; then
    wr /etc/sudoers.d && finding CRIT "/etc/sudoers.d is writable" "" "Drop a sudoers snippet granting yourself NOPASSWD ALL"
    find /etc/sudoers.d -type f 2>/dev/null | while IFS= read -r f; do
      wr "$f" && finding CRIT "$f is WRITABLE" "" "Edit sudoers snippet"
      [ -r "$f" ] && [ "$IAMROOT" = 0 ] && finding MED "$f is readable" "$(grep -v -E '^\s*(#|$)' "$f" | head -n 20)" "Rules show privileged helpers"
    done
  fi
  for f in /etc/doas.conf /usr/local/etc/doas.conf; do
    [ -r "$f" ] && finding HIGH "doas config readable: $f" "$(grep -v -E '^\s*(#|$)' "$f")" "'permit nopass' lines = passwordless root via doas (GTFOBins also apply)"
    wr "$f" && finding CRIT "$f is WRITABLE" "" "permit nopass $ME as root"
  done
  # sudo timestamp / cached tokens
  if [ -d /var/run/sudo/ts ] || [ -d /run/sudo/ts ]; then note "sudo timestamp dir exists (/run/sudo/ts) - tokens cached only for root-readable"; fi
  note "Next: gtfobins.github.io for the exact technique on any binary matched above; if sudo -l needed a password you don't have yet, retry once you find one (PRIVCHK_SUDOPASS=...)"
}

chk_suid() {
  section "3. SUID / SGID binaries & capabilities"
  ffind -type f \( -perm -4000 -o -perm -2000 \) -print > "$T/suidlist"
  if [ -s "$T/suidlist" ]; then
    while IFS= read -r f; do ls -l "$f" 2>/dev/null; done < "$T/suidlist" | show "All SUID/SGID files (ls -l)"
    while IFS= read -r f; do
      [ -f "$f" ] || continue
      base=${f##*/}
      kind=SGID; [ -u "$f" ] && kind=SUID
      owner=$(ls -ld "$f" 2>/dev/null | awk '{print $3}')
      grp=$(ls -ld "$f" 2>/dev/null | awk '{print $4}')
      [ "$kind" = SGID ] && owner=$grp
      if wr "$f"; then finding CRIT "$kind $f is WRITABLE by you (owner $owner)" "" "Overwrite with a payload and run it"; continue; fi
      case $f in /tmp/*|/var/tmp/*|/dev/shm/*|/home/*|/opt/*|/srv/*|/mnt/*|/media/*|/usr/local/*)
          odd=1 ;; *) odd=0 ;; esac
      if gb=$(gbase "$f") && [ "$kind" = SUID ]; then
        sv=HIGH; [ "$owner" = root ] && sv=CRIT
        is_default_suid "$base" && sv=MED
        finding "$sv" "SUID $f (owner $owner) is a GTFOBins binary ($gb)" "" "https://gtfobins.github.io/gtfobins/$gb/#suid  e.g. $f -p / file read-write / shell"
      elif [ "$kind" = SUID ] && [ "$owner" != root ]; then
        finding HIGH "SUID $f owned by '$owner' (not root)" "" "Run as $owner -> lateral move / their files"
      elif [ "$kind" = SUID ] && ! is_default_suid "$base"; then
        sv=MED; [ "$odd" = 1 ] && sv=HIGH
        finding "$sv" "Non-standard SUID binary: $f (owner $owner)" "" "Custom SUID: ltrace/strace it, strings for relative commands (PATH hijack), shared-object search path (RPATH, writable lib dirs), argv/env handling"
      elif [ "$kind" = SGID ] && ! is_default_suid "$base"; then
        case $grp in shadow|disk|root|adm|docker|lxd|staff|sudo) finding MED "SGID $f with group '$grp'" "" "Group '$grp' grants special read/write rights" ;; esac
      fi
    done < "$T/suidlist"
  else note "No SUID/SGID files found"; fi

  # capabilities
  if has getcap; then
    tmo 25 getcap -r / 2>/dev/null > "$T/caps"
    [ -s "$T/caps" ] && show "File capabilities (getcap -r /)" < "$T/caps"
    while IFS= read -r line; do
      [ -n "$line" ] || continue
      path=${line%% *}
      caps=${line#* }
      gb=""
      gb=$(gbase "$path")
      case $caps in
        *cap_setuid*|*cap_setgid*)
          if [ -n "$gb" ]; then finding CRIT "File capability $caps on GTFOBins binary $path" "" "e.g. python: $path -c 'import os;os.setuid(0);os.system(\"/bin/sh\")'  (GTFOBins #capabilities)"
          else finding HIGH "File capability $caps on $path" "" "setuid(0) capable binary - check if it can run commands or load code"; fi ;;
        *cap_dac_override*|*cap_dac_read_search*|*cap_fowner*|*cap_chown*)
          sv=HIGH; [ -n "$gb" ] && sv=CRIT
          finding "$sv" "File capability $caps on $path" "" "Bypasses file permission checks: read /etc/shadow, write /etc/passwd or root's keys" ;;
        *cap_sys_admin*|*cap_sys_ptrace*|*cap_sys_module*|*cap_net_admin*|*cap_sys_rawio*)
          finding HIGH "File capability $caps on $path" "" "Powerful capability (mount / inject / load module / raw access)" ;;
        *cap_net_raw*|*cap_net_bind_service*) finding LOW "File capability $caps on $path" "" "" ;;
        *) finding MED "File capability $caps on $path" "" "Review what this binary can do with the capability" ;;
      esac
    done < "$T/caps"
  else note "getcap not found - capabilities not enumerated (try: /usr/sbin/getcap -r / 2>/dev/null)"; fi
  # own capabilities
  _eff=$(awk '/^CapEff/{print $2}' /proc/self/status 2>/dev/null)
  [ -n "$_eff" ] && note "Current process CapEff=$_eff"
  case $_eff in 0000003fffffffff|000001ffffffffff|0000000fffffffff|000001fffffffffff)
    [ "$IAMROOT" = 0 ] && finding HIGH "Process has a full capability set but uid != 0 (CapEff=$_eff)" "" "Privileged container / capsh-based shell: mount host disks, cgroup release_agent, ptrace host PIDs" ;; esac
  note "Next: gtfobins.github.io (#suid / #capabilities tab) for the exact technique; ltrace/strace a non-standard SUID binary and strings it for relative-path commands or a writable RPATH/library dir"
}

chk_files() {
  section "4. Sensitive files & permissions"
  # passwd / shadow / group
  wr /etc/passwd && finding CRIT "/etc/passwd is WRITABLE" "" "Add a root-uid user with a known hash (openssl passwd -1 / -6)"
  [ -r /etc/shadow ] && [ "$IAMROOT" = 0 ] && finding CRIT "/etc/shadow is READABLE" "$(awk -F: '$2 ~ /^\$/ {print $1":"substr($2,1,24)"..."}' /etc/shadow 2>/dev/null)" "Crack: hashcat -m 1800 (sha512crypt) / 500 (md5crypt) / 3200 (bcrypt) / 7400 (sha256crypt); john --wordlist=rockyou"
  wr /etc/shadow && finding CRIT "/etc/shadow is WRITABLE" "" "Replace root's hash"
  for f in /etc/shadow- /etc/shadow.bak /etc/passwd- /etc/master.passwd /var/backups/shadow.bak /var/backups/passwd.bak /var/backups/shadow; do
    [ -r "$f" ] && [ "$IAMROOT" = 0 ] && finding HIGH "Backup of account DB readable: $f" "" "Backups are often world-readable even when /etc/shadow is not"
  done
  wr /etc/group && finding HIGH "/etc/group is WRITABLE" "" "Add yourself to sudo/root/docker/shadow groups"
  awk -F: '$3==0 && $1!="root"{print $1}' /etc/passwd 2>/dev/null | while IFS= read -r u; do
    finding HIGH "Extra uid-0 account in /etc/passwd: $u" "" "su $u (look for its password/hash)"; done
  awk -F: '$2!="x" && $2!="*" && $2!="!" && $2!="" {print $1":"$2}' /etc/passwd 2>/dev/null | while IFS= read -r l; do
    finding HIGH "Password hash stored in /etc/passwd: $l" "" "Crack it - /etc/passwd hash takes precedence over shadow"; done
  awk -F: '$2=="" {print $1}' /etc/passwd 2>/dev/null | while IFS= read -r l; do
    finding HIGH "Empty password field in /etc/passwd for: $l" "" "su $l with empty password"; done
  awk -F: '$7 !~ /(nologin|false|sync|shutdown|halt)$/ && $7!="" {print $1" (uid "$3") home="$6" shell="$7}' /etc/passwd 2>/dev/null | show "Accounts with a login shell"

  # system files that influence root execution
  for f in /etc/ld.so.preload /etc/ld.so.conf /etc/crontab /etc/anacrontab /etc/rc.local /etc/profile /etc/bash.bashrc /etc/environment \
           /etc/exports /etc/fstab /etc/hosts /etc/ssh/sshd_config /etc/pam.d/sudo /etc/pam.d/su /etc/security/opasswd /etc/sysctl.conf \
           /etc/inittab /etc/rc.d/rc.local /root/.bashrc /root/.profile; do
    [ -e "$f" ] && wr "$f" && finding CRIT "$f is WRITABLE" "" "File influences root-run code (login/boot/cron/preload) - append payload"
  done
  for d in /etc/ld.so.conf.d /etc/profile.d /etc/cron.d /etc/init.d /etc/rc.d /etc/pam.d /etc/update-motd.d /etc/apt/apt.conf.d /etc/sudoers.d /etc/systemd/system /etc/xdg/autostart /etc/NetworkManager/dispatcher.d /etc/logrotate.d /etc/modprobe.d /etc/modules-load.d; do
    [ -d "$d" ] || continue
    wr "$d" && finding CRIT "Directory $d is WRITABLE" "" "Create a new file there (cron.d/profile.d/ld.so.conf.d/update-motd.d etc.) that root will process"
    writable_under f "$d" | while IFS= read -r f; do finding HIGH "Writable file under $d: $f" "" "Edit: executed/read by root at boot/login/cron/package ops"; done
  done
  # PAM: nullok (empty passwords accepted) and a non-default auth module swapped in
  if [ -d /etc/pam.d ]; then
    grep -l 'nullok' /etc/pam.d/* 2>/dev/null | while IFS= read -r f; do
      finding MED "PAM nullok in $f (empty passwords may be accepted)" "$(grep nullok "$f" 2>/dev/null)" "Try logging in / su-ing as accounts with an empty password field in /etc/shadow (see the passwd/shadow findings above)"
    done
    grep -l 'pam_permit\.so' /etc/pam.d/su /etc/pam.d/sudo /etc/pam.d/system-auth /etc/pam.d/common-auth 2>/dev/null | while IFS= read -r f; do
      finding HIGH "pam_permit.so present in $f (always succeeds)" "$(grep pam_permit "$f" 2>/dev/null)" "If this stack is actually consulted, auth for this service is bypassed entirely - confirm it's not commented out"
    done
  fi
  [ -r /root ] && [ "$IAMROOT" = 0 ] && finding HIGH "/root is readable/listable" "$(ls -la /root 2>/dev/null | head -n 30)" "Look for keys, history, notes, .bash_history"
  [ -r /etc/ld.so.preload ] && note "/etc/ld.so.preload exists: $(cat /etc/ld.so.preload 2>/dev/null | head -n 3)"
  [ -r /etc/exports ] && grep -v '^#' /etc/exports 2>/dev/null | show "/etc/exports"
  grep -E 'no_root_squash|no_all_squash' /etc/exports 2>/dev/null | grep -v '^#' | while IFS= read -r l; do
    finding HIGH "NFS export with no_root_squash/no_all_squash: $l" "" "From Kali (as root): mount -t nfs host:/share /mnt; copy a SUID shell (chmod +s), run it on target"; done
  # fstab/mount creds
  grep -i -E 'password=|credentials=|username=' /etc/fstab /proc/mounts 2>/dev/null | show "Mount entries with credentials"
  grep -i -E 'password=|credentials=' /etc/fstab 2>/dev/null | grep -v '^#' >/dev/null && \
    finding HIGH "Credentials in /etc/fstab" "$(grep -i -E 'password=|credentials=' /etc/fstab | grep -v '^#')" "Try the password for local users / root"
  # mounts
  { try mount; } | grep -v -E ' type (proc|sysfs|devpts|tmpfs|cgroup2?|securityfs|debugfs|tracefs|mqueue|hugetlbfs|fusectl|configfs|pstore|bpf|autofs|binfmt_misc|devtmpfs) ' | show "Mounts"
  [ -r /etc/fstab ] && grep -v -E '^\s*#|^\s*$' /etc/fstab | show "/etc/fstab"
  # world/group-writable files in privileged places
  _w=$T/wfiles
  writable_under f /etc /opt /usr/local /usr/lib /lib /lib64 /usr/bin /usr/sbin /bin /sbin /boot /srv /var/www /var/backups /var/spool /var/lib /usr/share /root /etc/systemd 2>/dev/null \
     | grep -v -E '^/(proc|sys|dev|run)/' | sort -u > "$_w"
  if [ -s "$_w" ]; then
    grep -E '^/(etc|bin|sbin|lib|lib64|usr/bin|usr/sbin|usr/lib|boot|root)/' "$_w" | while IFS= read -r f; do
      finding HIGH "Writable system file: $f" "" "Root-trusted location; find who executes/reads it (cron, service, login)"; done
    grep -v -E '^/(etc|bin|sbin|lib|lib64|usr/bin|usr/sbin|usr/lib|boot|root)/' "$_w" | show "Writable files in app/data dirs (opt, srv, www, var, usr/local, ...) - check if root runs them"
  fi
  writable_under d /etc /opt /usr/local/bin /usr/local/sbin /usr/local/lib /usr/lib /usr/bin /usr/sbin /bin /sbin /lib /srv /var/www /var/backups /var/spool/cron /boot 2>/dev/null | sort -u | while IFS= read -r d; do
    case $d in /etc/*|/usr/bin*|/usr/sbin*|/bin*|/sbin*|/usr/local/bin*|/usr/local/sbin*|/lib*|/usr/lib*|/boot*|/var/spool/cron*) finding HIGH "Writable system directory: $d" "" "Can add files that privileged processes may pick up (PATH/lib/cron/profile hijack)" ;; esac
  done
  # writable sockets (docker.sock etc.)
  find /var/run /run /tmp /var/tmp -type s 2>/dev/null | while IFS= read -r s; do
    case $s in
      */docker.sock|*/podman.sock|*/containerd.sock|*/crio.sock) wr "$s" && finding CRIT "Container socket writable: $s" "" "docker -H unix://$s run -v /:/mnt --rm -it alpine chroot /mnt sh" ;;
      */tmux-0/*|/tmp/screens/S-root/*|*/screen/S-root/*) wr "$s" && finding HIGH "Root tmux/screen socket writable: $s" "" "Attach to the root session: tmux -S $s attach" ;;
      *) wr "$s" && note "writable socket: $s" ;;
    esac
  done
  # home directories
  ls -la /home 2>/dev/null | show "/home"
  for h in /home/*; do
    [ -d "$h" ] || continue
    [ "$h" = "/home/$ME" ] && continue
    if [ -r "$h" ] && [ "$IAMROOT" = 0 ]; then
      finding MED "Other user's home is readable: $h" "$(ls -la "$h" 2>/dev/null | head -n 20)" "Look for .ssh/, history, notes, config files with creds"
    fi
    wr "$h" && finding HIGH "Other user's home is WRITABLE: $h" "" "Plant .ssh/authorized_keys / .bashrc / .profile for that user"
  done
  # PATH hygiene
  _oldifs=$IFS; IFS=:
  for p in $PATH; do
    case $p in ''|.) finding MED "PATH contains empty/'.' entry" "" "Current dir is searched for commands - plant a binary where privileged scripts run" ;; esac
    [ -n "$p" ] && [ -d "$p" ] && wr "$p" && finding MED "Writable directory in your PATH: $p" "" "If a root cron/script/sudo cmd resolves a command through a PATH that includes this dir, drop a same-named binary"
  done
  IFS=$_oldifs
  # interpreter search-path hijack: PYTHONPATH/PERL5LIB/RUBYLIB/NODE_PATH pointing at a dir we can write.
  # Same idea as PATH hijack but for a script interpreter's *module* search order - if a privileged
  # process (cron, a sudo rule with SETENV/!env_reset, a service) inherits one of these, a same-named
  # module/gem/package placed first in the writable dir loads instead of the real one.
  for _pv in PYTHONPATH PERL5LIB PERLLIB RUBYLIB NODE_PATH GEM_PATH; do
    eval "_pval=\${$_pv:-}"
    [ -n "$_pval" ] || continue
    note "$_pv=$_pval"
    _oldifs=$IFS; IFS=:
    for _pd in $_pval; do
      [ -n "$_pd" ] && [ -d "$_pd" ] && wr "$_pd" && finding HIGH "Writable directory in \$$_pv: $_pd" "" "If a root-run script/sudo rule inherits $_pv, a same-named module/library dropped here loads instead of the real one"
    done
    IFS=$_oldifs
  done
  note "Next: hashcat/john on any shadow/passwd hash; showmount -e <this host> from another box to confirm an no_root_squash NFS export is actually reachable"
}

chk_cron() {
  section "5. Cron, timers & scheduled execution"
  { ls -la /etc/cron* /etc/anacrontab 2>/dev/null; } | show "Cron dirs (ls -la)"
  [ -r /etc/crontab ] && grep -v -E '^\s*#|^\s*$' /etc/crontab | show "/etc/crontab"
  for f in /etc/cron.d/* /var/spool/cron/crontabs/* /var/spool/cron/*; do :; done  # (no globs under set -f-less shells needed)
  { find /etc/cron.d /var/spool/cron /etc/anacrontab -type f 2>/dev/null; echo /etc/crontab; } | while IFS= read -r cf; do
    [ -r "$cf" ] || continue
    [ "$cf" = /etc/crontab ] || { echo "--- $cf"; grep -v -E '^\s*#|^\s*$' "$cf"; } | show "Cron file $cf"
    wr "$cf" && finding CRIT "Cron file $cf is WRITABLE" "" "Add '* * * * * root <your command>'"
    # PATH= lines
    grep -E '^\s*PATH=' "$cf" 2>/dev/null | head -n 1 | sed 's/.*PATH=//' | tr ':' '\n' | while IFS= read -r pd; do
      [ -d "$pd" ] && wr "$pd" && finding HIGH "Cron PATH includes writable dir $pd (in $cf)" "" "Commands run by cron without a full path can be hijacked from $pd"
    done
    grep -v -E '^\s*#|^\s*$' "$cf" 2>/dev/null | grep -v -E '^\s*[A-Za-z_]+=' | while IFS= read -r l; do
      # every absolute path token of a cron command
      printf '%s\n' "$l" | tr ' \t;|&()<>"`' '\n\n\n\n\n\n\n\n\n\n\n\n' | grep '^/' | while IFS= read -r tok; do
        tok=$(printf '%s' "$tok" | sed "s/['\"]//g")
        if [ -f "$tok" ] && wr "$tok"; then finding CRIT "Cron ($cf) runs $tok which YOU can write" "$l" "Append a payload; wait for the schedule"
        elif [ ! -e "$tok" ] && [ -d "$(dirname "$tok")" ] && wr "$(dirname "$tok")"; then finding HIGH "Cron ($cf) references missing $tok in writable dir" "$l" "Create $tok yourself"
        elif [ -d "$tok" ] && wr "$tok"; then finding MED "Cron ($cf) references writable dir $tok" "$l" "If files in it are executed/archived by root, plant one"
        fi
        # a cron script you can only READ still often hands you a cleartext credential on a
        # command line (mysqldump -p..., PGPASSWORD=, sshpass -p, curl -u u:p) - a direct reuse win
        if [ -f "$tok" ] && [ -r "$tok" ]; then
          cc=$(grep -I -i -E -m3 '(^|[[:space:]])-p[^[:space:]=-][^[:space:]]{2,}|--password[=[:space:]]|sshpass[[:space:]]+-p|PGPASSWORD=[^[:space:]]|curl[^\n]*[[:space:]]-u[[:space:]]*[^[:space:]]+:' "$tok" 2>/dev/null | cut -c1-200)
          [ -n "$cc" ] && finding HIGH "Cron script $tok (run by root) has a cleartext credential" "$cc" "Reuse the password for that service/user (password reuse against root and local accounts)"
        fi
      done
      case $l in
        *tar*\**|*rsync*\**|*chown*\**|*chmod*\**|*7z*\**|*zip*\**) finding HIGH "Wildcard (*) in cron job using tar/rsync/chown/chmod/7z/zip ($cf)" "$l" "Wildcard injection: create files named like options, e.g. '--checkpoint=1' '--checkpoint-action=exec=sh x.sh' (tar)" ;;
        *\**) finding MED "Wildcard (*) in cron command ($cf)" "$l" "Check whether file names in that dir are attacker-controllable" ;;
      esac
      # relative commands: first token of the command field (not starting with '/').
      # A root cron that runs a bare name resolves it through the cron PATH -> if any PATH dir is
      # writable (flagged above), that bare name is hijackable. (crontab/cron.d have a user field
      # before the command; user spools do not.)
      first=$(printf '%s' "$l" | awk '{ if ($1 ~ /^(@|[0-9*\/,-])/) { n=($1 ~ /^@/)?2:6; if ("'"$cf"'" !~ /crontabs|spool\/cron/) n++; print $n } }' 2>/dev/null)
      case $first in
        /*|''|'['|'('|.|test|cd|exec|if|for|while|then|do|echo|true|false|:) : ;;  # absolute / shell construct / handled elsewhere
        *=*) : ;;                                                                          # env assignment, not a command
        *) finding HIGH "Cron ($cf) runs relative command '$first' (resolved via \$PATH)" "$l" "Root runs a bare command name: if any dir in the cron PATH is writable (see PATH findings), drop a '$first' there" ;;
      esac
    done
  done
  # periodic dirs
  for d in /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly; do
    [ -d "$d" ] || continue
    wr "$d" && finding CRIT "$d is WRITABLE" "" "Drop an executable script - run-parts executes it as root"
    find "$d" -type f 2>/dev/null | while IFS= read -r f; do
      wr "$f" && finding CRIT "Periodic cron script $f is WRITABLE" "" "Append payload; executed as root by run-parts"
    done
  done
  # user crontab
  { try crontab -l; } | show "Your crontab (crontab -l)"
  # systemd timers
  if has systemctl; then
    { try systemctl list-timers --all --no-pager; } | show "systemd timers"
  fi
  # at jobs
  { try atq; } | show "at queue"
  # process watch (pspy-like)
  if [ "$WATCH" -gt 0 ]; then
    note "Watching processes for ${WATCH}s ..."
    ps -eo user=,args= 2>/dev/null | sort -u > "$T/p0"
    cp "$T/p0" "$T/pall"
    i=0
    while [ "$i" -lt "$WATCH" ]; do
      ps -eo user=,args= 2>/dev/null | sort -u >> "$T/pall"; sleep 1; i=$((i + 1))
    done
    sort -u "$T/pall" > "$T/pnew"
    comm -13 "$T/p0" "$T/pnew" | grep -v -E 'ps -eo|sort -u|sleep 1|privchk' > "$T/pdiff"
    show "Processes that appeared during the watch (candidates: cron/timers/cleanup scripts)" < "$T/pdiff"
    grep -E '^root ' "$T/pdiff" | while IFS= read -r l; do
      finding MED "Short-lived ROOT process observed: $l" "" "Find the script/binary behind it and check if you can write it or its dir / PATH / wildcards"
    done
  fi
  note "Next: pspy (static binary, download separately) for a longer/more reliable process watch than -w; re-check after any package install/update triggers a new cron/postinst script"
}

chk_services() {
  section "6. systemd units, init scripts & running processes"
  # systemd unit files and their Exec* targets
  UD="/etc/systemd/system /lib/systemd/system /usr/lib/systemd/system /run/systemd/system /usr/local/lib/systemd/system"
  for d in $UD; do
    [ -d "$d" ] && wr "$d" && finding CRIT "systemd unit dir $d is WRITABLE" "" "Create a .service (User=root) -> systemctl start/enable if allowed, or wait for reboot"
  done
  for d in $UD; do
    [ -d "$d" ] || continue
    find "$d" \( -name '*.service' -o -name '*.timer' -o -name '*.socket' -o -name '*.path' \) 2>/dev/null | while IFS= read -r u; do
      # A masked unit is a symlink to /dev/null (a world-writable char device), so -w is
      # true for it even though writing there is a no-op, not a privesc. Require a regular
      # file (after symlink resolution): that still catches a unit symlinked to a writable
      # real file, but drops the /dev/null masks that produced a wall of false CRITs.
      [ -f "$u" ] && wr "$u" && finding CRIT "systemd unit $u is WRITABLE" "" "Change ExecStart=; restart (sudo systemctl restart ...) or wait for reboot/timer"
    done
    grep -r -H -E '^(ExecStart|ExecStartPre|ExecStartPost|ExecStop|ExecReload)=' "$d" 2>/dev/null | while IFS= read -r l; do
      unit=${l%%:*}; cmd=${l#*:}; cmd=${cmd#*=}
      tgt=$(printf '%s' "$cmd" | sed 's/^[-@+!:]*//' | awk '{print $1}')
      case $tgt in /*) ;; *) continue ;; esac
      if [ -f "$tgt" ] && wr "$tgt"; then finding CRIT "Service binary/script $tgt (unit $unit) is WRITABLE" "$cmd" "Replace it, restart service or wait for reboot"
      elif [ ! -e "$tgt" ] && [ -d "$(dirname "$tgt")" ] && wr "$(dirname "$tgt")"; then finding HIGH "Unit $unit points to missing $tgt in WRITABLE dir" "$cmd" "Create it"
      fi
      case $cmd in *\ /*|*\ \'*|*\ \"*) for a in $cmd; do case $a in /*) [ -f "$a" ] && wr "$a" && finding CRIT "File $a used by unit $unit is WRITABLE" "$cmd" "Edit it" ;; esac; done ;; esac
    done
  done
  # init.d
  [ -d /etc/init.d ] && find /etc/init.d -type f 2>/dev/null | while IFS= read -r f; do
    wr "$f" && finding CRIT "Init script $f is WRITABLE" "" "Runs as root on boot/service start"; done
  # processes
  ps aux 2>/dev/null | show "Process list (ps aux)"
  ps -eo user=,pid=,args= 2>/dev/null | awk '$1=="root"' > "$T/rootps"
  # writable executables of root processes
  while IFS= read -r l; do
    exe=$(printf '%s' "$l" | awk '{print $3}')
    case $exe in /*) [ -f "$exe" ] && wr "$exe" && finding CRIT "Root process runs a binary you can WRITE: $exe" "$l" "Replace it and wait for restart/respawn" ;; esac
    # interpreter + script
    # set -f: process args may contain glob characters; don't expand them against the filesystem
    ( set -f
      for a in $(printf '%s' "$l" | cut -d' ' -f4-); do
        case $a in /*) [ -f "$a" ] && wr "$a" && finding CRIT "Root process uses a file you can WRITE: $a" "$l" "Edit and wait for/trigger reload" ;; esac
      done )
  done < "$T/rootps"
  # secrets on command lines
  ps -eo user=,pid=,args= 2>/dev/null | grep -i -E '(pass(word|wd)?|pwd|secret|token)[= ]|-p[ ]?[^ ]|sshpass|mysql .*-p' | grep -v -E 'grep|privchk' | show "Command lines that may contain secrets"
  ps -eo user=,pid=,args= 2>/dev/null | grep -i -E '(pass(word|wd)?|pwd|secret|token)=|sshpass|mysql.* -p[^ ]' | grep -v -E 'grep|privchk' | head -n 5 | while IFS= read -r l; do
    finding MED "Secret-like value on a process command line" "$l" "Ps shows args to everyone - try as password elsewhere"; done
  # interesting root services
  grep -i -E 'mysql|mariadb|postgres|redis|mongo|tomcat|jenkins|apache|nginx|docker|containerd|exim|postfix|smbd|nfs|rsync|vnc|cups|webmin|splunk|elastic|gitlab|ftp' "$T/rootps" | show "Root-owned services worth researching (versions -> searchsploit; creds in config; DB -> UDF)"
  # /proc readable env of other processes
  if [ "$IAMROOT" = 0 ]; then
    for p in /proc/[0-9]*; do
      [ -r "$p/environ" ] || continue
      case $(stat -c %u "$p" 2>/dev/null) in "$MYUID") continue ;; esac
      tr '\0' '\n' < "$p/environ" 2>/dev/null | grep -i -E '^[A-Za-z_]*(pass|secret|token|key)[A-Za-z_]*=' | head -n 3 | while IFS= read -r l; do
        finding HIGH "Readable /proc environ of another user's process ($p) has: ${l%%=*}=..." "$l" "hidepid not set: environment leaks secrets"; done
    done 2>/dev/null
  fi
  note "Next: systemctl cat <unit> for the full unit file behind any writable-service finding; ltrace/strace a root process you can't write, to see what IT reads/writes"
}

chk_network() {
  section "7. Network & internal services"
  { try ip -br addr || try ifconfig -a; } | show "Interfaces"
  { try ip route || try route -n; } | show "Routes"
  { try ip neigh || try arp -an; } | show "ARP / neighbours"
  cat /etc/hosts /etc/resolv.conf 2>/dev/null | grep -v -E '^\s*(#|$)' | show "hosts / resolv.conf"
  if has ss; then ss -tulnp 2>/dev/null > "$T/listen"; LS=ss
  elif has netstat; then netstat -tulnp 2>/dev/null > "$T/listen"; LS=netstat
  else LS=proc; : > "$T/listen"; fi
  if [ "$LS" = proc ]; then
    # fallback: decode /proc/net/tcp (IPv4 + IPv6 low-order) listening sockets (state 0A)
    awk 'function hex(s,  i,c,v){v=0;s=toupper(s);for(i=1;i<=length(s);i++){c=index("0123456789ABCDEF",substr(s,i,1))-1;v=v*16+c}return v}
         FNR>1 && $4=="0A"{split($2,a,":");ip=a[1];printf "%s:%d\n", (ip=="0100007F"?"127.0.0.1":(ip=="00000000"?"0.0.0.0":ip)), hex(a[2])}' \
      /proc/net/tcp /proc/net/tcp6 2>/dev/null | sort -u > "$T/listen.raw"
    show "Listening TCP sockets (from /proc/net/tcp; no ss/netstat)" < "$T/listen.raw"
    awk -F: '$1=="127.0.0.1"||$1 ~ /^0{31}1$/ {print $NF}' "$T/listen.raw" | sort -un > "$T/lo.ports"
  else
    show "Listening sockets ($LS)" < "$T/listen"
    awk '{for(i=1;i<=NF;i++) if ($i ~ /^(127\.0\.0\.[0-9]+|\[?::1\]?|localhost):[0-9]+$/) {n=split($i,a,":"); print a[n]}}' "$T/listen" | sort -un > "$T/lo.ports"
  fi
  if [ -s "$T/lo.ports" ]; then
    finding MED "Services bound to loopback only: $(tr '\n' ' ' < "$T/lo.ports")" "" "Not visible in an external nmap - port-forward (ssh -L / chisel / ligolo) and test creds/versions: web admin panels, DBs, debug ports"
  fi
  _listencat=$(cat "$T/listen" "$T/listen.raw" 2>/dev/null)
  case $_listencat in *:27017*|*:11211*) note "Database/cache service listening (mongo/memcached): check default/no creds" ;; esac
  # active, read-only reachability checks for the classic "root/no password" DB misconfig - one
  # trivial query each, nothing written, short connect-timeout + tmo backstop so an unreachable or
  # firewalled port can't stall the run (same local-enumeration exception as the docker/lxd checks)
  if [ "$IAMROOT" = 0 ]; then
    case $_listencat in *:3306*)
      has mysql && tmo 5 mysql -h 127.0.0.1 -u root -N --connect-timeout=3 -e 'select 1' </dev/null >/dev/null 2>&1 && \
        finding CRIT "MySQL/MariaDB on 127.0.0.1 accepts 'root' with no password" "" "mysql -h 127.0.0.1 -u root  ->  UDF exploit if FILE priv + writable plugin dir, else LOAD_FILE()/INTO OUTFILE for file read/write [searchsploit mysql udf]" ;;
    esac
    case $_listencat in *:5432*)
      has psql && tmo 5 psql -h 127.0.0.1 -U postgres -w --connect-timeout=3 -tAc 'select 1' </dev/null >/dev/null 2>&1 && \
        finding CRIT "PostgreSQL on 127.0.0.1 accepts 'postgres' with no password" "" "psql -h 127.0.0.1 -U postgres  ->  COPY (SELECT '') TO PROGRAM 'id'  for RCE as the postgres OS user (older/no-RDS builds); \\copy for local file read" ;;
    esac
    case $_listencat in *:6379*)
      has redis-cli && [ "$(tmo 5 redis-cli -h 127.0.0.1 ping 2>/dev/null)" = PONG ] && \
        finding HIGH "Redis on 127.0.0.1 answers PING with no authentication" "" "redis-cli -h 127.0.0.1 -> CONFIG SET dir /var/spool/cron/crontabs; CONFIG SET dbfilename root; SET x '* * * * * curl .. |sh'; SAVE  (needs redis to run as root/writable cron dir) - or write authorized_keys if a home dir is writable to redis's user" ;;
    esac
  fi
  { try ss -tnp state established || try netstat -tn; } | show "Established connections"
  note "Next: ssh -L / chisel / ligolo-ng to reach a loopback-only service from outside; try any creds found elsewhere against any DB that didn't accept blank auth above"
}

chk_creds() {
  section "8. Credentials, keys & interesting files"
  # shell history
  find /home /root /tmp /var/tmp /opt /srv -maxdepth 4 -type f \( -name '.*_history' -o -name '.history' -o -name '.lesshst' -o -name '.viminfo' -o -name '.mysql_history' -o -name '.psql_history' -o -name '.python_history' \) 2>/dev/null | while IFS= read -r f; do
    [ -r "$f" ] || continue
    sz=$(wc -c < "$f" 2>/dev/null | tr -d ' ')
    [ "${sz:-0}" -gt 0 ] || continue
    hits=$(grep -i -E 'pass|pwd|secret|token|ssh |sshpass|mysql .*-p|curl .*(-u|--user)|wget .*password|su |sudo |openssl|gpg|htpasswd|scp |key' "$f" 2>/dev/null | head -n 15)
    case $f in "$HOME"/*) sev=MED ;; *) sev=HIGH ;; esac
    if [ -n "$hits" ]; then finding "$sev" "Readable history file with interesting lines: $f" "$hits" "Look for typed passwords/commands; check other users' history first"
    else note "history file readable: $f (${sz}B, nothing obvious)"; fi
  done
  # SSH material
  find /home /root /etc /opt /var /srv /mnt /tmp /media -maxdepth 6 -type f \( -name '*id_rsa*' -o -name '*id_dsa*' -o -name '*id_ecdsa*' -o -name '*id_ed25519*' -o -name '*.pem' -o -name '*.ppk' -o -name '*.key' -o -name '*.p12' -o -name '*.pfx' -o -name '*.kdbx' -o -name '*.ovpn' \) ! -name '*.pub' 2>/dev/null | while IFS= read -r f; do
    [ -r "$f" ] || continue
    if grep -q -E 'PRIVATE KEY' "$f" 2>/dev/null; then
      own=$(ls -l "$f" 2>/dev/null | awk '{print $3}')
      sev=HIGH; [ "$own" = "$ME" ] && sev=LOW
      finding "$sev" "Readable private key: $f (owner $own)" "" "chmod 600 copy; ssh -i key user@host (try root and key owner; 'ssh2john' if passphrase-protected)"
    elif grep -q -E 'BEGIN CERTIFICATE' "$f" 2>/dev/null; then
      : # public certificate / CA bundle, not a secret - skip
    else
      finding MED "Readable credential container: $f" "" "kdbx -> keepass2john; ovpn/p12 -> may hold creds/keys"
    fi
  done
  find /home /root -maxdepth 4 -name authorized_keys 2>/dev/null | while IFS= read -r f; do
    wr "$f" && [ "${f%%/.ssh/*}" != "$HOME" ] && finding CRIT "authorized_keys WRITABLE: $f" "" "Add your public key -> ssh in as that user (root if /root)"
  done
  find /home /root -maxdepth 3 -type d -name .ssh 2>/dev/null | while IFS= read -r d; do
    wr "$d" && [ "$d" != "$HOME/.ssh" ] && finding CRIT ".ssh directory WRITABLE: $d" "" "Create authorized_keys"
  done
  [ -n "$SSH_AUTH_SOCK" ] && note "SSH agent socket in env: $SSH_AUTH_SOCK (ssh-add -l shows loaded keys)"
  # other users' forwarded ssh-agent sockets: if one is accessible, SSH_AUTH_SOCK=<theirs> ssh-add -l
  # lets you sign with their loaded keys without ever seeing the private key material
  find /tmp -maxdepth 2 -type s -name 'agent.*' 2>/dev/null | while IFS= read -r s; do
    case $s in "${SSH_AUTH_SOCK:-__none__}") continue ;; esac
    owner=$(ls -l "$s" 2>/dev/null | awk '{print $3}')
    [ "$owner" = "$ME" ] && continue
    if [ -r "$s" ] || [ -w "$s" ]; then
      sev=MED; [ "$owner" = root ] && sev=HIGH
      finding "$sev" "Accessible ssh-agent socket belonging to '$owner': $s" "" "SSH_AUTH_SOCK=$s ssh-add -l  (if it lists keys, SSH_AUTH_SOCK=$s ssh $owner@localhost signs with their key - no private key needed)"
    fi
  done
  # well-known credential/config files
  find /home /root /opt /srv /var/www /var/lib /etc /usr/local /mnt /tmp /var/backups /var/mail /var/spool -maxdepth 6 -type f \( \
      -name 'wp-config.php' -o -name 'configuration.php' -o -name 'config.php' -o -name 'settings.php' -o -name 'LocalSettings.php' -o -name 'database.php' -o -name 'db.php' \
      -o -name 'settings.py' -o -name 'local_settings.py' -o -name '.env' -o -name '*.env' -o -name 'database.yml' -o -name 'secrets.yml' -o -name 'application*.properties' -o -name 'application*.yml' \
      -o -name 'web.config' -o -name '.htpasswd' -o -name 'htpasswd' -o -name '.git-credentials' -o -name '.netrc' -o -name '.pgpass' -o -name '.my.cnf' -o -name 'my.cnf' -o -name '.mylogin.cnf' \
      -o -name '.npmrc' -o -name '.pypirc' -o -name '.dockercfg' -o -name 'config.json' -o -name 'credentials' -o -name 'credentials.xml' -o -name 'tomcat-users.xml' -o -name 'server.xml' \
      -o -name 'smb.conf' -o -name 'ftpd.conf' -o -name 'proftpd.conf' -o -name 'vsftpd.conf' -o -name 'grub.cfg' -o -name 'wpa_supplicant.conf' -o -name '*.rdp' -o -name 'sssd.conf' -o -name 'krb5.keytab' -o -name 'krb5cc_*' -o -name '*.keytab' \
      -o -name 'Settings.xml' -o -name 'settings.xml' -o -name 'id_rsa' -o -name 'secrets.json' -o -name 'appsettings*.json' -o -name 'jenkins.yaml' -o -name 'config.xml' -o -name '.git' -o -name '.svn' \) 2>/dev/null | head -n 400 > "$T/credfiles"
  while IFS= read -r f; do
    [ -r "$f" ] || continue
    [ -d "$f" ] && { finding LOW "Repository metadata dir: $f" "" "git log -p / git show / git config (creds in history, remotes)  (git-dumper if web)"; continue; }
    # only report those that actually contain secret-like content (but all are listed in the section below).
    # The separator class covers key=val, key: val, PHP define('KEY','val') (comma) and YAML/array 'KEY => val'.
    m=$(grep -I -i -E -m4 '(pass(word|wd)?|pwd|secret|token|api[_-]?key|DB_(PASS|USER)|auth)[^=:,>]{0,20}[=:,>][[:space:]]*['"'"'"]?[^[:space:],;'"'"'"]{2,}' "$f" 2>/dev/null | cut -c1-200)
    if [ -n "$m" ]; then
      sev=MED; case $f in /etc/*|/var/www/*|/opt/*|/srv/*|/home/*|/root/*|/var/backups/*) sev=HIGH ;; esac
      finding "$sev" "Readable file with credential-like content: $f" "$m" "Try these as passwords for local users, root, DB, services (password reuse)"
    fi
  done < "$T/credfiles"
  [ -s "$T/credfiles" ] && show "Config / credential-type files found (readable ones are checked for secrets above)" < "$T/credfiles"
  # .git is a directory, so the -type f find above can't see it; scan for repos separately and
  # pull creds out of a remote URL (https://user:pass@host) - a one-line read that's a direct reuse win.
  find /home /root /opt /srv /var/www /var/lib /usr/local /mnt /tmp -maxdepth 6 -type d -name .git 2>/dev/null | head -n 40 | while IFS= read -r g; do
    [ -r "$g/config" ] || continue
    gu=$(grep -I -i -E -m4 'url[[:space:]]*=[[:space:]]*[a-z][a-z0-9+.-]*://[^/@[:space:]]+:[^/@[:space:]]+@' "$g/config" 2>/dev/null | cut -c1-200)
    if [ -n "$gu" ]; then finding HIGH "Credentials in a git remote URL: $g/config" "$gu" "Reuse user:pass for the host and for local accounts / other services (password reuse)"
    else note "git repo: $g (git log -p / git config for creds in history/remotes)"; fi
  done
  # backups / old files
  ffind -type f \( -name '*.bak' -o -name '*.old' -o -name '*.orig' -o -name '*.save' -o -name '*.sql' -o -name '*.sql.gz' -o -name '*.dump' -o -name '*.backup' -o -name '*.bkp' -o -name '*~' -o -name '*.swp' -o -name '*.zip' -o -name '*.tar' -o -name '*.tar.gz' -o -name '*.tgz' -o -name '*.7z' -o -name '*.rar' -o -name '*.gpg' -o -name '*.kdb' \) \
      -readable 2>/dev/null | grep -v -E '^/(usr/(lib|share|src|include)|lib|var/lib/(dpkg|apt|snapd|flatpak)|opt/.*/node_modules|snap)/|python[0-9.]*/(site|dist)-packages' | head -n 100 | show "Readable backup / archive / dump files outside system lib dirs"
  # mail — another user's spool is worth a look; your OWN spool is too when it mentions a
  # credential (temp password / reset mail is a classic lab lateral step), but staying quiet
  # otherwise so an empty personal mailbox isn't noise.
  for m in /var/mail /var/spool/mail; do
    [ -d "$m" ] && find "$m" -type f 2>/dev/null | while IFS= read -r f; do
      [ -r "$f" ] || continue
      if [ "$f" = "$m/$ME" ]; then
        mh=$(grep -I -i -E -m4 '(pass(word|wd)?|pwd|secret|token|credential|temporary|reset|login)' "$f" 2>/dev/null | cut -c1-200)
        [ -n "$mh" ] && finding MED "Your own mail spool mentions credentials: $f" "$mh" "Read it in full (mutt/cat): temp passwords, resets, internal notes"
      else
        finding MED "Mail spool readable: $f" "" "Password resets, internal notes"
      fi
    done
  done
  # databases (sqlite)
  ffind -type f \( -name '*.db' -o -name '*.sqlite' -o -name '*.sqlite3' \) -readable 2>/dev/null | grep -v -E '^/(usr|lib|var/lib/(dpkg|apt|snapd|mlocate|plocate|fwupd|PackageKit)|snap|etc/ssl)/|/(\.cache|\.mozilla|\.config/(google|chromium))/' | head -n 40 | show "Readable sqlite/db files (sqlite3 file .dump)"
  # deep mode
  if [ "$DEEP" = 1 ]; then
    note "Deep mode: grepping for password-like strings (this can take a while)"
    grep -r -I -l -i -E '(password|passwd|pwd|secret|api[_-]?key|token)[[:space:]]*[=:][[:space:]]*["'"'"']?[^[:space:]"'"'"']{3,}' /etc /var/www /opt /srv /home /var/backups /usr/local/etc /var/lib/jenkins /var/lib/tomcat* 2>/dev/null | head -n 150 | show "Files containing password-like assignments (deep)"
    find /var/log -type f -readable 2>/dev/null | head -n 80 | while IFS= read -r f; do grep -l -i -E 'password|passwd' "$f" 2>/dev/null; done | show "Readable logs mentioning passwords (deep)"
    grep -r -I -i -E 'BEGIN (RSA|OPENSSH|DSA|EC) PRIVATE KEY' /home /opt /srv /var/www /tmp 2>/dev/null | cut -c1-200 | head -n 20 | show "Embedded private keys (deep)"
  else
    note "Tip: -d adds a recursive grep for password-like strings in /etc, /var/www, /opt, /srv, /home, /var/backups"
  fi
  note "Next: john/hashcat on anything hash-shaped; keepass2john + hashcat for a .kdbx; try every password found here against every local user and any service login"
}

chk_containers() {
  section "9. Containers, virtualisation & cloud"
  [ -f /.dockerenv ] && finding INFO "Inside a Docker container (/.dockerenv)" "" "Escape paths: privileged mode, docker.sock mount, host mounts, CAP_SYS_ADMIN, cgroup release_agent"
  grep -E -i 'docker|kubepods|lxc|containerd|libpod' /proc/1/cgroup 2>/dev/null | head -n 3 | show "cgroup (container hints)"
  [ -S /var/run/docker.sock ] && finding INFO "docker.sock present: /var/run/docker.sock" "$(ls -l /var/run/docker.sock)" "Writable/group-accessible socket = root (see docker group)"
  if has docker && [ "$IAMROOT" = 0 ] && docker ps >/dev/null 2>&1; then
    finding CRIT "You can talk to the docker daemon (docker ps works)" "" "docker run -v /:/mnt --rm -it alpine chroot /mnt sh"
  fi
  [ -d /var/run/secrets/kubernetes.io/serviceaccount ] && finding HIGH "Kubernetes service-account token present" "" "kubectl --token=\$(cat /var/run/secrets/kubernetes.io/serviceaccount/token) auth can-i --list"
  [ -r /proc/1/environ ] && [ "$IAMROOT" = 0 ] && finding MED "PID 1 environment readable" "" "cat /proc/1/environ | tr '\\0' '\\n'"
  grep -E 'Seccomp|NoNewPrivs' /proc/self/status 2>/dev/null | show "Seccomp / NoNewPrivs (NoNewPrivs:1 neutralises SUID & file caps)"
  if grep -q 'NoNewPrivs:[[:space:]]*1' /proc/self/status 2>/dev/null; then
    finding LOW "NoNewPrivs is set for this process" "" "SUID binaries and file capabilities will NOT elevate from this shell"
  fi
  for t in aws gcloud az kubectl; do has "$t" && note "cloud CLI present: $t"; done
  for d in .aws .azure .config/gcloud .kube .docker; do
    for h in /home/* /root; do
      [ -r "$h/$d" ] && [ "$h" != "$HOME" ] && finding HIGH "Readable cloud/orchestrator config: $h/$d" "" "Credentials/tokens for cloud or cluster"
    done
  done
  note "Next: if any container indicator fired, run a dedicated container-escape sweep (deepce.sh or linpeas' container section) for checks this script doesn't attempt"
}

chk_software() {
  section "10. Installed software worth a version check"
  { try dpkg -l | awk '/^ii/{print $2" "$3}' | grep -E -i '^(sudo|polkit|policykit|pkexec|screen|tmux|exim4?|postfix|apache2|nginx|mysql|mariadb|postgresql|redis|tomcat|docker|containerd|runc|openssh|bash|glibc|libc6|vim|git|python3|php|nfs|samba|snapd|cups|webmin|vsftpd|proftpd|wireshark|nmap|gdb|ltrace|strace)[^ ]* ' ; } | show "dpkg: privesc-relevant packages"
  { try rpm -qa --qf '%{NAME} %{VERSION}-%{RELEASE}\n' | grep -E -i '^(sudo|polkit|screen|tmux|exim|postfix|httpd|nginx|mysql|mariadb|postgresql|redis|tomcat|docker|containerd|runc|openssh|bash|glibc|vim|git|python3|php|nfs-utils|samba|cups|vsftpd|proftpd)' ; } | show "rpm: privesc-relevant packages"
  [ -d /opt ] && ls -la /opt 2>/dev/null | show "/opt (third-party software: version -> searchsploit)"
  ls -la /usr/local/bin /usr/local/sbin 2>/dev/null | show "/usr/local/bin & sbin (custom scripts: who runs them?)"
  note "Next: searchsploit <product> <version>; check custom binaries with strings/ltrace/strace."
}

chk_edge() {
  section "11. Advanced / edge-case checks (kernel abuse surfaces, extra CVEs)"

  # core_pattern pipe abuse: if core_pattern starts with '|', a crashing process run as
  # another (more privileged) user triggers root/privileged execution of that handler.
  if [ -r /proc/sys/kernel/core_pattern ]; then
    cp_val=$(cat /proc/sys/kernel/core_pattern 2>/dev/null)
    note "core_pattern = $cp_val"
    case $cp_val in
      '|'*)
        handler=$(printf '%s' "$cp_val" | sed 's/^|[[:space:]]*//' | awk '{print $1}')
        if [ -f "$handler" ] && wr "$handler"; then
          finding CRIT "core_pattern pipes crashes to a handler YOU can write: $handler" "$cp_val" "Crash a SUID/root-run process -> your handler executes as the crashing process's privilege [kernel core_pattern abuse]"
        else
          finding MED "core_pattern pipes crashes to a handler: $handler" "$cp_val" "If a privileged process crashes, this handler runs - check its own permissions/logic"
        fi
        ;;
    esac
    wr /proc/sys/kernel/core_pattern && finding HIGH "/proc/sys/kernel/core_pattern is writable" "" "Point it at a script you control, then crash a privileged process"
  fi

  # modprobe_path: the kernel calls this binary (as root, kernel-privileged) when it needs a module
  # for an unknown protocol/filesystem family - request_module() triggers it from an unprivileged
  # socket()/mount() call with an unregistered family number. Same abuse shape as core_pattern.
  if [ -r /proc/sys/kernel/modprobe ]; then
    mp_val=$(cat /proc/sys/kernel/modprobe 2>/dev/null)
    note "modprobe_path = $mp_val"
    if [ -f "$mp_val" ] && wr "$mp_val"; then
      finding CRIT "/proc/sys/kernel/modprobe points to a binary YOU can write: $mp_val" "" "Replace it, then trigger request_module() (e.g. socket(AF_INET, SOCK_DGRAM, 'unregistered protocol number')) - runs as root"
    fi
    wr /proc/sys/kernel/modprobe && finding HIGH "/proc/sys/kernel/modprobe itself is writable" "" "Point it at your own script, then trigger request_module()"
  fi

  # binfmt_misc registration: writable 'register' lets you define a custom interpreter for a magic
  # byte sequence; any process executing a file matching that magic then runs your interpreter
  # instead - privileged if the executing process is.
  if [ -e /proc/sys/fs/binfmt_misc/register ] && wr /proc/sys/fs/binfmt_misc/register; then
    finding HIGH "/proc/sys/fs/binfmt_misc/register is writable" "" "Register a custom interpreter for a magic-byte signature; any execve() of a matching file runs your interpreter instead [binfmt_misc abuse]"
  fi

  # cgroup v1 release_agent / notify_on_release - classic container breakout to host root
  for rp in /sys/fs/cgroup/*/release_agent /sys/fs/cgroup/release_agent; do
    [ -e "$rp" ] || continue
    if wr "$rp"; then
      finding CRIT "cgroup release_agent is WRITABLE: $rp" "" "Classic cgroup escape: write a payload path to release_agent, enable notify_on_release, trigger it via a throwaway cgroup - executes on the host as root [CVE-2022-0492 class]"
    fi
  done

  # polkit / pkexec extra CVE: CVE-2021-3560 (accountsservice+polkit race, <0.119 era) and
  # the more general "dbus-send create-user" style account creation without a password.
  if has pkexec && has dbus-send; then
    note "dbus-send present alongside pkexec - CVE-2021-3560 (polkit <~0.119 / accountsservice race) worth testing manually: https://nvd.nist.gov/vuln/detail/CVE-2021-3560"
  fi

  # needrestart < 3.8: local root via crafted PYTHONPATH/RUBYLIB/interpreter shebang (CVE-2024-48990/48991/48992)
  if has needrestart; then
    nv=$(needrestart --version 2>/dev/null | head -n 1 | grep -o -E '[0-9]+(\.[0-9]+)+' | head -n 1)
    if [ -n "$nv" ] && ver_lt "$nv" 3.8; then
      finding HIGH "needrestart $nv < 3.8 (CVE-2024-48990/48991/48992 local root family)" "" "Crafted PYTHONPATH/RUBYLIB or interpreter shebang abused when needrestart rescans services - fixed in 3.8"
    fi
  fi

  # sudoedit arbitrary file write/read: CVE-2023-22809 (sudo 1.8.0 - 1.9.12p1) via EDITOR/SUDOEDIT_EDITOR with extra '--' args
  if has sudo; then
    sv2=$(sudo -V 2>/dev/null | head -n 1 | sed 's/.*[Vv]ersion //' | awk '{print $1}')
    if [ -n "$sv2" ] && ver_ge "$sv2" 1.8.0 && ver_lt "$sv2" 1.9.12.2; then
      finding HIGH "sudo $sv2 in sudoedit arbitrary-file range (CVE-2023-22809: 1.8.0 - 1.9.12p1)" "" "If sudoedit/sudo -e is permitted: EDITOR='vi -- /etc/shadow' sudoedit <allowed file> adds extra lines the editor opens as root"
    fi
  fi

  # runc symlink-swap container escape (CVE-2024-21626): runc < 1.1.12
  if has runc; then
    rv=$(runc --version 2>/dev/null | head -n 1 | grep -o -E '[0-9]+(\.[0-9]+)+' | head -n 1)
    if [ -n "$rv" ] && ver_lt "$rv" 1.1.12; then
      finding MED "runc $rv < 1.1.12 (CVE-2024-21626 process.cwd container escape)" "" "Only relevant if you can influence a container build/run on this host"
    fi
  fi

  # AppArmor / SELinux enforcement (context - changes which of the above are actually exploitable)
  if has aa-status; then
    { try aa-status --enabled && echo "AppArmor: enabled"; } 2>/dev/null | show "AppArmor status" || note "AppArmor: not enabled/not available"
  elif [ -r /sys/module/apparmor/parameters/enabled ]; then
    note "AppArmor enabled flag: $(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)"
  fi
  if has getenforce; then
    se=$(getenforce 2>/dev/null); note "SELinux: $se"
    [ "$se" = "Permissive" ] && finding LOW "SELinux is Permissive (logs but doesn't block)" "" "Confinement is not actually enforced"
  fi

  # /etc/security/limits.conf and limits.d writable (resource-limit tampering, low but free to check)
  for lf in /etc/security/limits.conf; do
    [ -e "$lf" ] && wr "$lf" && finding MED "$lf is WRITABLE" "" "Can relax resource limits for a target account; rarely a direct vector alone"
  done
  [ -d /etc/security/limits.d ] && writable_under f /etc/security/limits.d | while IFS= read -r f; do
    finding MED "Writable limits.d file: $f" "" "Resource-limit tampering, combine with another vector"
  done

  # VirtualBox / VMware guest additions present with a known-old version (host/guest escape class, context only)
  for t in VBoxClient VBoxService vmware-toolbox-cmd; do
    has "$t" && note "Hypervisor guest tool present: $t ($(try "$t" --version 2>/dev/null | head -n 1))"
  done

  # timer/udev/dbus rule directories writable (less common but same root-trusts-writable-thing pattern)
  for d in /etc/udev/rules.d /lib/udev/rules.d /etc/dbus-1/system.d /usr/share/dbus-1/system.d /etc/polkit-1/rules.d /etc/polkit-1/localauthority/50-local.d; do
    [ -d "$d" ] || continue
    wr "$d" && finding HIGH "Writable rules directory: $d" "" "udev rules run as root on device events; dbus/polkit rules change what's authorised without a password"
    writable_under f "$d" | while IFS= read -r f; do finding MED "Writable file under $d: $f" "" "Review what consumes this rule file"; done
  done
  note "Next: confirm any CVE candidate above against the distro's own advisory/changelog (backports keep old-looking version strings); loldrivers.io / gtfobins.github.io for anything else matched in this section"
}

# ================================================================= RUN
{
  printf '%sprivchk-linux v%s%s  |  report-only enumeration  |  user=%s uid=%s  |  %s\n' "$C_BLD" "$VERSION" "$C_RST" "$ME" "$MYUID" "$(date 2>/dev/null)"
} >&2

chk_system
chk_sudo
chk_suid
chk_files
chk_cron
chk_services
chk_network
chk_creds
chk_containers
chk_software
chk_edge

# ================================================================= REPORT
render() {
  bar 70
  printf '%s  privchk-linux v%s  -  %s@%s  -  %s  %s\n' "$C_HDR" "$VERSION" "$ME" "$(hostname 2>/dev/null)" "$(date 2>/dev/null)" "$C_RST"
  bar 70
  printf '%sReport-only: nothing was modified or exploited. Severity = how directly usable the finding is.%s\n' "$C_DIM" "$C_RST"
  printf '%sLegend:%s %s[CRIT]%s near-certain  %s[HIGH]%s strong lead  %s[MED ]%s worth a look  %s[LOW ]%s context  %s[INFO]%s fact  %s(underlined)%s link to copy out\n' \
    "$C_BLD" "$C_RST" "$C_CRIT" "$C_RST" "$C_HIGH" "$C_RST" "$C_MED" "$C_RST" "$C_LOW" "$C_RST" "$C_INFO" "$C_RST" "$C_LINK" "$C_RST"
  awk '!seen[$0]++' "$FINDINGS" > "$T/uniq"
  nC=$(awk -F"$US" '$1=="CRIT"' "$T/uniq" | wc -l | tr -d ' ')
  nH=$(awk -F"$US" '$1=="HIGH"' "$T/uniq" | wc -l | tr -d ' ')
  nM=$(awk -F"$US" '$1=="MED"' "$T/uniq" | wc -l | tr -d ' ')
  nL=$(awk -F"$US" '$1=="LOW"' "$T/uniq" | wc -l | tr -d ' ')
  nI=$(awk -F"$US" '$1=="INFO"' "$T/uniq" | wc -l | tr -d ' ')
  printf '\n%s PRIORITY SUMMARY   CRIT %s | HIGH %s | MED %s | LOW %s | INFO %s %s\n' "$C_HDR" "$nC" "$nH" "$nM" "$nL" "$nI" "$C_RST"
  bar 70
  for s in CRIT HIGH MED LOW INFO; do
    if [ "$(awk -F"$US" -v s="$s" '$1==s' "$T/uniq" | wc -l)" -gt 0 ]; then
      awk -F"$US" -v s="$s" '$1==s' "$T/uniq" | while IFS="$US" read -r sv sec title detail hint link ftype; do
        printf '%s %s%s%s: %s\n' "$(sevtag "$sv")" "$C_DIM" "$sec" "$C_RST" "$title"
        [ -n "$hint" ] && printf '        %s->%s %s\n' "$C_DIM" "$C_RST" "$hint"
        [ -n "$link" ] && printf '        %s   search:%s %s%s%s\n' "${C_DIM}${C_UL}" "$C_RST" "$C_LINK" "$link" "$C_RST"
      done
    fi
  done
  if [ "$nC" -eq 0 ] && [ "$nH" -eq 0 ]; then
    if [ "$SUMMARY_ONLY" = 1 ]; then
      printf '  (no CRIT/HIGH findings - read the MED/LOW items above, or rerun with -v for full detail)\n'
    else
      printf '  (no CRIT/HIGH findings - read the MED/LOW items and the detail sections below)\n'
    fi
  fi
  if [ "$SUMMARY_ONLY" = 0 ]; then
    printf '\n%s FULL DETAIL (everything enumerated, by section) %s\n' "$C_HDR" "$C_RST"
    bar 70
    cat "$BODY"
  else
    printf '\n%s(run with -v to also print the full per-section detail / raw enumeration)%s\n' "$C_DIM" "$C_RST"
  fi
  _end_ts=$(date +%s 2>/dev/null)
  _elapsed=""
  if [ -n "$START_TS" ] && [ -n "$_end_ts" ]; then _elapsed=" ($((_end_ts - START_TS))s)"; fi
  bar 70
  printf '%sDone%s. Manual follow-ups: sudo -l with creds, linpeas/lse for cross-check, pspy for processes, GTFOBins/searchsploit.%s\n' "$C_DIM" "$_elapsed" "$C_RST"
}

# target/version/timestamp shared by both structured renderers below
TGT=$(printf '%s' "$(hostname 2>/dev/null || uname -n 2>/dev/null)" | scrub | tr '\t\n' '  ')
GEN_TS=$(iso_ts)

# -j: one JSON document on stdout matching the shared imhasin finding schema (schema_version
# "1.0") - see README.md. Pure sh/awk, no jq/python dependency.
render_json() {
  awk '!seen[$0]++' "$FINDINGS" > "$T/uniq"
  printf '{\n'
  printf '  "schema_version": "1.0",\n'
  printf '  "tool": "privchk-linux",\n'
  printf '  "tool_version": "%s",\n' "$(json_esc "$VERSION")"
  printf '  "target": "%s",\n' "$(json_esc "$TGT")"
  printf '  "generated_at": "%s",\n' "$(json_esc "$GEN_TS")"
  printf '  "findings": [\n'
  _n=0
  while IFS="$US" read -r sv sec title detail hint link ft; do
    [ -n "$sv" ] || continue
    [ "$_n" -gt 0 ] && printf ',\n'
    _n=$((_n + 1))
    evid=$detail; [ -n "$evid" ] || evid=$title
    printf '    {\n'
    printf '      "target": "%s",\n' "$(json_esc "$TGT")"
    printf '      "finding_type": "%s",\n' "$(json_esc "$ft")"
    printf '      "severity": "%s",\n' "$(sevmap "$sv")"
    printf '      "evidence": "%s",\n' "$(json_esc "$evid")"
    printf '      "timestamp": "%s",\n' "$(json_esc "$GEN_TS")"
    printf '      "description": "%s",\n' "$(json_esc "$title")"
    printf '      "recommendation": "%s",\n' "$(json_esc "$hint")"
    printf '      "metadata": {"section": "%s", "reference": "%s"}\n' "$(json_esc "$sec")" "$(json_esc "$link")"
    printf '    }'
  done < "$T/uniq"
  [ "$_n" -gt 0 ] && printf '\n'
  printf '  ]\n'
  printf '}\n'
}

# -r: Markdown findings, grouped by severity - paste-in friendly for SysReptor/Obsidian.
render_md() {
  awk '!seen[$0]++' "$FINDINGS" > "$T/uniq"
  printf '# privchk-linux findings — %s\n\n' "$TGT"
  printf '_Report-only enumeration. Generated %s by privchk-linux v%s as %s (uid %s). Severity reflects exploitability, not just "unusual"._\n\n' \
    "$GEN_TS" "$VERSION" "$ME" "$MYUID"
  nC=$(awk -F"$US" '$1=="CRIT"' "$T/uniq" | wc -l | tr -d ' ')
  nH=$(awk -F"$US" '$1=="HIGH"' "$T/uniq" | wc -l | tr -d ' ')
  nM=$(awk -F"$US" '$1=="MED"' "$T/uniq" | wc -l | tr -d ' ')
  nL=$(awk -F"$US" '$1=="LOW"' "$T/uniq" | wc -l | tr -d ' ')
  nI=$(awk -F"$US" '$1=="INFO"' "$T/uniq" | wc -l | tr -d ' ')
  printf '**Summary:** CRIT %s | HIGH %s | MED %s | LOW %s | INFO %s\n\n' "$nC" "$nH" "$nM" "$nL" "$nI"
  for s in CRIT HIGH MED LOW INFO; do
    _cnt=$(awk -F"$US" -v s="$s" '$1==s' "$T/uniq" | wc -l | tr -d ' ')
    [ "$_cnt" -gt 0 ] || continue
    printf '## %s (%s)\n\n' "$s" "$_cnt"
    awk -F"$US" -v s="$s" '$1==s' "$T/uniq" | while IFS="$US" read -r sv sec title detail hint link ft; do
      printf '### %s\n\n' "$title"
      printf -- '- **Target:** %s\n' "$TGT"
      printf -- '- **Section:** %s\n' "$sec"
      printf -- '- **Severity:** %s\n' "$sv"
      printf -- '- **Type:** %s\n' "$ft"
      [ -n "$detail" ] && printf -- '- **Evidence:** %s\n' "$detail"
      [ -n "$hint" ] && printf -- '- **Recommendation:** %s\n' "$hint"
      [ -n "$link" ] && printf -- '- **Reference:** %s\n' "$link"
      printf '\n'
    done
  done
}

if [ "$JSONOUT" = 1 ]; then
  if [ -n "$OUTFILE" ]; then
    render_json | tee "$OUTFILE" && printf '[*] saved to %s\n' "$OUTFILE" >&2
  else
    render_json
  fi
elif [ "$REPORTMD" = 1 ]; then
  if [ -n "$OUTFILE" ]; then
    render_md | tee "$OUTFILE" && printf '[*] saved to %s\n' "$OUTFILE" >&2
  else
    render_md
  fi
elif [ -n "$OUTFILE" ]; then
  render | tee "$T/report"
  sed "s/$(printf '\033')\[[0-9;]*m//g" "$T/report" > "$OUTFILE" && printf '[*] saved to %s\n' "$OUTFILE" >&2
else
  render
fi
exit 0
