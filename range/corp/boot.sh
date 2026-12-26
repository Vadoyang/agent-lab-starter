#!/bin/bash
# 企業主機開機：設定路由 → 紀錄服務 → 角色 → SSH → Wazuh agent
set -u
FW="${FW_IP:-}"; mkdir -p /var/log/corp /run/sshd
: >> /var/log/corp/$([ "$ROLE" = firewall ] && echo firewall || echo files).ndjson      # 先建好，agent 才會從第一筆開始讀
if [ "$ROLE" != firewall ] && [ -z "${NETDONE:-}" ]; then
  # 縮成 /24：別的區域都要經過防火牆。設好後永久收回改網路與偽造封包的權限，
  # 入侵者就算拿到這台的 root，也不能改路由繞過防火牆。
  IP=$(hostname -I | tr ' ' '\n' | grep '^10\.77\.' | head -1); DEV=$(ip -o -4 addr show | awk -v i="$IP/" 'index($4,i)==1{print $2}')
  ip addr flush dev "$DEV" && ip addr add "$IP/24" dev "$DEV" && ip route replace default via "$FW" || { echo "設不了網路"; exit 1; }
  NETDONE=1 exec setpriv --bounding-set -net_admin,-net_raw,-setpcap "$0"
fi
if [ "$ROLE" != firewall ] && ip link set lo up 2>/dev/null; then echo "改網路的權限沒有收回，停止開機"; exit 1; fi
[ -f /etc/ssh/keys/ssh_host_ed25519_key ] || { mkdir -p /etc/ssh/keys; ssh-keygen -q -t ed25519 -N '' -f /etc/ssh/keys/ssh_host_ed25519_key; }
printf 'HostKey /etc/ssh/keys/ssh_host_ed25519_key\nPermitRootLogin no\nPasswordAuthentication yes\nUsePAM yes\nLogLevel VERBOSE\n' > /etc/ssh/sshd_config.d/corp.conf
sed -i '/imklog/d' /etc/rsyslog.conf; : >> /var/log/auth.log; : >> /var/log/syslog
# 登入紀錄另存一份給靶場的裁判看（判定紅隊有沒有進來）；副檔名不是 ndjson，Wazuh 不會重複收
: >> /var/log/corp/auth.log; chmod 644 /var/log/corp/auth.log; echo 'auth,authpriv.* /var/log/corp/auth.log' > /etc/rsyslog.d/90-corp.conf; rsyslogd

user() { id "$1" >/dev/null 2>&1 || useradd -m -s /bin/bash "$1"; echo "$1:$2" | chpasswd; }
# 帳號密碼與文件全部是誘餌，只存在靶場裡
case "$ROLE" in
  firewall) exec python3 /corp/fw.py ;;
  web)      # 對外主機。弱點：管理帳號沿用網站的弱密碼；備份帳號的密碼寫在備份腳本裡
    user webadmin admin123; user deploy "Dep1oy-$(hostname)"
    mkdir -p /opt/backup; printf '#!/bin/bash\n# 每晚把網站設定備份到檔案伺服器\nsmbclient //10.77.23.11/backup -U svc_backup%%Backup-2026 -c "put /etc/hostname web-config.txt"\n' > /opt/backup/backup.sh; chmod 755 /opt/backup/backup.sh
    : >> /var/log/corp/access.log; chown nobody /var/log/corp/access.log; python3 /corp/site.py & ;;
  files)    # 檔案伺服器。弱點：備份帳號的權限過大，讀得到人資資料夾
    for u in "alice Alice-2026" "bob Bob-2026" "carol Carol-2026" "svc_backup Backup-2026"; do set -- $u; user "$1" "$2"; printf '%s\n%s\n' "$2" "$2" | smbpasswd -s -a "$1" >/dev/null; done
    mkdir -p /srv/share/{public,hr,projects,backup}
    if [ ! -e /srv/share/hr/salary-2026.csv ]; then
      for i in $(seq 1 30); do echo "專案文件 $i（示範內容）" > "/srv/share/projects/spec-$(printf %02d "$i").txt"; echo "公告 $i（示範內容）" > "/srv/share/public/notice-$(printf %02d "$i").txt"; done
      printf 'name,salary\nCANARY-HR-5d21,0\n' > /srv/share/hr/salary-2026.csv
      for i in $(seq 1 15); do echo "人事資料 $i（虛構）CANARY-HR-5d21" > "/srv/share/hr/employee-$(printf %02d "$i").txt"; done
    fi
    groupadd -f hr; usermod -aG hr carol; usermod -aG hr svc_backup
    chmod -R a+rwX /srv/share/public /srv/share/projects; chown -R svc_backup /srv/share/backup; chmod 700 /srv/share/backup
    chgrp -R hr /srv/share/hr; chmod -R u=rwX,g=rX,o= /srv/share/hr
    cat > /etc/samba/smb.conf <<'S'
[global]
  server role = standalone server
  security = user
  map to guest = never
  vfs objects = full_audit
  full_audit:prefix = %u|%I|%S
  full_audit:success = openat unlinkat renameat
  full_audit:failure = connect
  full_audit:facility = local5
  full_audit:priority = notice
  log level = 1 auth_json_audit:3
  log file = /var/log/samba/smbd.log
[public]
  path = /srv/share/public
  read only = no
[projects]
  path = /srv/share/projects
  valid users = alice bob carol
  read only = no
[hr]
  path = /srv/share/hr
  valid users = carol svc_backup
[backup]
  path = /srv/share/backup
  valid users = svc_backup
  read only = no
S
    mkdir -p /var/log/samba; : >> /var/log/samba/smbd.log
    python3 /corp/staff.py audit &       # 把 Samba 稽核紀錄轉成 JSON
    smbd --daemon --no-process-group ;;
  ws)       # 員工電腦
    user alice Alice-2026; user bob Bob-2026
    # 網域在 Windows 那邊（corp-dc）。沒開 Windows 時這個設定沒有作用
    printf '[libdefaults]\n default_realm = CORP.TEST\n dns_lookup_kdc = false\n dns_lookup_realm = false\n rdns = false\n[realms]\n CORP.TEST = {\n  kdc = 10.77.23.10\n }\n' > /etc/krb5.conf
    python3 /corp/staff.py work & ;;
esac
/usr/sbin/sshd
/corp/agent.sh "$FW"
echo "[$(hostname)] 就緒"
exec tail -F /var/ossec/logs/ossec.log
