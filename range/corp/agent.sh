#!/bin/bash
# 啟動 Wazuh agent。/var/ossec/etc 放在永久儲存空間（保住註冊金鑰），所以設定檔每次開機重新寫入。
sed "s/MANAGER/$1/g; s/AGENTNAME/$(hostname)/" /corp/ossec.conf > /var/ossec/etc/ossec.conf
chown root:wazuh /var/ossec/etc/ossec.conf; chmod 660 /var/ossec/etc/ossec.conf; rm -f /var/ossec/var/run/*.pid
exec /var/ossec/bin/wazuh-control start
