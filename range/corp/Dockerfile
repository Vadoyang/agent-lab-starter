# 企業靶場的 Linux 主機。所有角色共用一個映像，開機時由 ROLE 決定要做什麼。
# 和一般伺服器一樣：系統紀錄、SSH、Wazuh agent 都裝在主機裡面。
FROM debian:bookworm-slim
ARG WAZUH=4.14.10
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      ca-certificates curl gnupg iproute2 iputils-ping netcat-openbsd nftables ulogd2 ulogd2-json openssh-server openssh-client sshpass \
      rsyslog samba samba-vfs-modules smbclient krb5-user python3 procps cron sudo lsb-release tini \
 && curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --dearmor -o /usr/share/keyrings/wazuh.gpg \
 && echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" > /etc/apt/sources.list.d/wazuh.list \
 && apt-get update && WAZUH_MANAGER=wazuh.manager apt-get install -y "wazuh-agent=${WAZUH}-1" \
 && rm -f /etc/apt/sources.list.d/wazuh.list && rm -rf /var/lib/apt/lists/* /etc/ssh/ssh_host_* /var/ossec/etc/client.keys
COPY boot.sh fw.py staff.py site.py agent.sh ossec.conf /corp/
RUN chmod 755 /corp/*.sh
ENTRYPOINT ["/usr/bin/tini", "--", "/corp/boot.sh"]
