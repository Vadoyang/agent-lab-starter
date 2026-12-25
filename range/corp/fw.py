"""企業防火牆：nftables。預設全部擋，只開必要的路；SOAR 封鎖的來源立刻斷線；擋下的連線寫成 JSON 給 Wazuh。"""
import datetime
import json
import os
import re
import subprocess
import time

STATE, LOG = "/control/state.json", "/var/log/corp/firewall.ndjson"
MGR = os.environ["MANAGER_IP"]
PUB = "10.77.0.2"
RULES = f"""
flush ruleset
table inet corp {{
  set blocked {{ type ipv4_addr; }}
  chain forward {{
    type filter hook forward priority 0; policy drop;
    ip saddr {{ 10.77.21.0/24, 10.77.22.0/24, 10.77.23.0/24 }} ip daddr {MGR} tcp dport {{ 1514, 1515 }} accept comment "Wazuh agent：主機被隔離時也要看得到"
    ip saddr {MGR} ct state established,related accept
    ip saddr @blocked jump deny
    ip daddr @blocked jump deny
    ct state established,related accept
    ip saddr 10.77.0.0/24 ip daddr 10.77.21.11 tcp dport {{ 22, 80 }} log group 1 prefix "allow" accept comment "外部到對外區"
    ip saddr 10.77.21.0/24 ip daddr 10.77.23.11 tcp dport 445 log group 1 prefix "allow" accept comment "對外主機備份到檔案伺服器"
    ip saddr 10.77.22.0/24 ip daddr 10.77.23.0/24 tcp dport {{ 22, 53, 80, 88, 135, 139, 389, 445, 464, 636, 3268, 3389, 5985, 9389, 49152-65535 }} log group 1 prefix "allow" accept comment "辦公區到伺服器區"
    ip saddr 10.77.22.0/24 ip daddr 10.77.23.0/24 udp dport {{ 53, 88, 123, 389, 464 }} accept
    ip saddr 10.77.22.0/24 ip daddr 10.77.21.0/24 tcp dport {{ 22, 80 }} log group 1 prefix "allow" accept
    jump deny
  }}
  chain deny {{ log group 1 prefix "deny"; drop; }}
  chain input {{
    type filter hook input priority 0; policy drop;
    iif lo accept
    ct state established,related accept
    icmp type echo-request accept
    log group 1 prefix "deny"
  }}
  # 公司對外只有一個位址 {PUB}：連進來的轉給對外主機
  chain pre {{
    type nat hook prerouting priority -100;
    ip daddr {PUB} tcp dport {{ 22, 80 }} dnat ip to 10.77.21.11
    # agent 連的是自己區域的防火牆位址，由防火牆轉給 Wazuh
    ip daddr {{ 10.77.21.2, 10.77.22.2, 10.77.23.2 }} tcp dport {{ 1514, 1515 }} dnat ip to {MGR}
  }}
  chain post {{
    type nat hook postrouting priority 100;
    ip daddr {MGR} masquerade
    # 外部來源 10.77.0.x 在公司內部顯示為 10.77.16.x（一對一，SOAR 會換算回來），紀錄才看得出是哪一個來源
    ip saddr 10.77.0.0/24 ip daddr 10.77.16.0/20 snat ip prefix to ip saddr map {{ 10.77.0.0/24 : 10.77.16.0/24 }}
  }}
}}
"""


def nft(text):
    return subprocess.run(["nft", "-f", "-"], input=text, text=True, capture_output=True)


def blocked():
    try:
        with open(STATE, encoding="utf-8") as f:
            return sorted(x for x in json.load(f).get("blocked", []) if re.fullmatch(r"10\.77\.\d{1,3}\.\d{1,3}", str(x)))
    except (OSError, ValueError, AttributeError):
        return []


def main():
    if open("/proc/sys/net/ipv4/ip_forward").read().strip() != "1":
        raise SystemExit("沒有開啟轉送")
    # 三個區域共用一個 Docker 網路（Docker 會丟掉跨網路轉送的封包），防火牆在每個區域各有一個位址
    dev = json.loads(subprocess.run(["ip", "-j", "route", "get", "10.77.21.11"], capture_output=True, text=True, check=True).stdout)[0]["dev"]
    subprocess.run(["ip", "addr", "flush", "dev", dev], check=True)
    for z in (16, 21, 22, 23):
        subprocess.run(["ip", "addr", "add", f"10.77.{z}.2/24", "dev", dev], check=True)
    r = nft(RULES)
    if r.returncode:
        raise SystemExit("防火牆規則載入失敗：" + r.stderr)
    with open("/etc/ulogd.conf", "w") as f:
        f.write('[global]\nlogfile="/dev/null"\nloglevel=5\n' + "".join(
            f'plugin="/usr/lib/x86_64-linux-gnu/ulogd/ulogd_{p}.so"\n' for p in
            ("inppkt_NFLOG", "raw2packet_BASE", "filter_IFINDEX", "filter_IP2STR", "output_JSON"))
            + 'stack=l:NFLOG,b:BASE,i:IFINDEX,s:IP2STR,j:JSON\n[l]\ngroup=1\n[j]\nfile="/run/fw.json"\nsync=1\n')
    subprocess.run(["ulogd", "-d"], check=True)
    subprocess.run(["/corp/agent.sh", MGR], check=True)
    print("[防火牆] 就緒", flush=True)
    now, src, seen = [], None, {}
    while True:
        want = blocked()
        if want != now:
            el = f"add element inet corp blocked {{ {', '.join(want)} }}\n" if want else ""
            r = nft("flush set inet corp blocked\n" + el)
            if r.returncode == 0:
                now = want
                print("[防火牆] 封鎖：", want or "無", flush=True)
        if src is None and os.path.exists("/run/fw.json"):
            src = open("/run/fw.json", encoding="utf-8", errors="replace")
        for line in (src.readlines() if src else []):
            try:
                d = json.loads(line)
            except ValueError:
                continue
            act = str(d.get("oob.prefix", "")).strip()
            key = (act, d.get("src_ip"), d.get("dest_ip"), d.get("dest_port"))
            if time.time() - seen.get(key, 0) < 10:        # 同一條連線的重試不重複記
                continue
            seen[key] = time.time()
            row = {"@timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(), "corp_fw": act,
                   "src_ip": d.get("src_ip"), "dst_ip": d.get("dest_ip"), "dst_port": str(d.get("dest_port") or "")}
            with open(LOG, "a", encoding="utf-8") as f:
                f.write(json.dumps(row) + "\n")
        if len(seen) > 5000:
            seen = {k: v for k, v in seen.items() if time.time() - v < 10}
        time.sleep(0.5)


main()
