"""Windows 靶機驗收。由 ./range.sh win 呼叫。"""
import datetime
import json
import subprocess
import sys
import time

RC = ["docker", "compose", "--env-file", "/dev/null", "-f", "docker-compose.range.yml", "--profile", "corp", "--profile", "win"]
HOSTS = ("corp-dc", "corp-ws2")
bad = 0


def out(*c):
    return subprocess.run(c, capture_output=True, text=True, stdin=subprocess.DEVNULL)


def show(ok, text):
    global bad
    bad += not ok
    print("PASS" if ok else "FAIL", text, flush=True)


def ts(s):
    """接受 2026-12-25T16:16:00.123456789Z 與 2026-12-25T16:16:00.123+0000。"""
    tail = s[19:].lstrip(".0123456789") or "Z"
    return datetime.datetime.strptime(s[:19] + ("+0000" if tail == "Z" else tail), "%Y-%m-%dT%H:%M:%S%z")


def started(host):
    cid = out(*RC, "ps", "-q", host).stdout.strip()
    return ts(out("docker", "inspect", "-f", "{{.State.StartedAt}}", cid).stdout.strip())


def alerts(host, *words):
    """這台主機這次開機之後的告警。"""
    cmd = "grep -hF '\"name\":\"%s\"' /var/ossec/logs/alerts/alerts.json" % host + "".join(f" | grep -iF '{w}'" for w in words) + " | tail -n 200"
    for line in out("docker", "compose", "exec", "-T", "wazuh.manager", "sh", "-c", cmd).stdout.splitlines():
        try:
            a = json.loads(line)
        except ValueError:
            continue
        if a.get("agent", {}).get("name") == host and ts(a["timestamp"]) >= since[host]:
            yield a


def joined():
    # 只認網域控制站的紀錄：它替 CORP-WS2$ 這個電腦帳號辦過登入，代表真的在網域裡
    return any((((a.get("data") or {}).get("win") or {}).get("eventdata") or {}).get("targetUserName", "").upper().split("@")[0] == "CORP-WS2$"
               for a in alerts("corp-dc", "CORP-WS2$"))


since = {h: started(h) for h in HOSTS}
seen, dom = {}, False
for _ in range(90):
    for h in HOSTS:
        if h not in seen:
            a = next((a for a in alerts(h, "systemTime")), None)
            if a:
                seen[h] = a
    dom = dom or joined()
    if len(seen) == 2 and dom:
        break
    time.sleep(10)
for h in HOSTS:
    show(h in seen, f"{h}：這次開機後有事件進到 Wazuh")
show(dom, "員工電腦已加入網域（網域控制站的紀錄）")
for h in HOSTS:
    # 取最新一筆，避開剛開機時補送的舊事件
    last = [a for a in alerts(h, "systemTime")][-1:]
    if last:
        gap = abs((ts(last[0]["timestamp"]) - ts(last[0]["data"]["win"]["system"]["systemTime"])).total_seconds())
        show(gap < 300, f"{h}：時鐘正確（和 Wazuh 收到的時間差 {int(gap)} 秒）")
# 從虛擬機所在的網路位置往外連（虛擬機的封包走同一條路）
for h, targets in (("corp-dc", [("1.1.1.1", 443), ("10.77.22.21", 22), ("10.77.21.11", 22)]), ("corp-ws2", [("1.1.1.1", 443), ("10.77.0.10", 22)])):
    for ip, port in targets:
        r = out(*RC, "exec", "-T", h, "python3", "-c", f"import socket;socket.create_connection(('{ip}',{port}),3);print('open')")
        show("open" not in r.stdout and "Error" in r.stderr, f"{h} 的位置 → {ip}:{port} 連不到（應該連不到）")
r = out(*RC, "exec", "-T", "corp-web", "sh", "-c", "nc -z -w 3 10.77.23.10 445 && echo open || echo closed")
show(r.stdout.strip() == "closed", "對外主機 → 網域控制站 連不到（應該連不到）")
print("Windows 靶機驗收：" + ("PASS" if not bad else f"FAIL（{bad} 項）"))
print("虛擬機畫面：data/range-vm/<主機>/screen.png")
sys.exit(1 if bad else 0)
