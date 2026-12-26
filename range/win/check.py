"""Windows 靶機驗收。由 ./range.sh win 呼叫。"""
import datetime
import json
import os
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


def alerts(host, *words, log="alerts/alerts.json"):
    """這台主機這次開機之後的告警（或原始事件）。"""
    cmd = "grep -hF '\"name\":\"%s\"' /var/ossec/logs/%s" % (host, log) + "".join(f" | grep -iF '{w}'" for w in words) + " | tail -n 200"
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


def serial(host):
    """虛擬機寫到序列埠的進度。"""
    try:
        with open(f"data/range-vm/{host}/serial.log", encoding="utf-8", errors="replace") as f:
            return [x.split("LAB:", 1)[1].strip() for x in f if "LAB:" in x]
    except OSError:
        return []


def wait(seconds, what):
    """每 10 秒看一次，直到有結果或時間到。"""
    end = time.time() + seconds
    while not (r := what()) and time.time() < end:
        time.sleep(10)
    return r


since = {h: started(h) for h in HOSTS}
seen, dom = {}, False
for _ in range(120):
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
# ---------- 規則第 2 版：Sysmon 與網域稽核 ----------
for h in HOSTS:
    if not os.path.exists(f"data/range-vm/{h}/installed.json"):
        show(False, f"{h}：是舊版安裝，沒有 Sysmon。執行 ./range.sh win-remove {h} 之後重裝")
        continue
    conf = wait(600, lambda: [x for x in serial(h) if x.startswith("CONF ")])
    ok = bool(conf) and conf[-1].startswith("CONF OK")
    show(ok, f"{h}：設定已套用（{conf[-1] if conf else '沒有回報'}）")
    for x in serial(h):
        if x.startswith("SYSMON"):
            print("    ", x, flush=True)
    # 只認事件頻道欄位：PowerShell 紀錄的指令內容也會出現這個頻道的名字，不能算
    show(bool(wait(180 if ok else 5, lambda: next(alerts(h, '"channel":"Microsoft-Windows-Sysmon/Operational"', log="archives/archives.json"), None))), f"{h}：Sysmon 事件有進到 Wazuh")
    test = [x for x in serial(h) if x.startswith("SELFTEST")]
    if any("已開啟" in x for x in test):
        show(bool(wait(120, lambda: next(alerts(h, '"id":"105021"'), None))), f"{h}：開啟 LSASS 會告警（規則 105021）")
    else:
        why = test[-1] if test else "以前做過了，還原後第一次開機才會再做" if ok else "前面的設定沒有套用成功，所以沒做"
        print("SKIP", f"{h}：LSASS 告警這次沒有實測（{why}）", flush=True)
if dom:
    # 一般網域帳號要一次 svc_sql 的票證，是正常的 Kerberos 操作；沒有人該要這張票，所以要告警。會留下一張 IRIS 告警單
    t0 = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=2)
    r = out(*RC, "exec", "-T", "corp-ws1", "sh", "-c", "export KRB5CCNAME=/tmp/check.cc; echo Alice-2026 | kinit alice@CORP.TEST && kvno MSSQLSvc/corp-db.corp.test:1433; rc=$?; kdestroy -q; exit $rc")
    show(r.returncode == 0, "員工電腦 Linux 用一般帳號拿得到服務票證" + ("" if r.returncode == 0 else f"（{(r.stderr or r.stdout).strip()[-160:]}）"))
    if r.returncode == 0:
        show(bool(wait(90, lambda: next((a for a in alerts("corp-dc", '"id":"105001"') if ts(a["timestamp"]) >= t0), None))), "有人要 svc_sql 的票證會告警（規則 105001）")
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
