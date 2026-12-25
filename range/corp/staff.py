"""audit：把 Samba 稽核紀錄轉成 JSON。work：模擬員工上班（由入口網站的「模擬正常使用者」開關控制）。"""
import datetime
import json
import os
import random
import re
import subprocess
import sys
import threading
import time

FS = "10.77.23.11"


def write(row):
    row = {"@timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(), **row}
    with open("/var/log/corp/files.ndjson", "a", encoding="utf-8") as f:
        f.write(json.dumps(row, ensure_ascii=False) + "\n")


def audit():
    threading.Thread(target=logins, daemon=True).start()
    pat = re.compile(r"smbd_audit(?:\[\d+\])?: ([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|(.*)")
    p = subprocess.Popen(["tail", "-n0", "-F", "/var/log/syslog"], stdout=subprocess.PIPE, text=True, errors="replace")
    last = {}                                          # Samba 開一次檔會記兩筆，2 秒內同一筆只留一筆
    for line in p.stdout:
        m = pat.search(line)
        if not m:
            continue
        user, ip, share, op, res, rest = m.groups()
        parts = rest.split("|")
        path = parts[-1]
        if op == "openat" and (path.endswith("/.") or path in (".", "") or os.path.isdir(path)):
            continue
        key = (user, ip, op, path)
        if time.time() - last.get(key, 0) < 2:
            continue
        last = {k: v for k, v in last.items() if time.time() - v < 2} | {key: time.time()}
        write({"corp_file": op, "file_user": user, "src_ip": ip,
               "share": share, "result": res.strip(), "file_access": parts[0] if op == "openat" and len(parts) > 1 else "-", "path": path[-200:]})


def logins():
    """Samba 的登入結果（JSON）→ files.ndjson。"""
    p = subprocess.Popen(["tail", "-n0", "-F", "/var/log/samba/smbd.log"], stdout=subprocess.PIPE, text=True, errors="replace")
    for line in p.stdout:
        if '"type": "Authentication"' not in line:
            continue
        try:
            a = json.loads(line[line.index("{"):])["Authentication"]
        except (ValueError, KeyError):
            continue
        ip = str(a.get("remoteAddress", "")).split(":")[1:2]
        write({"corp_login": "ok" if a.get("status") == "NT_STATUS_OK" else "fail", "file_user": a.get("clientAccount"),
               "src_ip": ip[0] if ip else "", "result": a.get("status")})


def on():
    try:
        with open("/switch/users.json", encoding="utf-8") as f:
            return json.load(f).get("on") is True
    except (OSError, ValueError, AttributeError):
        return False


def work():
    r, speed = random.Random(), float(os.getenv("STAFF_SPEED", "1"))
    people = [("alice", "Alice-2026"), ("bob", "Bob-2026")]
    while True:
        if not on():
            time.sleep(3)
            continue
        u, pw = r.choice(people)
        x = r.random()
        if x < 0.75:                                   # 開一兩份專案或公告
            share, stem, top = ("projects", "spec", 30) if x < 0.5 else ("public", "notice", 30)
            for _ in range(r.randint(1, 3)):
                subprocess.run(["smbclient", f"//{FS}/{share}", "-U", f"{u}%{pw}", "-c", f"get {stem}-{r.randint(1, top):02d}.txt /dev/null"], capture_output=True, timeout=30)
                time.sleep(r.uniform(5, 30) / speed)
        elif x < 0.9:                                  # 存檔
            with open("/tmp/n.txt", "w") as f:
                f.write(f"{u} 的筆記 {time.ctime()}\n")
            subprocess.run(["smbclient", f"//{FS}/projects", "-U", f"{u}%{pw}", "-c", f"put /tmp/n.txt note-{u}.txt"], capture_output=True, timeout=30)
        else:                                          # 打錯密碼
            subprocess.run(["smbclient", f"//{FS}/projects", "-U", f"{u}%{pw[:-1]}", "-c", "ls"], capture_output=True, timeout=30)
        time.sleep(r.lognormvariate(0, 0.7) * 60 / speed)


{"audit": audit, "work": work}[sys.argv[1]]()
