"""企業靶場驗收：該通的要通、該擋的要擋、agent 都要連上。由 ./range.sh corp 呼叫。"""
import subprocess
import sys
import time

DC = ["docker", "compose", "--env-file", "/dev/null", "-f", "docker-compose.range.yml", "--profile", "corp", "exec", "-T"]
PUB, WEB, FILES, WS, MGR = "10.77.0.2", "10.77.21.11", "10.77.23.11", "10.77.22.21", "10.77.99.2"
CASES = [  # 從哪裡、到哪裡、埠、應該通嗎
    ("range-host", PUB, 22, True), ("range-host", PUB, 1515, False), ("range-host", PUB, 445, False),
    ("range-host", FILES, 445, False), ("range-host", WS, 22, False), ("range-host", MGR, 1515, False),
    ("corp-web", FILES, 445, True), ("corp-web", FILES, 22, False), ("corp-web", WS, 22, False), ("corp-web", "1.1.1.1", 443, False),
    ("corp-ws1", FILES, 445, True), ("corp-ws1", WEB, 22, True), ("corp-ws1", "1.1.1.1", 443, False), ("corp-files", WS, 22, False)]


def run(host, *cmd):
    return subprocess.run(DC + [host, *cmd], capture_output=True, text=True, stdin=subprocess.DEVNULL)


bad = 0


def show(ok, text):
    global bad
    bad += not ok
    print("PASS" if ok else "FAIL", text)


left = sys.argv[1].split() if len(sys.argv) > 1 else []
show(not left, "每台主機的 Wazuh agent 都已連線" + (f"（還沒連上：{'、'.join(left)}）" if left else ""))
for src, dst, port, want in CASES:
    got = run(src, "nc", "-z", "-w", "3", dst, str(port)).returncode == 0
    show(got == want, f"{src} → {dst}:{port} {'連得到' if got else '連不到'}（應該{'連得到' if want else '連不到'}）")
for h in ("corp-web", "corp-files", "corp-ws1"):
    cap = run(h, "sh", "-c", "grep CapBnd /proc/$(pgrep -o sshd)/status").stdout.split()[-1:] or ["ffffffff"]
    show(int(cap[0], 16) & (1 << 12 | 1 << 13 | 1 << 8) == 0, f"{h}：改網路的權限已收回，拿到 root 也不能繞過防火牆")
# 真的產生一筆紀錄，確認一路進到 Wazuh
mark = f"check-{int(time.time())}"
run("corp-web", "logger", "-p", "auth.info", "-t", "sshd[1]", f"Failed password for invalid user {mark} from 10.77.21.11 port 1 ssh2")
seen = False
for _ in range(12):
    time.sleep(5)
    r = subprocess.run(["docker", "compose", "exec", "-T", "wazuh.manager", "grep", "-c", mark, "/var/ossec/logs/alerts/alerts.json"],
                       capture_output=True, text=True, stdin=subprocess.DEVNULL)
    if r.stdout.strip() not in ("", "0"):
        seen = True
        break
show(seen, "主機上的登入失敗紀錄有進到 Wazuh 告警")
print("企業靶場驗收：" + ("PASS" if not bad else f"FAIL（{bad} 項）"))
sys.exit(1 if bad else 0)
