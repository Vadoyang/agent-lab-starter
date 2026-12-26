"""在拋棄式的 Wazuh 裡重放一份原始紀錄，輸出這組規則產生的告警。

/in/events.ndjson    一行一筆：t（紀錄的時間，epoch 秒）、agent、id、loc、kind（text／win）、log
/rules/*.xml         這一組要用的自訂規則（內建規則一律會載入）；/decoders/*.xml 同理
/out/alerts.json     產生的告警；/out/feed.json 重放的摘要

規則裡的「60 秒內 12 次」是看時間的，所以事件要照原本的間隔送。為了不用真的等 90 分鐘，
分析程式的時鐘用 libfaketime 加速，事件也用同樣的倍數送；對規則來說間隔沒有變。
"""
import datetime
import glob
import json
import os
import shutil
import socket
import subprocess
import sys
import time
from xml.sax.saxutils import escape

O = "/var/ossec"
SPEED = float(os.getenv("SPEED", "10"))
MAX_EPS = float(os.getenv("MAX_EPS", "4000"))      # 實際送出的上限（每秒幾筆），避免超過分析程式的處理能力
SOCK = f"{O}/queue/sockets/queue"
LISTS = ("audit-keys", "amazon/aws-eventnames", "security-eventchannel", "malicious-ioc/malicious-ip", "malicious-ioc/malicious-domains", "malicious-ioc/malware-hashes")


def win_xml(win: dict) -> str:
    """把 Wazuh 解出來的欄位組回 Windows 事件的 XML（分析程式收的是 XML）。"""
    s, un = win.get("system") or {}, lambda v: str(v).replace("\\\\", "\\")
    cap, quoteattr = lambda k: k[:1].upper() + k[1:], lambda v: "'" + escape(str(v), {"'": "&apos;"}) + "'"      # 分析程式只認單引號
    data = "".join(f"<Data Name={quoteattr(cap(k))}>{escape(un(v))}</Data>" for k, v in (win.get("eventdata") or {}).items())
    return ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
            f"<Provider Name={quoteattr(s.get('providerName', ''))} Guid={quoteattr(s.get('providerGuid', ''))}/>"
            + "".join(f"<{t}>{escape(str(s.get(k, '')))}</{t}>" for t, k in
                      (("EventID", "eventID"), ("Version", "version"), ("Level", "level"), ("Task", "task"), ("Opcode", "opcode"), ("Keywords", "keywords")))
            + f"<TimeCreated SystemTime={quoteattr(s.get('systemTime', ''))}/><EventRecordID>{escape(str(s.get('eventRecordID', '1')))}</EventRecordID>"
            f"<Correlation/><Execution ProcessID={quoteattr(str(s.get('processID', '0')))} ThreadID={quoteattr(str(s.get('threadID', '0')))}/>"
            f"<Channel>{escape(s.get('channel', ''))}</Channel><Computer>{escape(s.get('computer', ''))}</Computer><Security/></System>"
            f"<EventData>{data}</EventData></Event>")


def message(e: dict) -> bytes:
    loc = f"[{e.get('id', '900')}] ({e['agent']}) any->{e['loc']}".replace(":", "|:")
    if e.get("kind") == "win":
        return f"f:{loc}:".encode() + json.dumps({"Message": e.get("msg", ""), "Event": win_xml(e["log"])}, ensure_ascii=False).encode()
    return f"1:{loc}:{e['log']}".encode()


def setup() -> None:
    subprocess.run(["cp", "-an", f"{O}/data_tmp/permanent{O}/.", f"{O}/"], check=False)
    subprocess.run(["cp", "-a", f"{O}/data_tmp/exclusion{O}/.", f"{O}/"], check=False)
    for f in glob.glob(f"{O}/etc/rules/*.xml") + glob.glob(f"{O}/etc/decoders/*.xml"):
        os.remove(f)
    for d in ("rules", "decoders"):
        for f in glob.glob(f"/{d}/*.xml"):
            shutil.copy(f, f"{O}/etc/{d}/")
    open(f"{O}/etc/client.keys", "a").close()
    with open(f"{O}/etc/ossec.conf", "w") as f:      # 只留分析需要的設定；不連任何服務
        f.write(f"""<ossec_config><global><jsonout_output>yes</jsonout_output><alerts_log>no</alerts_log><logall_json>no</logall_json></global>
<alerts><log_alert_level>3</log_alert_level></alerts>
<ruleset><decoder_dir>ruleset/decoders</decoder_dir><rule_dir>ruleset/rules</rule_dir><rule_exclude>0215-policy_rules.xml</rule_exclude>
{''.join(f'<list>etc/lists/{x}</list>' for x in LISTS)}
<decoder_dir>etc/decoders</decoder_dir><rule_dir>etc/rules</rule_dir></ruleset></ossec_config>
""")
    with open(f"{O}/etc/local_internal_options.conf", "a") as f:      # 單一執行緒：每次重放的順序都一樣
        f.write("\nanalysisd.event_threads=1\nanalysisd.rule_matching_threads=1\nanalysisd.winevt_threads=1\nanalysisd.syscheck_threads=1\n")
    subprocess.run(["chown", "-R", "wazuh:wazuh", f"{O}/etc"], check=True)


def main() -> None:
    setup()
    env = dict(os.environ)
    t = subprocess.run([f"{O}/bin/wazuh-analysisd", "-t"], capture_output=True, text=True)
    warn = [x.split("analysisd: ", 1)[-1] for x in (t.stdout + t.stderr).splitlines()
            if ("WARNING" in x or "ERROR" in x or "CRITICAL" in x) and "resource limit" not in x]
    if t.returncode:
        sys.exit("規則載入失敗：\n" + "\n".join(warn[-20:]))
    with open("/in/events.ndjson", encoding="utf-8") as f:
        ev = sorted((json.loads(x) for x in f if x.strip()), key=lambda e: e["t"])
    if not ev:
        sys.exit("沒有事件")
    subprocess.Popen([f"{O}/bin/wazuh-db"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    lead = 25                                       # 給分析程式載入規則的時間（實際秒數）
    start = ev[0]["t"] - lead * SPEED
    env.update(LD_PRELOAD="/opt/libfaketimeMT.so.1", FAKETIME=f"@{time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(start))} x{SPEED:g}", TZ="UTC", DONT_FAKE_MONOTONIC="1")
    real0 = time.monotonic()
    log = open("/out/analysisd.log", "w")
    p = subprocess.Popen([f"{O}/bin/wazuh-analysisd", "-f"], env=env, stdout=log, stderr=log)
    for _ in range(200):
        if os.path.exists(SOCK) and "Started" in open("/out/analysisd.log").read():
            break
        if p.poll() is not None:
            sys.exit("分析程式沒有啟動：" + open("/out/analysisd.log").read()[-1500:])
        time.sleep(0.1)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    s.connect(SOCK)
    # 分析程式的時鐘從它載入函式庫那一刻開始走。送一筆校正事件，用它的告警時間算出差多少，之後的告警時間才對得上原始紀錄
    path = f"{O}/logs/alerts/alerts.json"
    def alerts_now():
        return [json.loads(x) for x in open(path)] if os.path.exists(path) else []

    for n in (1, 2):                                # 第一筆只用來確認已經開始處理；第二筆才拿來對時
        for _ in range(60):
            t1 = time.monotonic()
            s.send(b"1:[999] (calibrate) any->/var/log/auth.log:Jan  1 00:00:00 calibrate sshd[1]: Failed password for root from 192.0.2.1 port 1 ssh2")
            time.sleep(0.5)
            if len(got := alerts_now()) >= n:
                break
        else:
            sys.exit("分析程式沒有產生校正用的告警")
    seen = datetime.datetime.strptime(got[-1]["timestamp"], "%Y-%m-%dT%H:%M:%S.%f%z").timestamp()
    start = seen - (t1 - real0) * SPEED
    if ev[0]["t"] < seen + SPEED:
        sys.exit("啟動太慢，來不及從頭重放；請再跑一次")
    late, sent = 0.0, 0
    for i, e in enumerate(ev):
        due = real0 + (e["t"] - start) / SPEED
        gap = due - time.monotonic()
        if gap > 0:
            time.sleep(gap)
        late = max(late, -gap)
        s.send(message(e)[:65000])
        sent += 1
        if i % 500 == 499:
            time.sleep(500 / MAX_EPS / 4)
    time.sleep(5)
    size, same = -1, 0                              # 等告警檔不再變大
    for _ in range(120):
        n = os.path.getsize(path) if os.path.exists(path) else 0
        same = same + 1 if n == size else 0
        size = n
        if same >= 4:
            break
        time.sleep(1)
    st = f"{O}/var/run/wazuh-analysisd.state"         # 分析程式結束時會刪掉這個檔案，要先讀
    state = dict(x.strip().split("=", 1) for x in open(st) if "=" in x) if os.path.exists(st) else {}
    p.terminate()
    p.wait(20)
    # 跨日時 Wazuh 會把前一天的告警搬走，一併收回來
    n, inode = 0, set()
    with open("/out/alerts.json", "w", encoding="utf-8") as out:
        for f in sorted(glob.glob(f"{O}/logs/alerts/20*/*/ossec-alerts-*.json")) + [path]:
            if os.path.exists(f) and os.stat(f).st_ino not in inode:      # 今天的檔案有兩個名字，指向同一份
                inode.add(os.stat(f).st_ino)
                for line in open(f, encoding="utf-8", errors="replace"):
                    if '"name":"calibrate"' not in line:
                        out.write(line)
                        n += 1
    json.dump({"sent": sent, "alerts": n, "speed": SPEED, "max_late_s": round(late * SPEED, 1), "warnings": warn,
               "dropped": int(state.get("events_dropped", "'-1'").strip("'"))},
              open("/out/feed.json", "w"), ensure_ascii=False, indent=1)
    print(open("/out/feed.json").read())


main()
