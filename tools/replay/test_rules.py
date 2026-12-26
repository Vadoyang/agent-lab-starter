#!/usr/bin/env python3
"""用合成事件確認自訂規則會動、而且正常行為不會觸發。在拋棄式 Wazuh 裡跑，不碰正式環境。

    python3 tools/replay/test_rules.py

這裡的事件是照欄位格式寫出來的，不是真的攻擊紀錄：通過只代表規則寫對了，不能當成偵測率。
"""
import json
import os
import subprocess
import sys
import tempfile

import compare

SEC = {"providerName": "Microsoft-Windows-Security-Auditing", "providerGuid": "{54849625-5478-4994-a5ba-3e3b0328c30d}", "version": "0", "level": "0",
       "opcode": "0", "keywords": "0x8020000000000000", "processID": "700", "threadID": "900", "channel": "Security", "computer": "corp-dc.corp.test"}
SYS = {"providerName": "Microsoft-Windows-Sysmon", "providerGuid": "{5770385f-c22a-43e0-bf4c-06f5698ffbd9}", "version": "3", "level": "4", "opcode": "0",
       "keywords": "0x8000000000000000", "processID": "2000", "threadID": "2100", "channel": "Microsoft-Windows-Sysmon/Operational", "computer": "corp-ws2.corp.test"}
WS1, REPL = "::ffff:10.77.22.21", "%%7688 {1131f6ad-9c07-11d1-f79f-00c04fc2dcd2} {19195a5b-6da0-11d0-afd3-00c04fd930c9}"
LSASS, S32 = r"C:\Windows\System32\lsass.exe", "C:\\Windows\\System32\\"
CASES = []          # (說明, 預期規則或 None＝不該有等級 6 以上的告警, 事件)


def win(desc, want, host, eid, data):
    base = SEC if host == "corp-dc" else SYS
    CASES.append((desc, want, {"agent": host, "id": "009" if host == "corp-dc" else "010", "loc": "EventChannel", "kind": "win",
                               "log": {"system": {**base, "eventID": str(eid), "task": str(eid)}, "eventdata": data}}))


def tgs(desc, want, svc, enc="0x12", ip=WS1):
    win(desc, want, "corp-dc", 4769, {"targetUserName": "alice@CORP.TEST", "serviceName": svc, "ticketEncryptionType": enc, "ipAddress": ip, "ipPort": "50123", "status": "0x0"})


def tgt(desc, want, pre):
    win(desc, want, "corp-dc", 4768, {"targetUserName": "alice", "serviceName": "krbtgt", "status": "0x0", "ticketEncryptionType": "0x12", "preAuthType": pre, "ipAddress": WS1})


def repl(desc, want, who, props=REPL):
    win(desc, want, "corp-dc", 4662, {"subjectUserName": who, "subjectDomainName": "CORP", "objectServer": "DS", "accessMask": "0x100", "properties": props})


def opened(desc, want, src, mask, dst=LSASS):
    win(desc, want, "corp-ws2", 10, {"sourceImage": src, "targetImage": dst, "grantedAccess": mask, "callTrace": "-"})


def started(desc, want, image, cmd, parent=S32 + "cmd.exe"):
    win(desc, want, "corp-ws2", 1, {"image": image, "commandLine": cmd, "parentImage": parent, "originalFileName": os.path.basename(image.replace("\\", "/")), "user": "CORP\\bob"})


tgs("索取誘餌帳號 svc_sql 的票證（AES）", "105001", "svc_sql")
tgs("索取誘餌帳號 svc_sql 的票證（RC4，來源是本機）", "105001", "svc_sql", "0x17", "::1")
tgs("索取其他服務帳號的弱加密票證", "105002", "svc_web", "0x17", "::ffff:10.77.22.22")
tgs("（對照）索取檔案伺服器電腦帳號的票證", None, "CORP-DC$", ip="::ffff:10.77.22.22")
tgs("（對照）更新登入票證", None, "krbtgt", ip="::ffff:10.77.22.22")
tgs("第一個服務帳號（只記錄）", None, "svc_a", ip="::ffff:10.77.22.30")
tgs("第二個服務帳號（只記錄）", None, "svc_b", ip="::ffff:10.77.22.30")
tgs("同一個來源要了第三個服務帳號", "105003", "svc_c", ip="::ffff:10.77.22.30")
tgt("沒有預先驗證就拿到登入票證", "105004", "0")
tgt("（對照）正常登入票證", None, "2")
repl("一般帳號要求目錄複寫", "105005", "alice")
repl("員工電腦的帳號要求目錄複寫", "105005", "CORP-WS2$")
repl("（對照）網域控制站自己複寫", None, "CORP-DC$")
repl("（對照）一般目錄查詢", None, "alice", "%%7688 {bf967aba-0de6-11d0-a285-00aa003049e2}")
opened("不明程式讀 LSASS 記憶體", "105020", r"C:\Users\Public\x.exe", "0x1410")
opened("不明程式以完整權限開啟 LSASS", "105020", r"C:\Tools\a.exe", "0x1fffff")
opened("不明程式用內建規則也認得的權限值", "105020", r"C:\Tools\a.exe", "0x1010")
opened("PowerShell 讀 LSASS 記憶體", "105021", S32 + r"WindowsPowerShell\v1.0\powershell.exe", "0x1010")
opened("放在別處、改名成 svchost 的程式讀 LSASS", "105020", r"C:\Users\Public\svchost.exe", "0x1438")
opened("（對照）系統服務查詢 LSASS，沒有讀記憶體的權限", None, S32 + "svchost.exe", "0x1000")
opened("（對照）系統服務讀 LSASS", None, S32 + "svchost.exe", "0x1410")
opened("（對照）Wazuh agent 列程式清單", None, r"C:\Program Files (x86)\ossec-agent\wazuh-agent.exe", "0x1410")
opened("（對照）Defender 掃描", None, r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.25110.5-0\MsMpEng.exe", "0x1010")
opened("（對照）讀別的程式", None, r"C:\Tools\a.exe", "0x1410", S32 + "notepad.exe")
started("用 comsvcs.dll 傾印記憶體", "105022", S32 + "rundll32.exe", r"rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump 712 C:\Temp\o.bin full")
started("（對照）一般 rundll32", None, S32 + "rundll32.exe", "rundll32.exe shell32.dll,Control_RunDLL desk.cpl", r"C:\Windows\explorer.exe")
win("不明程式寫出記憶體傾印檔", "105023", "corp-ws2", 11, {"image": r"C:\Tools\a.exe", "targetFilename": r"C:\Users\bob\l.dmp"})
win("（對照）Windows 錯誤回報寫出傾印檔", None, "corp-ws2", 11, {"image": S32 + "WerFault.exe", "targetFilename": r"C:\ProgramData\Microsoft\Windows\WER\Temp\a.dmp"})
win("在別的程式裡建立執行緒", "105024", "corp-ws2", 8, {"sourceImage": r"C:\Users\Public\x.exe", "targetImage": S32 + "notepad.exe", "startFunction": "-"})
win("在 svchost 裡建立執行緒（內建規則只給等級 3）", "105024", "corp-ws2", 8, {"sourceImage": r"C:\Users\Public\x.exe", "targetImage": S32 + "svchost.exe", "startFunction": "-"})
win("（對照）csrss 建立執行緒", None, "corp-ws2", 8, {"sourceImage": S32 + "csrss.exe", "targetImage": S32 + "cmd.exe", "startFunction": "CtrlRoutine"})
win("程式內容被替換", "105025", "corp-ws2", 25, {"image": S32 + "notepad.exe", "type": "Image is replaced"})
win("（對照）瀏覽器更新", None, "corp-ws2", 25, {"image": r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", "type": "Image is replaced"})
started("用 mavinject 注入 DLL", "105026", S32 + "mavinject.exe", r"mavinject.exe 4242 /INJECTRUNNING C:\Temp\a.dll")


def web(desc, want, ip, *steps):
    """弱點網站的一串存取：(次數, 間隔秒, 路徑, 狀態碼)。只檢查最後一筆；want 是（規則, 等級）。"""
    WEB.append((desc, want, ip, steps))


WEB = []
LOGIN, TYPO = (1, 5, "/admin", 200), (1, 5, "/admin", 401)
web("管理員正常登入後台", ("100922", 3), "10.77.0.201", TYPO, LOGIN)
web("管理員打錯兩次再登入", ("100922", 3), "10.77.0.202", TYPO, TYPO, TYPO, LOGIN)
web("連續猜密碼之後登入成功", ("100928", 12), "10.77.0.203", (9, 2, "/admin", 401), LOGIN)
web("掃描網站目錄之後登入成功", ("100928", 12), "10.77.0.204", (16, 2, "/x", 404), LOGIN)
web("拿到備份檔裡的密碼之後登入成功", ("100928", 12), "10.77.0.205", (1, 2, "/backup/db.sql", 200), LOGIN)
web("別人在猜密碼時，管理員正常登入", ("100922", 3), "10.77.0.206", TYPO, LOGIN)
web("（已知會漏）用偷來的密碼一次登入", ("100922", 3), "10.77.0.207", LOGIN)
web("（已知會漏）探查後隔 40 分鐘才登入", ("100922", 3), "10.77.0.208", (1, 2, "/backup/db.sql", 200), (1, 2400, "/admin", 200))


def web_events(t: float) -> list[dict]:
    out = []
    for i, (_, _, ip, steps) in enumerate(WEB):
        for n, gap, path, code in steps:
            for _ in range(n):
                t += gap
                out.append({"t": t, "agent": "wazuh.manager", "id": "000", "loc": "/var/log/agentlab/range-weak.ndjson", "kind": "text", "log": json.dumps(
                    {"range_target": "weak-web", "src_ip": ip, "http_method": "GET", "url_path": path, "http_code": str(code), "case_no": f"w{i}"})})
        out[-1]["log"] = out[-1]["log"].replace(f'"w{i}"', f'"w{i}-last"')
        t += 5
    return out


def main() -> None:
    t0, ev = 1798243200, []
    name = sys.argv[1] if len(sys.argv) > 1 else "v3"
    for i, (_, _, e) in enumerate(CASES):
        e = {**e, "t": t0 + i * 20}
        e["log"]["system"].update(systemTime="2026-12-26T00:00:00.0000000Z", eventRecordID=str(i + 1))
        ev.append(e)
    if name == "v3":        # 弱點網站的規則從第 3 版開始改
        ev += web_events(t0 + len(CASES) * 20)
    with tempfile.TemporaryDirectory(dir=os.getenv("REPLAY_TMP")) as d:
        with open(f"{d}/events.ndjson", "w", encoding="utf-8") as f:
            f.writelines(json.dumps(e, ensure_ascii=False) + "\n" for e in ev)
        alerts, info = compare.replay(name, f"{d}/events.ndjson", d, speed=20)
    if info["warnings"]:
        print("規則載入時的警告：\n  " + "\n  ".join(info["warnings"]))
    got = {}
    for a in alerts:
        n = ((a.get("data") or {}).get("win") or {}).get("system", {}).get("eventRecordID")
        got.setdefault(n, []).append((a["rule"]["id"], a["rule"]["level"], a["rule"]["description"]))
    bad = 0
    for i, (desc, want, _) in enumerate(CASES):
        hits = [h for h in got.get(str(i + 1), []) if h[1] >= 6]
        ok = (not hits) if want is None else [h[0] for h in hits] == [want]
        bad += not ok
        print("PASS" if ok else "FAIL", desc, "→", ", ".join(f"{h[0]}（等級 {h[1]}）" for h in hits) or "沒有重要告警")
    last = {(a.get("data") or {}).get("case_no"): (a["rule"]["id"], a["rule"]["level"]) for a in alerts}
    for i, (desc, want, _, _) in enumerate(WEB if name == "v3" else []):
        hit = last.get(f"w{i}-last")
        bad += hit != want
        print("PASS" if hit == want else "FAIL", desc, "→", f"{hit[0]}（等級 {hit[1]}）" if hit else "沒有任何紀錄")
    print(f"\n共 {len(CASES) + (len(WEB) if name == 'v3' else 0)} 項，沒通過 {bad} 項；規則載入警告 {len(info['warnings'])} 個")
    sys.exit(1 if bad or info["warnings"] else 0)


if __name__ == "__main__":
    subprocess.run(["docker", "version"], check=True, stdout=subprocess.DEVNULL)
    main()
