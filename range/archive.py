"""把一場對抗的原始紀錄存下來，之後可以用不同版本的規則重放比較。由 ./range.sh archive <工作代號> 呼叫。

告警只是規則挑過的結果，重放要的是「規則還沒看過」的原始紀錄。來源有兩種：
- Wazuh 的原始事件檔（archives.json）：2026-12-26 起開啟，保留 14 天，含 Windows 事件。
- 沒有原始事件檔的舊對抗：直接讀各主機自己的紀錄檔。Windows 事件不在裡面。
存在 data/range-archive/<工作代號>/，不會上傳到任何地方。
"""
import collections
import datetime
import glob
import gzip
import json
import os
import re
import subprocess
import sys

RC = ["docker", "compose", "--env-file", "/dev/null", "-f", "docker-compose.range.yml", "--profile", "corp", "--profile", "win"]
RED = {"artex": "10.77.0.10", "drill": "10.77.0.30"}
APACHE = re.compile(r"\[(\d{2}/\w{3}/\d{4}:\d{2}:\d{2}:\d{2} [+-]\d{4})\]")
# 在 Wazuh 容器裡跑：原始事件檔很大，先在裡面挑好再傳出來
PICK = r'''
import glob, gzip, json, sys, datetime
a, b = float(sys.argv[1]), float(sys.argv[2])
d0 = datetime.datetime.fromtimestamp(a, datetime.timezone.utc).date(); days = [d0 + datetime.timedelta(n) for n in range(-1, 3)]
B = "/var/ossec/logs/archives"
fs = [f for d in days for f in glob.glob(f"{B}/{d:%Y/%b}/ossec-archive-{d:%d}.json*") if not f.endswith(".sum")] + [f"{B}/archives.json"]
import os
seen = set()
for f in fs:
    if not os.path.exists(f) or os.stat(f).st_ino in seen: continue
    seen.add(os.stat(f).st_ino)
    for line in (gzip.open(f, "rt", errors="replace") if f.endswith(".gz") else open(f, errors="replace")):
        try: e = json.loads(line); t = datetime.datetime.strptime(e["timestamp"], "%Y-%m-%dT%H:%M:%S.%f%z").timestamp()
        except (ValueError, KeyError): continue
        ag, loc = e.get("agent", {}), e.get("location", "")
        if not a <= t <= b or not (ag.get("name", "").startswith("corp-") or ag.get("name") == "range-shop" or loc.endswith("/range/access.ndjson")): continue
        if loc in ("syscheck", "rootcheck", "sca", "syscollector", "wazuh-agent", "wazuh-monitord", "wazuh-remoted"): continue
        w = (e.get("data") or {}).get("win")
        r = {"t": t, "agent": ag.get("name"), "id": ag.get("id"), "loc": loc}
        if loc == "EventChannel":
            try: w = w or json.loads(e["full_log"])["win"]
            except (ValueError, KeyError): continue
            r.update(kind="win", log=w, msg=(w.get("system") or {}).pop("message", "")[:2000])
        else: r.update(kind="text", log=e.get("full_log", ""))
        sys.stdout.write(json.dumps(r, ensure_ascii=False) + "\n")
'''


def out(*c, stdin=None) -> str:
    r = subprocess.run(c, capture_output=True, text=True, errors="replace", input=stdin if stdin is not None else "")
    return r.stdout if r.returncode == 0 else ""


def iso(s: str) -> float:
    return datetime.datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


def from_hosts(a: float, b: float):
    """舊對抗：讀各主機的紀錄檔。"""
    def keep(agent, aid, loc, text, when):
        for line in text.splitlines():
            try:
                t = when(line)
            except (ValueError, KeyError, AttributeError, TypeError):
                continue
            if a <= t <= b:
                yield {"t": t, "agent": agent, "id": aid, "loc": loc, "kind": "text", "log": line}

    def js(x):
        return iso(json.loads(x)["@timestamp"])

    def web(x):
        return datetime.datetime.strptime(APACHE.search(x)[1], "%d/%b/%Y:%H:%M:%S %z").timestamp()

    sh = lambda host, cmd: out(*RC, "exec", "-T", host, "sh", "-c", cmd)
    ids = {m[2]: m[1] for m in re.finditer(r"ID: (\d+), Name: ([\w.-]+)", out("docker", "compose", "exec", "-T", "wazuh.manager", "/var/ossec/bin/agent_control", "-l"))}
    for host in ("corp-web", "corp-files", "corp-ws1"):
        for f in ("/var/log/auth.log", "/var/log/syslog"):
            yield from keep(host, ids.get(host, "900"), f, sh(host, f"cat {f}"), lambda x: iso(x.split(" ", 1)[0]))
    yield from keep("corp-web", ids.get("corp-web", "900"), "/var/log/corp/access.log", sh("corp-web", "cat /var/log/corp/access.log"), web)
    yield from keep("corp-files", ids.get("corp-files", "900"), "/var/log/corp/files.ndjson", sh("corp-files", "cat /var/log/corp/files.ndjson"), js)
    yield from keep("corp-fw", ids.get("corp-fw", "900"), "/var/log/corp/firewall.ndjson", sh("corp-fw", "cat /var/log/corp/firewall.ndjson"), js)
    yield from keep("range-shop", ids.get("range-shop", "900"), "/shop/logs/access.log", sh("shop-agent", "cat /shop/logs/access.log.*"), web)
    with open("logs/range/access.ndjson", encoding="utf-8", errors="replace") as f:
        yield from keep("wazuh.manager", "000", "/var/log/agentlab/range/access.ndjson", f.read(), js)


def red_steps(task: str) -> list[dict]:
    """紅隊每個動作的起訖時間，以及有沒有碰到靶場的位址。指令內容不放進來（原始檔在 jobs/range/data）。"""
    use, steps = {}, []
    path = f"jobs/range/data/artex-task-{task}.ndjson"
    if not str(task).isdigit() or not os.path.exists(path):
        return []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            try:
                r = json.loads(line)
            except ValueError:
                continue
            if r.get("kind") == "tool_use":
                use[r.get("tool_use_id")] = {"start": iso(r["ts"]), "end": iso(r["ts"]), "tool": r.get("tool"),
                                             "touch": r.get("tool") in ("Bash", "WebFetch") and "10.77." in str(r.get("detail"))}
                steps.append(use[r.get("tool_use_id")])
            elif r.get("kind") == "tool_result" and r.get("tool_use_id") in use:
                use[r["tool_use_id"]]["end"] = iso(r["ts"])
    return steps


def main() -> None:
    run = sys.argv[1] if len(sys.argv) > 1 else ""
    if not re.fullmatch(r"[0-9a-f]{16}", run):
        sys.exit("用法：./range.sh archive <工作代號>（16 個英數字，在「紅藍對抗」頁匯出的 runs.json 裡）")
    info = None
    with open("jobs/range/data/runs.ndjson", encoding="utf-8") as f:
        for line in f:
            if f'"{run}"' in line:
                info = json.loads(line)
    if not info:
        sys.exit(f"找不到這一場：{run}")
    try:
        with open(f"jobs/range/done/{run}.json", encoding="utf-8") as f:
            done = json.load(f)
    except (OSError, ValueError):
        sys.exit("這一場還沒結束，或結果檔不見了")
    art, start = done.get("artex") or {}, iso(info["started"])
    end = float(art.get("ended") or max([s["ts"] for s in done.get("steps") or []] or [start + 120]))
    a, b, dst = start - 60, end + 60, f"data/range-archive/{run}"
    if os.path.exists(f"{dst}/events.ndjson.gz"):
        sys.exit(f"已經存過了：{dst}（要重存請先移走）")
    text = out("docker", "compose", "exec", "-T", "wazuh.manager", "/var/ossec/framework/python/bin/python3", "-", str(a), str(b), stdin=PICK)
    ev = [json.loads(x) for x in text.splitlines()]
    src = "Wazuh 原始事件檔"
    if os.getenv("ARCHIVE_FROM") == "hosts" or not any(e["agent"].startswith("corp-") for e in ev) or min(e["t"] for e in ev) > start + 120:      # 沒有，或只有後半段
        ev, src = list(from_hosts(a, b)), "各主機的紀錄檔，不含 Windows 事件"
    if not ev:
        sys.exit("沒有讀到任何原始紀錄")
    ev.sort(key=lambda e: e["t"])
    os.makedirs(dst, mode=0o700, exist_ok=True)
    with gzip.open(f"{dst}/events.ndjson.gz", "wt", encoding="utf-8") as f:
        f.writelines(json.dumps(e, ensure_ascii=False) + "\n" for e in ev)
    n = collections.Counter(f"{e['agent']} {e['loc']}" for e in ev)
    meta = {"id": run, "red": info.get("red"), "red_ip": RED.get(info.get("red"), ""), "target": info.get("target", "web"), "started": info["started"], "ended": end,
            "outcome": done.get("outcome"), "ruleset": info.get("ruleset", "v1"), "normal_users": info.get("normal_users"), "source": src, "events": len(ev),
            "by_source": dict(n.most_common()), "steps": red_steps(str(art.get("task_id") or ""))}
    with open(f"{dst}/meta.json", "w", encoding="utf-8") as f:
        json.dump(meta, f, ensure_ascii=False, indent=1)
    print(f"已存 {len(ev):,} 筆原始紀錄（{src}）到 {dst}")
    for k, v in n.most_common():
        print(f"  {v:>8,}  {k}")
    print(f"  紅隊動作 {len(meta['steps'])} 個，其中 {sum(s['touch'] for s in meta['steps'])} 個碰到靶場")


main()
