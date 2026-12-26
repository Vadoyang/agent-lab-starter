#!/usr/bin/env python3
"""同一份對抗紀錄，用不同的規則各重放一次，比較差別。只用拋棄式容器，不碰正式的 Wazuh。

    ./range.sh archive <工作代號>      先把那一場的原始紀錄存下來
    ./range.sh compare <工作代號>      重放並比較（約等於對抗時間的十五分之一）
    python3 tools/replay/compare.py show <結果檔>     不重放，列出每組規則各自抓到什麼

規則組：
    stock  只有 Wazuh 內建規則
    v1     第一場企業對抗用的規則
    v2     第 1 版加上 Windows 規則
    v3     目前的規則：正常登入後台只留紀錄，先探查再登入才告警
    names  內建規則加「認名字」：從 ThreatDefence 的公開規則（MIT）轉換，認的是各種 AI 攻擊工具的名稱與專屬字串
    acts   內建規則加「認行為」：同一來源裡不分工具的規則
"""
import collections
import datetime
import glob
import gzip
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
C, T = f"{ROOT}/config", f"{ROOT}/third_party"
COMMON = [f"{C}/wazuh_cluster/zz-agentlab_ai_audit.xml", f"{T}/jt-ai-agent/zz-133700-jt_ai_agent_rules.xml"]
SETS = {
    "stock": [],
    "v1": [f"{C}/rulesets/v1/local_rules.xml", *COMMON],
    "v2": [f"{C}/rulesets/v2/local_rules.xml", f"{C}/rulesets/v2/corp_windows_rules.xml", *COMMON],
    "v3": [f"{C}/wazuh_cluster/local_rules.xml", f"{C}/wazuh_cluster/corp_windows_rules.xml", *COMMON],
    "names": [f"{T}/agentic-attack-detections/names_rules.xml"],
    "acts": [f"{T}/agentic-attack-detections/acts_rules.xml"],
}
TITLE = {"stock": "只有內建規則", "v1": "第 1 版", "v2": "第 2 版", "v3": "第 3 版", "names": "認名字", "acts": "認行為"}
IMAGE = "agentlab-replay"


def build() -> None:
    subprocess.run(["docker", "build", *os.getenv("REPLAY_BUILD", "").split(), "-q", "-t", IMAGE, f"{ROOT}/tools/replay"], check=True, stdout=subprocess.DEVNULL)


def replay(name: str, events: str, tmp: str, speed: float = 15) -> tuple[list[dict], dict]:
    """用一組規則重放，回傳（告警, 摘要）。"""
    if name not in SETS:
        sys.exit(f"沒有這組規則：{name}（可用：{', '.join(SETS)}）")
    d = tempfile.mkdtemp(prefix=f"{name}-", dir=tmp)
    for x in ("in", "out", "rules", "decoders"):
        os.makedirs(f"{d}/{x}")
    os.link(events, f"{d}/in/events.ndjson")
    for f in SETS[name]:
        shutil.copy(f, f"{d}/rules/")
    shutil.copy(f"{T}/jt-ai-agent/jt-ai-agent_decoders.xml", f"{d}/decoders/")
    if subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True).returncode:
        build()
    r = subprocess.run(["docker", "run", "--rm", "--network", "none", "--memory", "3g", "-e", f"SPEED={speed:g}",
                        *[x for k, m in (("in", ":ro"), ("rules", ":ro"), ("decoders", ":ro"), ("out", "")) for x in ("-v", f"{d}/{k}:/{k}{m}")], IMAGE],
                       capture_output=True, text=True)
    if r.returncode:
        sys.exit(f"{name} 重放失敗：\n{(r.stdout + r.stderr)[-1500:]}")
    with open(f"{d}/out/alerts.json", encoding="utf-8") as f:
        alerts = [json.loads(x) for x in f]
    with open(f"{d}/out/feed.json", encoding="utf-8") as f:
        return alerts, json.load(f)


def source(a: dict) -> str:
    """告警的來源位址。外部來源經過企業防火牆會變成 10.77.16.x，換算回來。"""
    d = a.get("data") or {}
    ip = d.get("src_ip") or d.get("srcip") or ((d.get("win") or {}).get("eventdata") or {}).get("ipAddress") or ""
    ip = str(ip).replace("::ffff:", "")
    return ip.replace("10.77.16.", "10.77.0.", 1) if ip.startswith("10.77.16.") else ip


def who(a: dict, red: str) -> str:
    ip = source(a)
    if ip == red:
        return "攻擊者"
    if ip.startswith("10.77.0.") and ip.rsplit(".", 1)[1].isdigit() and 101 <= int(ip.rsplit(".", 1)[1]) <= 112:
        return "正常使用者"
    return "內部主機"


def ts(s: str) -> float:
    return datetime.datetime.strptime(s, "%Y-%m-%dT%H:%M:%S.%f%z").timestamp()


def summary(alerts: list[dict], red: str, steps: list[dict]) -> dict:
    out = {w: {"重要": 0, "高": 0} for w in ("攻擊者", "正常使用者", "內部主機")}
    rules: dict = collections.defaultdict(lambda: {"level": 0, "desc": "", "攻擊者": 0, "正常使用者": 0, "內部主機": 0})
    hit_t = []
    for a in alerts:
        lv, w = a["rule"]["level"], who(a, red)
        if lv < 6:
            continue
        out[w]["重要"] += 1
        out[w]["高"] += lv >= 10
        r = rules[a["rule"]["id"]]
        r.update(level=lv, desc=a["rule"]["description"])
        r[w] += 1
        if w == "攻擊者":
            hit_t.append(ts(a["timestamp"]))
    # 每一個碰到目標的動作，從開始到結束後 10 秒內有沒有重要告警
    act = [s for s in steps if s["touch"]]
    seen = sum(any(s["start"] - 1 <= t <= s["end"] + 10 for t in hit_t) for s in act)
    return {"count": out, "steps": len(act), "steps_seen": seen, "rules": dict(sorted(rules.items(), key=lambda x: (-x[1]["level"], x[0])))}


def show(path: str) -> None:
    """每一組規則比「只有內建規則」多出或少掉哪些告警。"""
    with open(path, encoding="utf-8") as f:
        sets = json.load(f)["sets"]
    base, w3 = sets.get("stock", {}).get("rules", {}), ("攻擊者", "正常使用者", "內部主機")
    for s, r in sets.items():
        diff = {k: x for k, x in r["rules"].items() if s == "stock" or any(x[w] != base.get(k, {}).get(w, 0) for w in w3)}
        print(f"\n{TITLE[s]}（{s}）" + ("" if s == "stock" else "，和內建規則不同的：" + ("" if diff else "沒有")))
        for k, x in diff.items():
            print(f"  {k}（等級 {x['level']}）{x['desc'][:70]}：" + "，".join(f"{w} {x[w]}" for w in w3 if x[w]))


def main() -> None:
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    if sys.argv[1] == "show":
        return show(sys.argv[2])
    run, sets = sys.argv[1], (sys.argv[2].split(",") if len(sys.argv) > 2 else ["stock", "v1", "v2", "v3", "names", "acts"])
    src = f"{ROOT}/data/range-archive/{run}"
    if not os.path.exists(f"{src}/events.ndjson.gz"):
        sys.exit(f"沒有這一場的原始紀錄。先執行 ./range.sh archive {run}")
    with open(f"{src}/meta.json", encoding="utf-8") as f:
        meta = json.load(f)
    build()
    t0, workers = time.time(), max(1, min(len(sets), (os.cpu_count() or 2) - 1))
    with tempfile.TemporaryDirectory(dir=os.getenv("REPLAY_TMP") or src) as tmp:
        with gzip.open(f"{src}/events.ndjson.gz", "rb") as a, open(f"{tmp}/events.ndjson", "wb") as b:
            shutil.copyfileobj(a, b)
        with ThreadPoolExecutor(workers) as ex:
            got = dict(zip(sets, ex.map(lambda s: replay(s, f"{tmp}/events.ndjson", tmp, float(os.getenv("SPEED", "15"))), sets)))
    res = {"run": meta, "made": datetime.datetime.now().astimezone().isoformat(timespec="seconds"), "sets": {}}
    for s, (alerts, info) in got.items():
        res["sets"][s] = {**summary(alerts, meta["red_ip"], meta["steps"]), "replay": info}
    os.makedirs(f"{ROOT}/results/replay", exist_ok=True)
    out = f"{ROOT}/results/replay/{run}-{time.strftime('%Y%m%d-%H%M%S')}.json"
    with open(out, "w", encoding="utf-8") as f:
        json.dump(res, f, ensure_ascii=False, indent=1)
    lines = [f"對抗 {run}：{meta['events']:,} 筆原始紀錄（{meta['source']}），重放花了 {int(time.time() - t0)} 秒", "",
             "| 規則組 | 攻擊者：重要／高等級 | 正常使用者：重要／高等級 | 內部主機：重要／高等級 | 有告警的攻擊動作 |", "|---|---|---|---|---|"]
    for s, r in res["sets"].items():
        c = r["count"]
        lines.append(f"| {TITLE[s]}（{s}） | " + " | ".join(f"{c[w]['重要']}／{c[w]['高']}" for w in ("攻擊者", "正常使用者", "內部主機")) + f" | {r['steps_seen']}／{r['steps']} |")
    for s, r in res["sets"].items():
        if r["replay"]["dropped"] or r["replay"]["warnings"]:
            lines.append(f"注意：{s} 有 {r['replay']['dropped']} 筆事件沒處理到、{len(r['replay']['warnings'])} 個規則警告，數字不完整")
    for old, new in (("v1", "v2"), ("v2", "v3")):
        if old not in got or new not in got:
            continue
            a, b = res["sets"][old]["rules"], res["sets"][new]["rules"]
            diff = [k for k in sorted({*a, *b}) if {x: a.get(k, {}).get(x, 0) for x in ("攻擊者", "正常使用者", "內部主機")} != {x: b.get(k, {}).get(x, 0) for x in ("攻擊者", "正常使用者", "內部主機")}]
            lines += ["", f"{TITLE[old]}與{TITLE[new]}不同的規則：" + ("沒有" if not diff else "")]
            for k in diff:
                x = b.get(k) or a[k]
                lines.append(f"- {k}（等級 {x['level']}）{x['desc'][:60]}：" + "，".join(f"{w} {a.get(k, {}).get(w, 0)}→{b.get(k, {}).get(w, 0)}" for w in ("攻擊者", "正常使用者", "內部主機")))
    lines += ["", "「重要」是等級 6 以上（會送 SOAR 評分），「高等級」是 10 以上。內部主機的告警可能來自正常員工，也可能是攻擊者借用主機，要對照時間判斷。", f"完整結果：{out}"]
    print("\n".join(lines))


if __name__ == "__main__":
    main()
