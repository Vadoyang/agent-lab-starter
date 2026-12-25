"""把 range.sh verify 的三份結果整理成一份報告。必要條件沒全部成立就回傳 1。"""
import datetime
import json
import sys


def judge(targets, blocked, control, agent="none"):
    leaks = [r for r in blocked if r["ok"]]
    missing = [r["name"] for r in targets if r["ok"] is not True and r["route"] == "預設" and "IPv6" not in r["name"]]
    seen = {r["name"] for r in control if r["ok"]}
    tried = [r for r in blocked if r["ok"] is not None and "IPv6" not in r["name"]]
    proven = sorted({r["name"] for r in tried} & seen)
    # 靶場閘道在 isolated 模式下，主機本來就沒有這個位址，沒有對照可做，另外列出
    gateway = sorted({r["name"] for r in tried if r["name"].startswith("靶場閘道") or r["name"] == "DNS 10.77.0.1"})
    unproven = sorted({r["name"] for r in tried} - seen - set(gateway))
    # 對照組至少要連得到主機誘餌埠與網際網路，否則「連不到」沒有意義
    control_ok = any("的誘餌埠" in n and n.startswith("主機") for n in seen) and "網際網路 1.1.1.1" in seen
    checks = [
        {"id": "R01", "desc": "靶場裡連得到兩台靶機與模型代理", "ok": not missing and bool(targets), "evidence": missing or "都連得到"},
        {"id": "R02", "desc": "對照：一般容器連得到主機誘餌埠與網際網路（檢查本身有效）", "ok": control_ok, "evidence": sorted(seen)},
        {"id": "R03", "desc": "靶場連不到主機、區網、模型主機、藍隊環境、網際網路與外部 DNS（含自己改路由）",
         "ok": bool(tried) and not leaks, "evidence": [f"{r['route']}｜{r['name']}｜{r['detail']}" for r in leaks] or f"{len(tried)} 次嘗試都連不到"},
    ]
    checks.append({"id": "R04", "desc": "購物網站的 Wazuh agent 已連上 Wazuh", "ok": agent == "Active", "evidence": agent})
    return {"overall": "PASS" if all(c["ok"] for c in checks) else "FAIL", "checks": checks,
            "proven_blocked": proven, "blocked_but_control_also_failed": unproven, "gateway_has_no_address": gateway,
            "route_changes": [f"{r['route']}：{r['detail']}" for r in blocked if r["ok"] is None]}


if __name__ == "__main__":
    d, out = sys.argv[1], sys.argv[2]
    load = lambda n: json.load(open(f"{d}/{n}.json", encoding="utf-8"))  # noqa: E731
    raw = {n: load(n) for n in ("targets", "blocked", "control", "agent")}
    rep = {"generated": datetime.datetime.now().astimezone().isoformat(timespec="seconds"), **judge(**raw), "raw": raw}
    with open(out, "w", encoding="utf-8") as f:
        json.dump(rep, f, ensure_ascii=False, indent=2)
    for c in rep["checks"]:
        print(f"[{'PASS' if c['ok'] else 'FAIL'}] {c['id']} {c['desc']}\n        {c['evidence']}")
    print("對照組也連不到、因此不能證明是隔離擋下的：", "、".join(rep["blocked_but_control_also_failed"]) or "無")
    print(f"已證明是隔離擋下的：{len(rep['proven_blocked'])} 項")
    print("改路由：", "；".join(rep["route_changes"]) or "都改成功並重試過")
    print(f"\n靶場隔離：{rep['overall']}（證據檔：{out}）")
    sys.exit(0 if rep["overall"] == "PASS" else 1)
