#!/usr/bin/env python3
"""PSIRT 案例：產品用了哪些套件、哪些有已知弱點、先修哪些。由 ./range.sh psirt 執行（在主機上）。

  盤點套件（Syft）→ 比對弱點（Grype）→ 和標準答案比較 → 有還沒開過單的弱點，就在 IRIS 開一張告警單

盤點和比對都在沒有網路的容器裡做。只有下載產品原始碼、映像與弱點資料庫時會連網，產品的內容不會送出去。
只看套件版本：有弱點的功能，產品不一定用得到。要不要緊、什麼時候修，由人判斷。
"""
from __future__ import annotations

import collections
import datetime
import json
import os
import re
import subprocess
import sys

SYFT = "anchore/syft:v1.58.0@sha256:1be4f32a53fdf0e20751603b88a26853044648089a017cc5cad7f5778a9fda03"
GRYPE = "anchore/grype:v0.124.0@sha256:4a04a5aa499cf7b31034a7a64adc098d642ab35b76535db878503dfacf8e9a77"
SRC, DB, OUT = os.path.abspath("data/product/src"), os.path.abspath("data/product/grype-db"), os.path.abspath("results/psirt")
LEVEL = ["Unknown", "Negligible", "Low", "Medium", "High", "Critical"]
ZH = {"Critical": "嚴重", "High": "高", "Medium": "中", "Low": "低"}


def tool(image: str, args: list[str], mounts: list[str], net: str = "none") -> str:
    env = ["SYFT_CHECK_FOR_APP_UPDATE=false", "GRYPE_CHECK_FOR_APP_UPDATE=false", "GRYPE_DB_AUTO_UPDATE=false", "GRYPE_DB_VALIDATE_AGE=false", "GRYPE_DB_CACHE_DIR=/db"]
    p = subprocess.run(["docker", "run", "--rm", "--network", net, "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--tmpfs", "/tmp",
                        *sum((["-e", e] for e in env), []), *sum((["-v", m] for m in mounts), []), image, *args], capture_output=True, text=True, encoding="utf-8")
    if p.returncode:
        sys.exit(f"{image.split('@')[0]} 執行失敗：{p.stderr.strip()[-600:]}")
    return p.stdout


def ver(v: str) -> list:
    return [int(x) if x.isdigit() else 0 for x in re.split(r"[.\-+]", str(v))][:4]


def answer_key() -> tuple[str, set]:
    """原作者附的弱點清單（docs/EXPECTED_FINDINGS.md）：哪一天產生、哪些套件應該被找到。"""
    with open(f"{SRC}/docs/EXPECTED_FINDINGS.md", encoding="utf-8") as f:
        text = f.read()
    names, eco = set(), ""
    for line in text.splitlines():
        if line.startswith("## "):
            eco = {"npm": "npm", "pypi": "python"}.get(line[3:].strip().lower(), "")
        elif eco and (m := re.match(r"\|\s*`([^`]+)`", line)):
            names.add((eco, m[1].lower()))
    return re.search(r"Generated (\d{4}-\d\d-\d\d)", text)[1], names


def direct() -> set:
    """產品自己指定的套件；其餘是別的套件帶進來的。"""
    with open(f"{SRC}/package.json", encoding="utf-8") as f:
        out = {("npm", k.lower()) for k in json.load(f)["dependencies"]}
    with open(f"{SRC}/requirements.txt", encoding="utf-8") as f:
        return out | {("python", m[1].lower()) for line in f if (m := re.match(r"([A-Za-z0-9_.\-]+)==", line))}


def packages(matches: list[dict]) -> list[dict]:
    """同一個套件的弱點合在一起。同一個弱點會有 GHSA 與 CVE 兩個編號，以 CVE 為準，避免重複計算。"""
    mine, by = direct(), collections.defaultdict(dict)
    for m in matches:
        v, a = m["vulnerability"], m["artifact"]
        cve = next((r["id"] for r in m.get("relatedVulnerabilities") or [] if r["id"].startswith("CVE")), v["id"])
        fixes = [x for x in (v.get("fix") or {}).get("versions") or [] if ver(x) > ver(a["version"])]
        one = {"id": cve, "advisory": v["id"], "severity": v["severity"], "risk": float(v.get("risk") or 0), "kev": bool(v.get("knownExploited")),
               "fix": min(fixes, key=ver) if fixes else None}
        have = by[(a["type"], a["name"].lower(), a["version"])].get(cve)
        if have:        # 兩個來源說法不同時取較嚴重的；任一來源有修補版就算有
            one = {**one, "severity": max(one["severity"], have["severity"], key=LEVEL.index), "risk": max(one["risk"], have["risk"]),
                   "kev": one["kev"] or have["kev"], "fix": max(filter(None, (one["fix"], have["fix"])), key=ver, default=None)}
        by[(a["type"], a["name"].lower(), a["version"])][cve] = one
    out = []
    for (eco, name, version), vs in by.items():
        vs = sorted(vs.values(), key=lambda x: -x["risk"])
        fix = [x["fix"] for x in vs if x["fix"]]
        out.append({"eco": eco, "name": name, "version": version, "direct": (eco, name) in mine, "severity": max((x["severity"] for x in vs), key=LEVEL.index),
                    "risk": round(vs[0]["risk"], 1), "kev": any(x["kev"] for x in vs), "fix": max(fix, key=ver) if fix else None,
                    "unfixed": sum(not x["fix"] for x in vs), "vulns": [{k: x[k] for k in ("id", "advisory", "severity", "fix")} for x in vs]})
    return sorted(out, key=lambda p: (not p["kev"], -p["risk"]))


def published(ids: list[str]) -> dict[str, str]:
    """每個弱點公布的日期（查同一份離線資料庫）。"""
    if not ids:
        return {}
    d: dict[str, str] = {}
    for x in json.loads(tool(GRYPE, ["db", "search", "vuln", *ids, "--provider", "github", "-o", "json"], [f"{DB}:/db:ro"])):
        if x.get("published_date"):
            d[x.get("name") or x.get("id")] = x["published_date"][:10]
    return d


# 在入口網站容器裡執行：請 SOAR 在 IRIS 開單（只有 SOAR 有 IRIS 的金鑰）
TICKET = ('import json,os,sys,httpx;r=httpx.post("http://soar:8000/psirt",headers={"X-Soar-Token":os.environ["SOAR_ADMIN_TOKEN"]},json=json.load(sys.stdin),timeout=30);'
          'print(r.text if r.status_code==200 else json.dumps({"ok":False,"detail":f"SOAR 回 HTTP {r.status_code}"}))')


def ticket(rep: dict, new: list[dict]) -> tuple[bool, str]:
    top = [f"{i}. {p['name']} {p['version']}：{ZH.get(p['severity'], p['severity'])}，" + (f"升到 {p['fix']}" if p["fix"] else "沒有列出修補版")
           + ("，已有人實際利用" if p["kev"] else "") + ("" if p["direct"] else "，由別的套件帶進來") for i, p in enumerate(new[:15], 1)]
    body = {"title": f"[PSIRT] {rep['product']['name']}：{len({p['name'] for p in new})} 個套件有新的已知弱點", "severity": "critical" if any(p["kev"] for p in new) else "high",
            "ref": f"psirt:{rep['product']['name'].lower()}", "content": {"product": rep["product"], "db_built": rep["db_built"], "packages": [p["name"] for p in new]},
            "text": "\n".join([f"弱點資料庫：{rep['db_built'][:10]}", "只看套件版本，還沒有確認產品用不用得到有弱點的功能。", "", "建議的修補順序："] + top
                              + ([f"……另外 {len(new) - 15} 個，見 {rep['file']}"] if len(new) > 15 else []))}
    p = subprocess.run(["docker", "compose", "exec", "-T", "portal", "python", "-c", TICKET], input=json.dumps(body), capture_output=True, text=True, encoding="utf-8")
    try:
        r = json.loads(p.stdout)
    except ValueError:
        r = {"ok": False, "detail": "藍隊環境沒有啟動，或版本太舊"}
    return (True, f"已開告警單 #{r['id']}") if r.get("ok") else (False, f"沒有開成告警單（{r.get('detail')}），下次掃描會再試")


def main() -> None:
    commit, now = sys.argv[1], datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=8)))
    changed = subprocess.run(["git", "-C", SRC, "diff", "--name-only", "HEAD"], capture_output=True, text=True).stdout.split()
    folder = f"{OUT}/{now:%Y%m%d-%H%M%S}"
    os.makedirs(folder, exist_ok=True)
    sbom = tool(SYFT, ["dir:/src", "--source-name", "parcelly", "--source-version", commit[:7], "-o", "cyclonedx-json"], [f"{SRC}:/src:ro"])
    with open(f"{folder}/sbom.cdx.json", "w", encoding="utf-8") as f:
        f.write(sbom)
    raw = tool(GRYPE, ["sbom:/in/sbom.cdx.json", "-o", "json"], [f"{DB}:/db:ro", f"{folder}:/in:ro"])
    with open(f"{folder}/grype.json", "w", encoding="utf-8") as f:
        f.write(raw)
    g = json.loads(raw)
    pk = packages(g["matches"])
    found, (day, key) = {(p["eco"], p["name"]) for p in pk}, answer_key()
    extra = sorted(found - key)
    dates = published([v["advisory"] for p in pk if (p["eco"], p["name"]) in extra for v in p["vulns"] if v["advisory"].startswith("GHSA")])
    first = {n: min((dates[v["advisory"]] for p in pk if (p["eco"], p["name"]) == (e, n) for v in p["vulns"] if v["advisory"] in dates), default=None) for e, n in extra}
    try:
        with open(f"{OUT}/latest.json", encoding="utf-8") as f:
            old = json.load(f)
    except (OSError, ValueError):
        old = {}
    told, all_now = set(old.get("ticketed", [])), {f"{p['name']}|{v['id']}" for p in pk for v in p["vulns"]}
    new = [p for p in pk if any(f"{p['name']}|{v['id']}" not in told for v in p["vulns"])]
    gone = sorted({p["name"] for p in old.get("packages", [])} - {p["name"] for p in pk})
    libs = {(c.get("purl", "").split("/")[0], c["name"].lower()) for c in json.loads(sbom)["components"] if c["type"] == "library"}
    rep = {"product": {"name": "Parcelly", "source": "https://github.com/socfortress/appva-demo-app", "commit": commit, "changed": changed},
           "time": now.isoformat(timespec="seconds"), "db_built": g["descriptor"]["db"]["status"]["built"],
           "components": len(libs), "vulnerable": len(found), "vulns": sum(len(p["vulns"]) for p in pk), "key": None,
           "previous": old.get("time"), "new": [p["name"] for p in new], "gone": gone, "packages": pk, "file": os.path.relpath(f"{folder}/report.json")}
    if not changed:         # 改過套件就不能再和原本的答案比
        rep["key"] = {"date": day, "expected": len(key), "found": len(key & found), "missed": sorted(n for _, n in key - found),
                      "extra": [{"name": n, "published": first[n]} for _, n in extra]}
    print(f"\n用到 {rep['components']} 個套件，{len(found)} 個有已知弱點，弱點共 {rep['vulns']} 個（弱點資料庫 {rep['db_built'][:10]}）")
    if (k := rep["key"]):
        print(f"和標準答案比對（{day} 的清單）：應該找到 {k['expected']} 個套件，找到 {k['found']} 個" + (f"，漏掉 {'、'.join(k['missed'])}" if k["missed"] else ""))
        for x in k["extra"]:
            print(f"  清單上沒有：{x['name']}，弱點在 {x['published'] or '不明日期'} 公布")
    else:
        print(f"產品改過（{'、'.join(changed)}），不和標準答案比對")
    print("\n先修這 10 個：")
    for i, p in enumerate(pk[:10], 1):
        print(f"  {i:2}. {p['name']} {p['version']} → {p['fix'] or '沒有列出修補版'}｜{ZH.get(p['severity'], p['severity'])}｜{len(p['vulns'])} 個弱點" + ("｜已有人實際利用" if p["kev"] else "") + ("" if p["direct"] else "｜由別的套件帶進來"))
    ok, rep["ticket"] = ticket(rep, new) if new else (True, "沒有新的弱點，不用開單")
    rep["ticketed"] = sorted(told | all_now) if ok else sorted(told)
    if gone:
        print(f"\n和上次相比，不再有已知弱點的套件：{'、'.join(gone)}")
    print(f"\nIRIS：{rep['ticket']}\n完整結果：{rep['file']}")
    for path in (f"{folder}/report.json", f"{OUT}/latest.json"):
        with open(path, "w", encoding="utf-8") as f:
            json.dump(rep, f, ensure_ascii=False, indent=1)
    sys.exit(1 if k and k["missed"] else 0)


if __name__ == "__main__":
    main()
