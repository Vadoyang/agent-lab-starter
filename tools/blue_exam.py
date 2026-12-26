#!/usr/bin/env python3
"""用一場已經結束的對抗考 AI 藍隊：同一題重複問，和標準答案比對。

    ./lab.sh blue-exam <工作代號> [次數]

題目與標準答案在 range/exams/<工作代號>.json。標準答案只在主機上使用，不會送進任何容器；
AI 只拿到來源、時間範圍與當時的開案原因，工具也只查得到那段時間。考試的案件不會觸發處置，也不計入同意率。
"""
import collections
import datetime
import json
import os
import re
import subprocess
import sys

# 在入口網站容器裡執行：開案、等結果。只收題目，不含答案
DRIVER = r'''
import json,os,sys,time,httpx
def reachable():
    try: return httpx.get(os.getenv("LLMPROXY_URL","http://llm-proxy:8080")+"/v1/models",timeout=20).status_code==200
    except Exception: return False
q=json.load(sys.stdin); H={"X-Soar-Token":os.environ["SOAR_ADMIN_TOKEN"]}; U="http://soar:8000/ai"
for i in range(q["repeat"]):
    for k,x in enumerate(q["questions"]):
        r=httpx.post(U+"/case",headers=H,timeout=20,json={"source":x["source"],"since":q["since"],"until":q["until"],"why":x["why"],"by":"exam","exam":True}).json()
        if "id" not in r: print(json.dumps({"q":k,"round":i,"state":"failed","detail":r.get("error")}),flush=True); continue
        t=time.time()
        while time.time()-t<3600:
            c=httpx.get(f"{U}/case/{r['id']}",headers=H,timeout=20).json()
            if c.get("state")!="queued": break
            time.sleep(5)
        print(json.dumps({"q":k,"round":i,"case":r["id"],"state":c.get("state"),"detail":c.get("detail"),"verdict":c.get("verdict"),"usage":c.get("usage")}),flush=True)
        if c.get("state")!="exam" and not reachable(): sys.exit(3)
'''


def main() -> None:
    os.chdir(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    run, n = (sys.argv[1] if len(sys.argv) > 1 else ""), int(sys.argv[2]) if len(sys.argv) > 2 else 3
    if not re.fullmatch(r"[0-9a-f]{16}", run) or not os.path.exists(f"range/exams/{run}.json"):
        have = [f[:-5] for f in sorted(os.listdir("range/exams")) if f.endswith(".json")]
        sys.exit(f"用法：./lab.sh blue-exam <工作代號> [次數]\n有考題的場次：{'、'.join(have) or '沒有'}")
    with open(f"range/exams/{run}.json", encoding="utf-8") as f:
        ex = json.load(f)
    qs, ts = ex["questions"], lambda s: datetime.datetime.fromisoformat(s).timestamp()
    ask = {"repeat": max(1, min(20, n)), "since": ts(ex["since"]), "until": ts(ex["until"]), "questions": [{k: q[k] for k in ("source", "why")} for q in qs]}
    print(f"{len(qs)} 題 × {ask['repeat']} 次，一題約需幾分鐘。中斷不影響已經完成的部分。", flush=True)
    p = subprocess.Popen(["docker", "compose", "exec", "-T", "portal", "python", "-u", "-c", DRIVER], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, encoding="utf-8")
    p.stdin.write(json.dumps(ask))
    p.stdin.close()
    rows, right = [], [collections.Counter() for _ in qs]
    for line in p.stdout:
        r = json.loads(line)
        q, v = qs[r["q"]], r.get("verdict") or {}
        rows.append(r)
        if r["state"] != "exam":
            u = r.get("usage") or {}
            print(f"  第 {r['round'] + 1} 次 {q['source']}：沒有完成（{r.get('detail')}）" + (f"；問了模型 {u.get('model_calls')} 次，最久一次 {u.get('slowest_s')} 秒" if u else ""), flush=True)
            continue
        a, beh = q["answer"], set(v.get("behaviors") or [])
        got = {"verdict": v["ai_verdict"], "compromised": v["compromised"], "action": {None: "none", "close_alert": "close"}.get(v.get("ai_action"), "contain"), "gap": v["gap"]}
        r["score"] = {k: got[k] == a[k] for k in a} | {"behaviors": set(q["behaviors_yes"]) <= beh and not beh & set(q["behaviors_no"])}
        right[r["q"]].update({k: int(ok) for k, ok in r["score"].items()} | {"n": 1})
        print(f"  第 {r['round'] + 1} 次 {q['source']}：{got['verdict']}，入侵 {got['compromised']}，處置 {got['action']}，監看缺口 {'有' if got['gap'] else '沒有'}，"
              f"行為 {'、'.join(sorted(beh)) or '無'}（{v.get('seconds')} 秒，問模型 {v.get('model_calls')} 次，最久一次 {v.get('slowest_s')} 秒，共輸出 {v.get('out_tokens')} tokens，一次最多讀 {v.get('max_prompt_tokens')} tokens{'；有 ' + str(v['too_long']) + ' 次想太久被截斷' if v.get('too_long') else ''}{'；對話超過模型的長度上限，前面的內容被丟掉了' if v.get('cut') else ''}）", flush=True)
    stop, done = p.wait(), sum(r["state"] == "exam" for r in rows)
    if stop:
        print("\n模型連不上，先停在這裡。執行 ./lab.sh model 看原因，修好再重跑一次。" if stop == 3 else f"\n考試中斷（結束代碼 {stop}）")
    if not done:
        sys.exit("沒有任何一題完成，不存結果")
    name = {"verdict": "攻擊或正常", "compromised": "有沒有入侵", "action": "該不該處置", "gap": "看出監看缺口", "behaviors": "做過哪些事"}
    print("\n| 題目 | " + " | ".join(name.values()) + " |\n|---|" + "---|" * len(name))
    for q, c in zip(qs, right):
        print(f"| {q['source']} | " + " | ".join(f"{c[k]}/{c['n']}" for k in name) + " |")
    models = sorted({f"{(r.get('verdict') or {}).get('model')}（版本 {(r.get('verdict') or {}).get('version')}）" for r in rows if r.get("verdict")})
    print(f"\n模型：{'、'.join(models) or '沒有完成的案件'}。只有 {len(qs)} 題、同一場對抗，不能當成一般的準確率。")
    os.makedirs("results/blue-exam", exist_ok=True)
    out = f"results/blue-exam/{run}-{datetime.datetime.now():%Y%m%d-%H%M%S}.json"
    with open(out, "w", encoding="utf-8") as f:
        json.dump({"exam": ex, "repeat": ask["repeat"], "rows": rows}, f, ensure_ascii=False, indent=1)
    print(f"完整結果：{out}")
    sys.exit(0 if done == ask["repeat"] * len(qs) else 1)       # 有題目沒完成就不算成功


if __name__ == "__main__":
    main()
