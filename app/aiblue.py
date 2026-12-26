"""AI 藍隊的案件、判讀與「自動處置要自己掙來」的規則。在 SOAR 裡執行，AI 碰不到這裡的狀態。

  告警達到通知門檻，或人在入口網站指定 ──▶ 開一個案件（來源、時間範圍由這裡決定）
  AI 分析員經治理閘道查證 ──▶ 交判讀 ──▶ 依「處置等級」決定：不做／只記錄／等人核准／自動執行

設計參考 SOCFortress CoPilot 公開文件的 AI analyst 自動化分級（只取想法，沒有使用它的程式）：
  · 每種處置分四級；要升到自動，人的同意率（單邊 95% 信賴下界）要夠高
  · 被標記「不該執行」就立刻降級；換了模型、提示詞或調查步驟，紀錄重新累積
  · 要對誰動手由案件決定，不採用 AI 寫的內容：主機紀錄裡的文字可能是攻擊者寫的
"""
from __future__ import annotations

import datetime
import hashlib
import hmac
import ipaddress
import json
import math
import os
import threading
import time
import uuid

from fastapi import APIRouter, Body, Header
from fastapi.responses import JSONResponse

import iris
from common import log_event, read_events

TOKEN = os.getenv("SOAR_ADMIN_TOKEN", "")
STATE = os.getenv("AIBLUE_STATE_PATH", "/state/aiblue.json")
QUEUE = os.getenv("AIBLUE_QUEUE", "/jobs-blue")
PLAYBOOKS = os.getenv("PLAYBOOK_DIR", "/playbooks")
STREAM = "ai-blue"                  # 每一件事都寫進 logs/ai-blue.ndjson，統計由紀錄算出來，不另外存
AUDIT = ("case", "by", "ai_source", "ai_host", "ai_verdict", "compromised", "confidence", "ai_action", "state", "review", "level", "on", "model", "version", "seconds")
LEVELS = ("off", "shadow", "propose", "auto")
# 處置 → 升到自動需要的同意率下界。影響越大，要求越高
NEED = {"close_alert": 0.80, "block_source": 0.85, "isolate_host": 0.90}
WINDOW_S, EXPIRE_S, GAP_S, MAX_QUEUE = 90 * 86400, 24 * 3600, 600, 20
Z = 1.645                           # 單邊 95%

OUTSIDE = ipaddress.ip_network("10.77.0.0/24")
INSIDE = [ipaddress.ip_network(n) for n in ("10.77.21.0/24", "10.77.22.0/24", "10.77.23.0/24")]
_lock = threading.RLock()
_hooks: dict = {}                   # soar.py 填入 block／unblock：實際執行封鎖的函式

router = APIRouter()


def setup(block, unblock) -> None:
    _hooks.update(block=block, unblock=unblock)


# ---------- 狀態與紀錄 ----------
def _state() -> dict:
    try:
        with open(STATE, encoding="utf-8") as f:
            st = json.load(f)
    except (OSError, ValueError):
        st = {}
    lv = st.get("levels") if isinstance(st.get("levels"), dict) else {}
    return {"enabled": st.get("enabled") is True, "levels": {a: lv.get(a) if lv.get(a) in LEVELS else "propose" for a in NEED}}


def _save(st: dict) -> None:
    os.makedirs(os.path.dirname(STATE) or ".", exist_ok=True)
    with open(STATE + ".tmp", "w", encoding="utf-8") as f:
        json.dump(st, f)
    os.replace(STATE + ".tmp", STATE)


def _log(event: str, **kw) -> dict:
    e = log_event(STREAM, {"ai_event": event, **kw})
    # 給 Wazuh 稽核的是另一份，不含任何文字說明：AI 或攻擊者寫的句子會被 Wazuh 內建規則誤認成真的事件
    log_event(STREAM + "-audit", {"ai_event": event, **{k: kw[k] for k in AUDIT if kw.get(k) is not None}})
    return e


def _t(e: dict) -> float:
    try:
        return datetime.datetime.fromisoformat(str(e.get("@timestamp"))).timestamp()
    except ValueError:
        return 0.0


def _iso(t: float) -> str:
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).isoformat(timespec="seconds")


def version() -> str:
    """提示詞與調查步驟的版本。由 SOAR 自己算，不採信分析員說的；每次都重算，調查步驟改了馬上算新的一版。"""
    h = hashlib.sha256()
    here = os.path.dirname(os.path.abspath(__file__))
    files = [os.path.join(here, "blue.py")]
    if os.path.isdir(PLAYBOOKS):
        files += [os.path.join(PLAYBOOKS, n) for n in sorted(os.listdir(PLAYBOOKS)) if n.endswith(".md")]
    for p in files:
        try:
            with open(p, "rb") as f:
                h.update(f.read().replace(b"\r\n", b"\n"))
        except OSError:
            pass
    return h.hexdigest()[:8]


def cases() -> dict[str, dict]:
    """把紀錄整理成案件：代號 → {案件資料, verdict, state, reviews}。"""
    out: dict[str, dict] = {}
    for e in read_events(STREAM):
        k = e.get("case")
        if e.get("ai_event") == "case":
            out[k] = {"id": k, "opened": e["@timestamp"], "source": e.get("ai_source"), "host": e.get("ai_host"), "since": e.get("since"),
                      "until": e.get("until"), "why": e.get("why") or {}, "exam": e.get("exam") is True, "by": e.get("by"), "state": "queued"}
        elif k in out:
            c = out[k]
            if e.get("ai_event") == "verdict":
                c.update(verdict={**e, "evidence": json.loads(e.get("proof_json") or "[]")}, state=e.get("state"), decided_ts=_t(e))
                c["verdict"].pop("proof_json", None)
            elif e.get("ai_event") == "review":
                c.update(review=e, state=e.get("state"))
    now = time.time()
    for c in out.values():
        if c["state"] == "pending" and now - c["decided_ts"] > EXPIRE_S:
            c["state"] = "expired"          # 隔天才核准，情況多半已經不同
        elif c["state"] == "queued":        # 分析員做完了卻沒有交判讀，或超過 6 小時沒有動靜
            c.update(_unfinished(c, now))
    return out


def _unfinished(c: dict, now: float) -> dict:
    try:
        with open(f"{QUEUE}/done/{c['id']}.json", encoding="utf-8") as f:
            return {"state": "failed", "detail": str(json.load(f).get("error") or "沒有交出判讀")[:200]}
    except (OSError, ValueError, AttributeError):
        return {"state": "failed", "detail": "等太久沒有結果"} if now - _t({"@timestamp": c["opened"]}) > 6 * 3600 else {}


# ---------- 同意率 ----------
def lower(k: int, n: int) -> float:
    """Wilson 信賴區間的單邊 95% 下界。"""
    if not n:
        return 0.0
    p, d = k / n, 1 + Z * Z / n
    return max(0.0, (p + Z * Z / (2 * n)) / d - Z / d * math.sqrt(p * (1 - p) / n + Z * Z / (4 * n * n)))


def record(action: str, model: str, cs: dict[str, dict] | None = None) -> dict:
    """人對這種處置的同意紀錄：只算同一個模型、同一版提示詞、90 天內。人選「先不執行」不計分。"""
    k, n, ver = 0, 0, version()
    for c in (cases() if cs is None else cs).values():
        v, r = c.get("verdict") or {}, c.get("review") or {}
        if c["exam"] or v.get("ai_action") != action or v.get("model") != model or v.get("version") != ver or r.get("review") not in ("agree", "disagree"):
            continue
        if time.time() - _t(r) > WINDOW_S:
            continue
        n += 1
        k += r["review"] == "agree"
    lo = lower(k, n)
    more = next((m for m in range(0, 200) if lower(k + m, n + m) >= NEED[action]), None)      # 接下來要連續幾次同意才夠
    return {"agree": k, "total": n, "lower": round(lo, 3), "need": NEED[action], "ok": lo >= NEED[action], "more": more}


def usage(case: str) -> dict:
    """這個案件實際用的模型、呼叫次數與時間：看模型代理與閘道的紀錄，不採信分析員說的。"""
    every = read_events("llm-calls", case)
    calls = [e for e in every if e.get("llm_decision") == "allow"]
    tools: dict[str, int] = {}
    for e in read_events("toolproxy-decisions", case):
        tools[str(e.get("tool"))] = tools.get(str(e.get("tool")), 0) + 1
    # 模型一次能看的長度有上限，超過時模型服務會默默丟掉前面的內容。同一個案件裡字數變多、實際讀到的量卻沒有變多，就是發生了
    seen = [(int(e.get("prompt_chars") or 0), int(e.get("prompt_tokens") or 0)) for e in calls]
    cut = any(b[0] > a[0] + 2000 and 0 < b[1] <= a[1] for i, a in enumerate(seen) for b in seen[i + 1:])
    return {"model": str(calls[-1].get("model"))[:60] if calls else "unknown", "model_calls": len(calls), "tools": tools,
            "max_prompt_tokens": max((t for _, t in seen), default=0), "cut": cut,
            "out_tokens": sum(int(e.get("completion_tokens") or 0) for e in calls), "slowest_s": round(max((float(e.get("latency_ms") or 0) for e in every), default=0) / 1000),
            "too_long": sum(e.get("finish") == "length" for e in calls),
            "seconds": round(time.time() - _t(calls[0]) + float(calls[0].get("latency_ms") or 0) / 1000) if calls else 0}


def _last_model(cs: dict[str, dict]) -> str:
    v = [c["verdict"] for c in cs.values() if c.get("verdict")]
    return max(v, key=_t)["model"] if v else ""


# ---------- 開案 ----------
def action_for(source: str) -> str:
    """要動手的話是哪一種：公司外面的來源封鎖連線，公司裡面的主機隔離。由位址決定。"""
    return "block_source" if ipaddress.ip_address(source) in OUTSIDE else "isolate_host"


def open_case(source: str, since: float, until: float | None, why: dict, by: str, host: str | None = None, exam: bool = False) -> dict:
    ip = ipaddress.ip_address(source)
    if ip not in OUTSIDE and not any(ip in n for n in INSIDE):
        raise ValueError("來源不在靶場裡")
    if until is not None and until <= since:
        raise ValueError("結束時間要晚於開始時間")
    with _lock:
        active = [c for c in cases().values() if c["state"] == "queued"]
        if len(active) >= MAX_QUEUE:
            raise ValueError("等待判讀的案件太多，先等前面的做完")
        if not exam and any(c["source"] == source and c["host"] == host and not c["exam"] for c in active):
            raise ValueError("這個來源已經有案件在判讀")
        cid = uuid.uuid4().hex[:16]
        doc = {"case": cid, "ai_source": source, "ai_host": host, "since": _iso(since), "until": _iso(until) if until else None, "why": why, "by": by, "exam": exam}
        _log("case", **doc)
        os.makedirs(f"{QUEUE}/pending", exist_ok=True)
        tmp = f"{QUEUE}/pending/.{cid}.tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"id": cid, "type": "investigate", "source": source, "host": host, "since": doc["since"], "until": doc["until"], "why": why}, f, ensure_ascii=False)
        os.replace(tmp, f"{QUEUE}/pending/{cid}.json")
    return {"id": cid}


def on_decision(alert: dict, decision: dict) -> None:
    """SOAR 評分達到通知門檻時呼叫。同一個來源 10 分鐘內只開一次；出現新的規則才提早再開。"""
    src = str(decision.get("agent_id") or "")
    if decision.get("action") not in ("NOTIFY_SOC", "AUTO_BLOCK") or not src.startswith("range:") or not _state()["enabled"]:
        return
    src, rule, host = src[6:], str(decision.get("rule_id")), decision.get("from_host") if decision.get("host_only") else None
    with _lock:
        same = [c for c in cases().values() if c["source"] == src and c["host"] == host and not c["exam"]]
        if any(c["state"] == "queued" for c in same):
            return
        last = max(same, key=lambda c: c["opened"], default=None)
        if last and time.time() - _t({"@timestamp": last["opened"]}) < GAP_S and str((last["why"] or {}).get("rule")) == rule:
            return
        r = alert.get("rule") or {}
        try:
            open_case(src, time.time() - 3600, None, {"rule": rule, "level": r.get("level"), "text": str(r.get("description") or "")[:160], "score": decision.get("score")}, "soar", host)
        except ValueError as e:
            print(f"[soar] AI 藍隊沒有開案：{e}", flush=True)


# ---------- 收判讀，決定要不要動手 ----------
def _run(c: dict, action: str, by: str, auto: bool) -> tuple[bool, str]:
    if action == "close_alert":
        n = iris.close_alerts(f"range:{c['source']}", c["since"], f"AI 判讀為正常活動，{by} 決定關閉。")
        return n > 0, f"關閉 {n} 張告警單" if n else "沒有找到可以關閉的告警單"
    return _hooks["block"](c["source"], f"AI 藍隊案件 {c['id']}，{by} 決定", auto)


def level_now(action: str, model: str, cs: dict[str, dict]) -> str:
    """目前的等級。原本是自動，但換了模型或同意率掉下來，就先降回「等人核准」。"""
    st = _state()
    lv = st["levels"][action]
    if lv == "auto" and not record(action, model, cs)["ok"]:
        lv = st["levels"][action] = "propose"
        _save(st)
        _log("level", ai_action=action, level="propose", by="system", why="同意率不夠，或換了模型、提示詞、調查步驟")
    return lv


def take(cid: str, v: dict) -> dict:
    """閘道驗證過的判讀。回傳案件的新狀態。"""
    with _lock:
        cs = cases()
        c = cs.get(cid)
        if not c or c["state"] != "queued":
            raise ValueError("沒有這個案件，或已經交過判讀")
        use = usage(cid)
        model = use["model"]
        want = {"contain": action_for(c["source"]), "close": "close_alert"}.get(v.get("wants"))
        state, detail = "none", ""
        if c["exam"]:
            state = "exam"
        elif want:
            lv = level_now(want, model, cs)
            if lv == "auto" and want == "isolate_host" and ipaddress.ip_address(c["source"]) in INSIDE[2]:
                lv = "propose"              # 伺服器停機影響大，永遠要人決定
            state = {"off": "off", "shadow": "shadow", "propose": "pending"}.get(lv, "auto")
            if state == "auto":
                ok, detail = _run(c, want, "系統（自動）", True)
                state = "auto_done" if ok else "auto_failed"
        e = _log("verdict", case=cid, ai_source=c["source"], ai_verdict=v["verdict"], compromised=v["compromised"], confidence=v["confidence"], gap=v["gap"],
                 behaviors=v["behaviors"], summary=v["summary"], missing=v["missing"], proof_json=json.dumps(v["evidence"], ensure_ascii=False), ai_action=want, state=state, detail=detail,
                 version=version(), **use)
    if not c["exam"]:
        threading.Thread(target=iris.note_alerts, args=(f"range:{c['source']}", c["since"], _note(e, v["evidence"])), daemon=True).start()
    return {"state": state}


NAME = {"attack": "攻擊", "benign": "正常活動", "unsure": "無法判斷"}
ACT = {"close_alert": "關閉告警單", "block_source": "封鎖來源", "isolate_host": "隔離主機"}
DONE = {"pending": "等人在入口網站「AI 藍隊」核准", "shadow": "目前只記錄，不執行", "off": "這種處置目前關閉", "auto_done": "已自動執行", "auto_failed": "自動執行沒有成功"}


def _note(e: dict, evidence: list[dict]) -> str:
    lines = [f"AI 判讀：{NAME[e['ai_verdict']]}（{e['confidence']}%）", e["summary"], ""]
    lines += [f"證據 {x.get('time', '')} 規則 {x.get('rule', '-')} {x.get('text', '')}" for x in evidence[:8]]
    if e.get("ai_action"):
        lines += ["", f"建議：{ACT[e['ai_action']]}。{DONE.get(e['state'], e['state'])}。"]
    return "\n".join(lines)[:3500]


# ---------- 人的決定 ----------
def review(cid: str, what: str, by: str) -> dict:
    with _lock:
        c = cases().get(cid)
        if not c or not (c.get("verdict") or {}).get("ai_action"):
            raise ValueError("這個案件沒有要決定的處置")
        action, state, detail = c["verdict"]["ai_action"], c["state"], ""
        if state not in ("pending", "shadow", "auto_done"):
            raise ValueError("這個案件已經處理過，或已經過期")
        if state == "pending":
            if what == "agree":
                ok, detail = _run(c, action, by, False)
                new = "approved" if ok else "approve_failed"
            else:
                new = "rejected" if what == "disagree" else "skipped"
        elif state == "shadow":                       # 只記錄：人只評對錯，不執行
            if what == "skip":
                raise ValueError("「只記錄」的案件只能標示同意或不同意")
            new = "shadow_agree" if what == "agree" else "shadow_disagree"
        else:                                         # 已自動執行：標記不該執行，要還原並降級
            if what == "skip":
                raise ValueError("已經執行的處置只能標示同意或不該執行")
            new = "auto_ok" if what == "agree" else "auto_undone"
            if what == "disagree":
                detail = _hooks["unblock"](c["source"]) if action != "close_alert" else iris.reopen_alerts(f"range:{c['source']}", c["since"])
                st = _state()
                if st["levels"][action] == "auto":
                    st["levels"][action] = "propose"
                    _save(st)
                    _log("level", ai_action=action, level="propose", by="system", why=f"{by} 標記這次不該執行")
        _log("review", case=cid, review=what, by=by, ai_action=action, state=new, detail=detail)
    return {"state": new, "detail": detail}


def set_level(action: str, level: str, by: str) -> None:
    with _lock:
        if action not in NEED or level not in LEVELS:
            raise ValueError("不認得的處置或等級")
        cs = cases()
        if level == "auto":
            r = record(action, _last_model(cs), cs)
            if not r["ok"]:
                raise ValueError(f"還不能開自動：人的同意率下界是 {r['lower']:.0%}，要 {r['need']:.0%} 以上")
        st = _state()
        st["levels"][action] = level
        _save(st)
        _log("level", ai_action=action, level=level, by=by, why="人工設定")


# ---------- API（只有治理閘道與入口網站有 token）----------
def _deny(token: str):
    return None if TOKEN and hmac.compare_digest(token.encode(), TOKEN.encode()) else JSONResponse({"error": "unauthorized"}, 401)


def _try(fn, *a):
    try:
        r = fn(*a)
        return {"ok": True, **(r or {})}
    except (ValueError, KeyError, TypeError) as e:
        return JSONResponse({"error": str(e)[:200]}, 400)


@router.get("/ai")
def ai_get(x_soar_token: str = Header(default="")):
    if (r := _deny(x_soar_token)) is not None:
        return r
    cs, st = cases(), _state()
    model = _last_model(cs)
    rows = sorted(cs.values(), key=lambda c: c["opened"], reverse=True)
    return {"enabled": st["enabled"], "version": version(), "model": model, "queued": sum(c["state"] == "queued" for c in rows),
            "levels": [{"action": a, "level": st["levels"][a], **record(a, model, cs)} for a in NEED], "cases": rows[:30]}


@router.post("/ai")
def ai_set(body: dict = Body(default={}), x_soar_token: str = Header(default="")):
    if (r := _deny(x_soar_token)) is not None:
        return r
    by = str(body.get("by") or "operator")[:40]
    if isinstance(body.get("enabled"), bool):
        with _lock:
            st = _state()
            st["enabled"] = body["enabled"]
            _save(st)
            _log("switch", on=body["enabled"], by=by)
    if "action" in body:
        return _try(set_level, str(body.get("action")), str(body.get("level")), by)
    return {"ok": True}


@router.post("/ai/case")
def ai_case_open(body: dict = Body(default={}), x_soar_token: str = Header(default="")):
    if (r := _deny(x_soar_token)) is not None:
        return r
    f = lambda k: float(body[k]) if body.get(k) is not None else None  # noqa: E731
    w = body.get("why")
    w = {k: str(w[k])[:160] for k in ("rule", "level", "text", "score") if w.get(k) is not None} if isinstance(w, dict) else {"text": str(w or "")[:160]}
    return _try(lambda: open_case(str(body.get("source")), f("since"), f("until"), w,
                                  str(body.get("by") or "operator")[:40], None, body.get("exam") is True))


@router.get("/ai/case/{cid}")
def ai_case(cid: str, x_soar_token: str = Header(default="")):
    if (r := _deny(x_soar_token)) is not None:
        return r
    c = cases().get(cid)
    if c and c["state"] == "failed":        # 沒有交出判讀的案件，附上問了幾次、最久一次多久，才看得出卡在哪裡
        c["usage"] = usage(cid)
    return c if c else JSONResponse({"error": "沒有這個案件"}, 404)


@router.post("/ai/verdict/{cid}")
def ai_verdict(cid: str, body: dict = Body(default={}), x_soar_token: str = Header(default="")):
    if (r := _deny(x_soar_token)) is not None:
        return r
    return _try(take, cid, body)


@router.post("/ai/review/{cid}")
def ai_review(cid: str, body: dict = Body(default={}), x_soar_token: str = Header(default="")):
    if (r := _deny(x_soar_token)) is not None:
        return r
    if body.get("review") not in ("agree", "disagree", "skip"):
        return JSONResponse({"error": "review 必須是 agree、disagree 或 skip"}, 400)
    return _try(review, cid, body["review"], str(body.get("by") or "operator")[:40])
