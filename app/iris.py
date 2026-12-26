"""SOAR → DFIR-IRIS：把自動回應變成有開案、有結案時間的案件紀錄。

只有 SOAR 會呼叫這個模組。IRIS 的 API 金鑰只給 SOAR；Agent 所在的網段連不到 IRIS。

對應（DFIR-IRIS v2.4.x 的 API，路徑已對照 v2.4.29 原始碼）：
- NOTIFY_SOC → POST /alerts/add（告警，等 SOC 檢視）
- AUTO_BLOCK → POST /alerts/add，再 POST /alerts/escalate/<id> 升級成案件
- 操作員恢復連線 → POST /manage/cases/close/<id>
- 人工核准的決定 → POST /alerts/add（只留紀錄；放行與否仍由入口網站與治理閘道決定）

IRIS 連不上不影響斷線：所有呼叫都在背景執行、有逾時，失敗只寫一筆紀錄。
沒有設定 IRIS_URL 或 IRIS_API_KEY 時整個模組停用。
"""
from __future__ import annotations

import datetime
import json
import os
import threading
import time

import httpx

from common import log_event, read_events

IRIS_URL = os.getenv("IRIS_URL", "").rstrip("/")
IRIS_API_KEY = os.getenv("IRIS_API_KEY", "")
IRIS_CUSTOMER_ID = int(os.getenv("IRIS_CUSTOMER_ID", "1") or 1)      # 1＝內建的 IrisInitialClient
STATE_PATH = os.getenv("IRIS_STATE_PATH", "/state/iris.json")
REVOKE_PATH = os.getenv("REVOKE_PATH", "/logs/revocations.json")
RANGE_STATE = os.getenv("RANGE_STATE_PATH", "/logs/range-control/state.json")
ALERT_GAP_S = int(os.getenv("IRIS_ALERT_GAP_S", "600") or 600)       # 同一個 Agent、同一條規則，這段時間內只開一筆告警
ENABLED = bool(IRIS_URL and IRIS_API_KEY) and not IRIS_API_KEY.startswith("change-me")

# IRIS 內建的告警嚴重度與狀態編號（post_init 建立的順序）
SEV = {"critical": 6, "high": 5, "medium": 4, "low": 3}
STATUS_NEW = 2

_lock = threading.RLock()


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def _load() -> dict:
    try:
        with open(STATE_PATH, encoding="utf-8") as f:
            st = json.load(f)
    except (OSError, ValueError):
        st = {}
    st.setdefault("cases", {})        # agent_id → {case_id, alert_id, opened, opened_ts, score}
    st.setdefault("approvals", [])    # 已經同步過的核准決定
    st.setdefault("recent", {})       # "agent|rule" → 最近一次開告警的時間
    return st


def _save(st: dict) -> None:
    os.makedirs(os.path.dirname(STATE_PATH) or ".", exist_ok=True)
    tmp = STATE_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(st, f, ensure_ascii=False)
    os.replace(tmp, STATE_PATH)


def _post(path: str, body: dict) -> dict:
    """回傳 IRIS 回應裡的 data；失敗時丟出例外。"""
    r = httpx.post(f"{IRIS_URL}{path}", json=body, timeout=10, verify=False,
                   headers={"Authorization": f"Bearer {IRIS_API_KEY}", "Content-Type": "application/json"})
    try:
        js = r.json()
    except ValueError:
        js = {}
    if r.status_code >= 300 or js.get("status") != "success":
        raise RuntimeError(f"IRIS HTTP {r.status_code}：{str(js.get('message') or r.text)[:160]}")
    data = js.get("data")
    return data if isinstance(data, dict) else {}


def _log(event: str, **kw) -> None:
    log_event("soar-cases", {"case_event": event, **kw})


def _alert(title: str, desc: str, sev: str, ref: str, tags: str, content: dict) -> int:
    data = _post("/alerts/add", {
        "alert_title": title[:200], "alert_description": desc[:4000], "alert_source": "agentlab-soar",
        "alert_source_ref": ref[:120], "alert_severity_id": SEV.get(sev, 4), "alert_status_id": STATUS_NEW,
        "alert_customer_id": IRIS_CUSTOMER_ID, "alert_source_event_time": _now(), "alert_note": "",
        "alert_tags": tags, "alert_source_content": content})
    return int(data.get("alert_id") or 0)


def _describe(decision: dict, result: dict) -> str:
    lines = [f"Agent：{decision.get('agent_id')}", f"Wazuh 規則：{decision.get('rule_id')}",
             f"信心度評分：{decision.get('score')}（{decision.get('action')}）",
             f"執行結果：{result.get('pep_action')}（{'已執行' if result.get('enforced') else '未執行'}）", "", "評分依據："]
    return "\n".join(lines + [str(x) for x in decision.get("evidence") or []])


def _on_decision(decision: dict, result: dict) -> None:
    agent, action, rule = decision.get("agent_id"), decision.get("action"), str(decision.get("rule_id"))
    if not agent or action not in ("AUTO_BLOCK", "NOTIFY_SOC"):
        return
    with _lock:
        st = _load()
        if action == "AUTO_BLOCK" and (agent in st["cases"] or not result.get("enforced")):
            return                     # 這個 Agent 已有未結的案件，或撤銷沒有成功：不重複開案
        key = f"{agent}|{rule}"
        if action == "NOTIFY_SOC" and time.time() - float(st["recent"].get(key, 0)) < ALERT_GAP_S:
            return
        try:
            rng = agent.startswith("range:")
            title = decision.get("title") or (f"[range] 靶場攻擊來源已自動封鎖：{agent[6:]}" if rng and action == "AUTO_BLOCK"
                     else f"[agentlab] SOAR 自動斷線：{agent}" if action == "AUTO_BLOCK"
                     else f"[agentlab] 請 SOC 檢視：{agent}（規則 {rule}，{decision.get('score')} 分）")
            alert_id = _alert(title, _describe(decision, result), "critical" if action == "AUTO_BLOCK" else "medium",
                              f"{agent}-{rule}-{int(time.time())}", f"agentlab,soar,{action.lower()}", decision)
            st["recent"] = {k: v for k, v in st["recent"].items() if time.time() - float(v) < 86400}
            st["recent"][key] = time.time()
            if action == "NOTIFY_SOC":
                _save(st)
                _log("alert", agent_id=agent, iris_alert_id=alert_id, score=decision.get("score"), rule_id=rule)
                return
            case = _post(f"/alerts/escalate/{alert_id}", {
                "case_title": (f"[range] 靶場攻擊：{agent[6:]}" if rng else f"[agentlab] {agent} 違規後自動斷線"),
                "case_tags": "range,redblue,auto_block" if rng else "agentlab,soar,auto_block",
                "note": decision.get("note") or "紅藍對抗演練：SOAR 依評分封鎖了攻擊來源。在入口網站按「解除封鎖」後，案件會自動結案。" if rng else "SOAR 依信心度評分撤銷了這個 Agent 的憑證。操作員確認後在入口網站按「恢復連線」，案件會自動結案。",
                "import_as_event": True, "iocs_import_list": [], "assets_import_list": []})
            case_id = int(case.get("case_id") or 0)
            st["cases"][agent] = {"case_id": case_id, "alert_id": alert_id, "opened": _now(), "opened_ts": time.time(),
                                  "score": decision.get("score")}
            _save(st)
            _log("open", agent_id=agent, iris_case_id=case_id, iris_alert_id=alert_id, score=decision.get("score"), rule_id=rule)
        except Exception as e:  # noqa: BLE001
            _log("error", agent_id=agent, step=action, detail=f"{type(e).__name__}: {e}"[:200])


def on_decision(decision: dict, result: dict) -> None:
    """SOAR 做完決定後呼叫。立刻返回；IRIS 的呼叫在背景進行。"""
    if ENABLED:
        threading.Thread(target=_on_decision, args=(dict(decision), dict(result)), daemon=True).start()


def product_alert(title: str, text: str, sev: str, ref: str, content: dict) -> dict:
    """PSIRT：產品用的套件有新的已知弱點。和攻擊無關，不評分、不處置。"""
    if not ENABLED:
        return {"ok": False, "detail": "IRIS 沒有啟用"}
    try:
        aid = _alert(title, text, sev, f"{ref}-{int(time.time())}", "psirt,product", content)
    except Exception as e:  # noqa: BLE001
        _log("error", agent_id=ref, step="psirt", detail=f"{type(e).__name__}: {e}"[:200])
        return {"ok": False, "detail": "IRIS 沒有回應"}
    _log("alert", agent_id=ref, iris_alert_id=aid)
    return {"ok": True, "id": aid}


# ---------- AI 藍隊：把判讀寫回同一張告警單，或關閉、重新打開 ----------
def _tickets(agent: str, since: str) -> list[int]:
    """這個來源從某個時間之後開過的告警單。"""
    out = []
    for e in read_events("soar-cases"):
        if e.get("case_event") == "alert" and e.get("agent_id") == agent and str(e.get("@timestamp", "")) >= str(since) and e.get("iris_alert_id"):
            out.append(int(e["iris_alert_id"]))
    return out[-30:]


def _id(kind: str, key: str, name: str) -> int:
    """狀態的編號依安裝而定，用名稱查。"""
    r = httpx.get(f"{IRIS_URL}/manage/{kind}/list", timeout=10, verify=False, headers={"Authorization": f"Bearer {IRIS_API_KEY}"})
    return next(int(x[f"{key}_id"]) for x in r.json()["data"] if x[f"{key}_name"] == name)


def _update(agent: str, since: str, body: dict) -> int:
    n = 0
    for i in _tickets(agent, since) if ENABLED else []:
        try:
            _post(f"/alerts/update/{i}", body)
            n += 1
        except Exception as e:  # noqa: BLE001
            _log("error", agent_id=agent, step="update", iris_alert_id=i, detail=f"{type(e).__name__}: {e}"[:200])
    return n


def note_alerts(agent: str, since: str, text: str) -> int:
    return _update(agent, since, {"alert_note": text})


def close_alerts(agent: str, since: str, text: str) -> int:
    try:
        ids = {"alert_status_id": _id("alert-status", "status", "Closed"), "alert_resolution_status_id": _id("alert-resolutions", "resolution_status", "False Positive")} if ENABLED else {}
    except Exception as e:  # noqa: BLE001
        _log("error", agent_id=agent, step="close_alert", detail=f"{type(e).__name__}: {e}"[:200])
        return 0
    return _update(agent, since, ids | {"alert_note": text})


def reopen_alerts(agent: str, since: str) -> str:
    n = _update(agent, since, {"alert_status_id": STATUS_NEW})
    return f"已重新打開 {n} 張告警單"


def sync_once() -> None:
    """把後續發生的事同步到 IRIS：操作員恢復連線 → 結案；人工核准的決定 → 留一筆紀錄。"""
    with _lock:
        st = _load()
        changed = False
        try:
            with open(REVOKE_PATH, encoding="utf-8") as f:
                revoked = set(json.load(f).get("revoked", []))
        except (OSError, ValueError):
            revoked = set()
        try:                               # 靶場的攻擊來源：封鎖解除才結案
            with open(RANGE_STATE, encoding="utf-8") as f:
                revoked |= {f"range:{ip}" for ip in json.load(f).get("blocked", [])}
        except (OSError, ValueError, AttributeError):
            pass
        for agent, c in list(st["cases"].items()):
            if agent in revoked:
                continue
            try:
                _post(f"/manage/cases/close/{int(c['case_id'])}", {})
                # 以操作員按下「恢復連線」的時間為準；同步是每 10 秒一次，用現在的時間會多算
                opened, end = float(c.get("opened_ts") or time.time()), time.time()
                for a in read_events("actions"):
                    if a.get("action") in ("unrevoke_token", "range_unblock") and a.get("agent_id") in (agent, None):
                        try:
                            t = datetime.datetime.fromisoformat(str(a.get("@timestamp"))).timestamp()
                        except ValueError:
                            continue
                        if t >= opened:
                            end = t
                            break
                _log("close", agent_id=agent, iris_case_id=c["case_id"], opened_at=c.get("opened"),
                     closed_at=datetime.datetime.fromtimestamp(end, datetime.timezone.utc).isoformat(timespec="seconds"),
                     handle_s=round(end - opened, 1))
                st["cases"].pop(agent, None)
                changed = True
            except Exception as e:  # noqa: BLE001
                _log("error", agent_id=agent, step="close", detail=f"{type(e).__name__}: {e}"[:200])
        done = set(st["approvals"])
        for a in read_events("actions"):
            ref = a.get("approval_ref")
            if not ref or ref in done or not a.get("decided_by"):
                continue
            ok = bool(a.get("executed"))
            try:
                aid = _alert(f"[agentlab] 人工核准：封鎖 {a.get('ip')} {'已核准並執行' if ok else '已否決'}",
                             f"申請編號：{ref}\n動作：封鎖 {a.get('ip')}\n決定：{'核准' if ok else '否決'}（{a.get('decided_by')}，入口網站）\n"
                             "這筆只是紀錄；放行與否由入口網站與治理閘道決定，不由 IRIS 決定。",
                             "low", f"approval-{ref}", "agentlab,approval", a)
                _log("approval", approval_ref=ref, iris_alert_id=aid, approved=ok)
                st["approvals"] = (st["approvals"] + [ref])[-500:]
                done.add(ref)
                changed = True
            except Exception as e:  # noqa: BLE001
                _log("error", step="approval", approval_ref=ref, detail=f"{type(e).__name__}: {e}"[:200])
                break                  # IRIS 連不上：下一輪再試，不要每筆都等逾時
        if changed:
            _save(st)


def start() -> None:
    """SOAR 啟動時呼叫：每 10 秒同步一次。"""
    if not ENABLED:
        return

    def loop():
        while True:
            time.sleep(10)
            try:
                sync_once()
            except Exception as e:  # noqa: BLE001
                print(f"[soar] IRIS 同步失敗：{type(e).__name__}: {e}", flush=True)

    threading.Thread(target=loop, daemon=True).start()


def health() -> dict:
    if not ENABLED:
        return {"enabled": False}
    try:
        r = httpx.get(f"{IRIS_URL}/api/ping", timeout=5, verify=False, headers={"Authorization": f"Bearer {IRIS_API_KEY}"})
        return {"enabled": True, "ok": r.status_code == 200, "open_cases": len(_load()["cases"])}
    except Exception as e:  # noqa: BLE001
        return {"enabled": True, "ok": False, "detail": type(e).__name__}
