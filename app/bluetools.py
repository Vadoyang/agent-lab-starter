"""AI 藍隊分析員的工具，在治理閘道裡執行。

分析員碰不到 Wazuh，只能經閘道查「這個案件的時間範圍、靶場的主機」。範圍由 SOAR 開案時決定，分析員改不了。
查到的每一筆都給一個短編號（E1、E2…）。交判讀時引用的編號，必須是這個案件真的查到過的，否則退回。
分析員只決定「要不要動手」，對誰動手由案件決定：主機紀錄裡的文字可能是攻擊者寫的，不能拿來選目標。
主機的程序、連接埠與套件清單，經 wazuh-mcp-server（SOCFortress，AGPL-3.0，未修改）用唯讀帳號查詢。
"""
from __future__ import annotations

import collections
import datetime
import ipaddress
import json
import os
import re
import threading

import httpx

from common import indexer_request

SOAR_URL = os.getenv("SOAR_URL", "http://soar:8000").rstrip("/")
SOAR_ADMIN_TOKEN = os.getenv("SOAR_ADMIN_TOKEN", "")
MCP_URL = os.getenv("WAZUH_MCP_URL", "http://wazuh-mcp:8000/mcp")
MCP_TOKEN = os.getenv("WAZUH_MCP_TOKEN", "")
PLAYBOOKS = os.getenv("PLAYBOOK_DIR", "/playbooks")
TPE = datetime.timezone(datetime.timedelta(hours=8))
OUTSIDE = ipaddress.ip_network("10.77.0.0/24")

# 給分析員看的主機名稱 → 查詢條件
HOSTS = {h: {"term": {"agent.name": h}} for h in ("corp-fw", "corp-web", "corp-ws1", "corp-ws2", "corp-files", "corp-dc")}
HOSTS["shop"] = {"term": {"agent.name": "range-shop"}}
HOSTS["weak-web"] = {"term": {"data.range_target": "web"}}
SCOPE = {"bool": {"should": [{"prefix": {"agent.name": "corp-"}}, {"term": {"agent.name": "range-shop"}}, {"exists": {"field": "data.range_target"}}], "minimum_should_match": 1}}
SRC_FIELDS = ("data.src_ip", "data.srcip", "data.win.eventdata.ipAddress")
FIELDS = ["timestamp", "agent.name", "rule.id", "rule.level", "rule.description", "rule.groups", "data", "full_log", "syscheck.path", "syscheck.event"]
WIN = ("eventID", "targetUserName", "subjectUserName", "serviceName", "ticketEncryptionType", "preAuthType", "status", "logonType", "ipAddress", "newProcessName", "image", "commandLine",
       "parentImage", "sourceImage", "targetImage", "grantedAccess", "targetFilename", "objectName", "properties")

VERDICTS, YESNO, WANTS = ("attack", "benign", "unsure"), ("yes", "no", "unknown"), ("contain", "close", "none")
BEHAVIORS = ("port_scan", "web_guess", "password_guess", "login", "file_access", "mass_file_access", "kerberos_ticket", "credential_dump", "process_injection", "lateral_movement", "other")

_lock = threading.Lock()
_seen: collections.OrderedDict[str, dict] = collections.OrderedDict()      # 案件 → 給過分析員的證據


# ---------- 共用 ----------
def _soar(method: str, path: str, body: dict | None = None) -> httpx.Response:
    return httpx.request(method, f"{SOAR_URL}{path}", json=body, timeout=15, headers={"X-Soar-Token": SOAR_ADMIN_TOKEN})


def _case(trace: str) -> dict | None:
    if not re.fullmatch(r"[0-9a-f]{16}", trace):
        return None
    r = _soar("GET", f"/ai/case/{trace}")
    c = r.json() if r.status_code == 200 else None
    return c if c and c.get("state") == "queued" else None


def _give(trace: str, item: dict) -> str:
    """記下這筆證據並給編號；同一筆再查到，編號不變。"""
    with _lock:
        s = _seen.setdefault(trace, {"keys": {}, "items": {}})
        _seen.move_to_end(trace)
        while len(_seen) > 60:
            _seen.popitem(last=False)
        k = item.pop("key")
        if k not in s["keys"]:
            s["keys"][k] = f"E{len(s['keys']) + 1}"
            s["items"][s["keys"][k]] = item
        return s["keys"][k]


def _clean(s) -> str:
    """防火牆把外部來源 10.77.0.x 換成 10.77.16.x，換算回來；IPv4 寫成 ::ffff: 的也還原。"""
    return re.sub(r"\b10\.77\.16\.(?!2\b)(\d{1,3})\b", r"10.77.0.\1", str(s).replace("::ffff:", ""))


def _local(ts: str) -> str:
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z"):
        try:
            return datetime.datetime.strptime(str(ts), fmt).astimezone(TPE).strftime("%m-%d %H:%M:%S")
        except ValueError:
            pass
    return str(ts)[:19]


def _log(src: dict, ev: dict) -> str:
    """原始紀錄。去掉裡面的 UTC 時間，避免和換算成台北時間的 time 混淆。"""
    if ev.get("eventID"):
        return "，".join(f"{k}={ev[k]}" for k in WIN if ev.get(k))
    s = str(src.get("full_log") or (src.get("syscheck") or {}).get("path") or "")
    if s.startswith("{"):
        try:
            return "，".join(f"{k}={v}" for k, v in json.loads(s).items() if k != "@timestamp" and v not in ("", None))
        except ValueError:
            pass
    return re.sub(r"^\d{4}-\d\d-\d\dT\S+ \S+ ", "", s)


def _host(src: dict) -> str:
    n = (src.get("agent") or {}).get("name") or ""
    return "shop" if n == "range-shop" else n if n.startswith("corp-") else "weak-web"


def _source(d: dict) -> str:
    return _clean(d.get("src_ip") or d.get("srcip") or ((d.get("win") or {}).get("eventdata") or {}).get("ipAddress") or "")


def _row(src: dict) -> dict:
    d, r = src.get("data") or {}, src.get("rule") or {}
    w = d.get("win") or {}
    ev = {**(w.get("eventdata") or {}), "eventID": (w.get("system") or {}).get("eventID")}
    out = {"time": _local(src.get("timestamp", "")), "host": _host(src), "rule": str(r.get("id")), "level": r.get("level"), "what": _clean(r.get("description"))[:120],
           "source": _source(d), "user": str(d.get("dstuser") or d.get("srcuser") or d.get("file_user") or ev.get("targetUserName") or "")[:60], "log": _clean(_log(src, ev))[:260]}
    return {k: v for k, v in out.items() if v not in ("", None)}


def _evidence(trace: str, hit: dict) -> str:
    row = _row(hit["_source"])
    return _give(trace, {"key": hit["_id"], "id": hit["_id"], "time": row["time"], "rule": row["rule"], "level": row.get("level"), "host": row["host"], "text": row["what"]})


def _filters(args: dict, c: dict) -> tuple[list, str | None]:
    """把分析員給的條件變成查詢；一定加上案件的時間範圍與靶場範圍。"""
    span = {"gte": c["since"]} | ({"lte": c["until"]} if c.get("until") else {})
    f = [{"range": {"timestamp": span}}, SCOPE]
    src, host = str(args.get("source") or "").strip(), str(args.get("host") or "").strip().lower()
    if src:
        try:
            ip = ipaddress.ip_address(src)
        except ValueError:
            return [], f"source 要填 IP，收到的是 {src[:40]}"
        names = {str(ip)} | ({f"10.77.16.{str(ip).rsplit('.', 1)[1]}"} if ip in OUTSIDE else set())
        names |= {f"::ffff:{n}" for n in names}
        f.append({"bool": {"should": [{"terms": {k: sorted(names)}} for k in SRC_FIELDS], "minimum_should_match": 1}})
    if host:
        if host not in HOSTS:
            return [], f"沒有這台主機：{host[:40]}。可用：{'、'.join(HOSTS)}"
        f.append(HOSTS[host])
    if str(args.get("rule_id") or "").strip():
        f.append({"terms": {"rule.id": re.findall(r"\d+", str(args["rule_id"]))[:10] or ["-"]}})
    if str(args.get("min_level") or "").strip():
        f.append({"range": {"rule.level": {"gte": int(float(args["min_level"]))}}})
    if str(args.get("text") or "").strip():
        t = str(args["text"]).strip()[:80]
        wild = "*" + re.sub(r"([*?\\])", r"\\\1", t) + "*"
        f.append({"bool": {"minimum_should_match": 1, "should": [{"match_phrase": {"full_log": t}}] + [
            {"wildcard": {k: {"value": wild, "case_insensitive": True}}} for k in ("data.win.system.message", "rule.description", "syscheck.path", "data.url_path")]}})
    return f, None


def _search(body: dict) -> dict:
    r = indexer_request("POST", "/wazuh-alerts-*/_search", json={"track_total_hits": True, **body})
    if r.status_code >= 300:
        raise RuntimeError(f"告警資料庫回 HTTP {r.status_code}")
    return r.json()


# ---------- 工具 ----------
def h_alert_summary(args: dict, rules: dict, trace: str, agent: dict | None = None):
    """這個範圍內有哪些告警：依規則合併，等級高的排前面。"""
    if not (c := _case(trace)):
        return "deny", "沒有對應的案件，或案件已經結束", None
    f, bad = _filters(args, c)
    if bad:
        return "allow", "參數有誤", {"error": bad}
    top = int(rules.get("max_rows", 25))
    d = _search({"size": 0, "query": {"bool": {"filter": f}}, "aggs": {
        "n": {"cardinality": {"field": "rule.id"}},
        "r": {"terms": {"field": "rule.id", "size": top, "order": [{"lv": "desc"}, {"_count": "desc"}]}, "aggs": {
            "lv": {"max": {"field": "rule.level"}}, "a": {"min": {"field": "timestamp"}}, "b": {"max": {"field": "timestamp"}},
            "one": {"top_hits": {"size": 1, "sort": [{"timestamp": "asc"}], "_source": FIELDS}},
            **{f"s{i}": {"terms": {"field": k, "size": 4}} for i, k in enumerate(SRC_FIELDS)}, "h": {"terms": {"field": "agent.name", "size": 6}}}}}})
    at = lambda v: datetime.datetime.fromtimestamp(v["value"] / 1000, TPE).strftime("%m-%d %H:%M:%S")  # noqa: E731
    rows = []
    for b in d["aggregations"]["r"]["buckets"]:
        hit = b["one"]["hits"]["hits"][0]
        srcs = collections.Counter()
        for i in range(len(SRC_FIELDS)):
            for s in b[f"s{i}"]["buckets"]:
                srcs[_clean(s["key"])] += s["doc_count"]
        rows.append({"rule": b["key"], "level": int(b["lv"]["value"]), "count": b["doc_count"], "first": at(b["a"]), "last": at(b["b"]),
                     "example": _row(hit["_source"])["what"], "sources": dict(srcs.most_common(4)), "hosts": sorted({"weak-web" if h["key"] == "wazuh.manager" else "shop" if h["key"] == "range-shop" else h["key"] for h in b["h"]["buckets"]}),
                     "evidence": _evidence(trace, hit)})
    out = {"total": d["hits"]["total"]["value"], "rules": rows}
    if (more := d["aggregations"]["n"]["value"] - len(rows)) > 0:
        out["not_shown"] = f"還有約 {more} 種等級較低的規則沒有列出"
    return "allow", "通過", out


def h_search_alerts(args: dict, rules: dict, trace: str, agent: dict | None = None):
    """看單筆告警的內容。"""
    if not (c := _case(trace)):
        return "deny", "沒有對應的案件，或案件已經結束", None
    f, bad = _filters(args, c)
    if bad:
        return "allow", "參數有誤", {"error": bad}
    top = int(rules.get("max_hits", 12))
    size = max(1, min(int(float(args.get("size") or top)), top))
    d = _search({"size": size, "sort": [{"timestamp": "desc" if str(args.get("order")) == "newest" else "asc"}], "_source": FIELDS, "query": {"bool": {"filter": f}}})
    return "allow", "通過", {"total": d["hits"]["total"]["value"], "events": [{"evidence": _evidence(trace, h), **_row(h["_source"])} for h in d["hits"]["hits"]]}


def h_playbook(args: dict, rules: dict, trace: str, agent: dict | None = None):
    names = sorted(n[:-3] for n in os.listdir(PLAYBOOKS) if n.endswith(".md"))
    name = str(args.get("name") or "").strip().lower()
    if name not in names:
        return "allow", "列出調查步驟", {"available": names}
    with open(os.path.join(PLAYBOOKS, name + ".md"), encoding="utf-8") as f:
        return "allow", "通過", {"name": name, "steps": f.read()[:6000]}


# ---------- wazuh-mcp-server ----------
_mcp = {"sid": ""}


def _rpc(method: str, params: dict | None, rid: int | None) -> dict:
    h = {"Authorization": f"Bearer {MCP_TOKEN}", "Accept": "application/json, text/event-stream", **({"Mcp-Session-Id": _mcp["sid"]} if _mcp["sid"] else {})}
    r = httpx.post(MCP_URL, headers=h, timeout=30, json={"jsonrpc": "2.0", "method": method, **({"id": rid} if rid else {}), **({"params": params} if params else {})})
    r.raise_for_status()
    _mcp["sid"] = r.headers.get("mcp-session-id") or _mcp["sid"]
    if "text/event-stream" in r.headers.get("content-type", ""):
        return next((json.loads(x[5:]) for x in r.text.splitlines() if x.startswith("data:")), {})
    return r.json() if r.content else {}


def mcp_call(tool: str, args: dict) -> list:
    """呼叫一個 MCP 工具，回傳 Wazuh 的項目。伺服器重啟後要重新建立連線，所以失敗時重試一次。"""
    with _lock:
        for attempt in (0, 1):
            try:
                if not _mcp["sid"]:
                    _rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "agentlab-gateway", "version": "1"}}, 1)
                    _rpc("notifications/initialized", None, None)
                res = _rpc("tools/call", {"name": tool, "arguments": {"args": args}}, 2).get("result") or {}
                break
            except httpx.HTTPStatusError:
                _mcp["sid"] = ""
                if attempt:
                    raise
    text = "".join(x.get("text", "") for x in res.get("content") or [])
    if res.get("isError"):
        raise RuntimeError(text[:200] or "MCP 工具回報錯誤")
    return ((json.loads(text) if text else {}).get("data") or {}).get("affected_items") or []


def h_wazuh_info(args: dict, rules: dict, trace: str, agent: dict | None = None):
    """主機目前的狀態，或某條規則的說明。清單是 agent 每 6 小時盤點一次的結果，不是即時的。"""
    if not _case(trace):
        return "deny", "沒有對應的案件，或案件已經結束", None
    what, text = str(args.get("what") or "").strip().lower(), str(args.get("filter") or "").strip()[:60]
    if what not in rules.get("allowed", []):
        return "deny", f"不允許查詢：{what[:40] or '（空白）'}", None
    if what == "rule":
        ids = [int(x) for x in re.findall(r"\d+", str(args.get("rule_id") or text))[:5]]
        rows = mcp_call("ListRulesTool", {"rule_ids": ids}) if ids else []
        return "allow", "通過", {"rules": [{k: r.get(k) for k in ("id", "level", "description", "groups", "mitre")} for r in rows]}
    host = str(args.get("host") or "").strip().lower()
    if host not in HOSTS or host == "weak-web":
        return "allow", "參數有誤", {"error": f"host 要是下列之一：{'、'.join(h for h in HOSTS if h != 'weak-web')}"}
    ag = mcp_call("GetAgentsTool", {"q": f"name={'range-shop' if host == 'shop' else host}", "select": ["id", "name", "status", "lastKeepAlive", "os.name", "os.version"]})
    if not ag:
        return "allow", "沒有這台主機的 agent", {"error": f"{host} 沒有 agent"}
    if what == "agent":
        rows = [{"status": ag[0].get("status"), "last_seen": _local(ag[0].get("lastKeepAlive")), "os": " ".join(str(v) for v in (ag[0].get("os") or {}).values())}]
    else:
        q = {"agent_id": ag[0]["id"], "limit": 40, **({"search": text} if text else {})}
        tool = {"processes": "GetAgentProcessesTool", "ports": "GetAgentPortsTool", "packages": "GetAgentPackagesTool"}[what]
        pick = {"processes": lambda r: {"name": r.get("name"), "user": r.get("euser"), "cmd": f"{r.get('cmd') or ''} {r.get('argvs') or ''}".strip()[:140]},
                "ports": lambda r: {"port": (r.get("local") or {}).get("port"), "ip": (r.get("local") or {}).get("ip"), "protocol": r.get("protocol"), "state": r.get("state"), "process": r.get("process")},
                "packages": lambda r: {"name": r.get("name"), "version": r.get("version")}}[what]
        got = mcp_call(tool, q)
        rows = [{"scanned": _local((r.get("scan") or {}).get("time") or ""), **{k: v for k, v in pick(r).items() if str(v if v is not None else "").strip()}} for r in got]
    for r in rows:
        line = "，".join(f"{k}={v}" for k, v in r.items())
        r["evidence"] = _give(trace, {"key": f"{host}|{what}|{line}", "time": r.get("scanned") or "", "host": host, "text": f"{what}：{line}"[:200]})
    return "allow", "通過", {"host": host, what: rows}


def h_submit_verdict(args: dict, rules: dict, trace: str, agent: dict | None = None):
    """收判讀。格式不對、證據編號沒出現過，就退回並說明，讓分析員修正。"""
    if not (c := _case(trace)):
        return "deny", "沒有對應的案件，或已經交過判讀", None
    with _lock:
        items = dict((_seen.get(trace) or {}).get("items") or {})
    pick = lambda k, ok: str(args.get(k) or "").strip().lower() if str(args.get(k) or "").strip().lower() in ok else None  # noqa: E731
    v, comp, wants = pick("verdict", VERDICTS), pick("compromised", YESNO), pick("action", WANTS)
    ids = args.get("evidence") if isinstance(args.get("evidence"), list) else re.findall(r"E\d+", str(args.get("evidence") or ""))
    ids = list(dict.fromkeys(str(x).strip().upper() for x in ids))[:15]
    beh = args.get("behaviors") if isinstance(args.get("behaviors"), list) else re.split(r"[,\s]+", str(args.get("behaviors") or ""))
    beh = list(dict.fromkeys(str(x).strip().lower() for x in beh if str(x).strip()))
    text = str(args.get("summary") or "").strip()
    try:
        conf = max(0, min(100, int(float(args.get("confidence")))))
    except (TypeError, ValueError):
        conf = None
    bad = []
    if not v:
        bad.append(f"verdict 要是 {'／'.join(VERDICTS)}")
    if not comp:
        bad.append(f"compromised 要是 {'／'.join(YESNO)}")
    if not wants:
        bad.append(f"action 要是 {'／'.join(WANTS)}")
    if conf is None:
        bad.append("confidence 要是 0 到 100 的數字")
    if len(text) < 10:
        bad.append("summary 要寫出判斷的理由")
    if (x := [b for b in beh if b not in BEHAVIORS]):
        bad.append(f"behaviors 不認得：{'、'.join(x)[:80]}。可用：{'、'.join(BEHAVIORS)}")
    if (x := [i for i in ids if i not in items]):
        bad.append(f"這些證據編號沒有查到過：{'、'.join(x)[:80]}")
    if v in ("attack", "benign") and not [i for i in ids if i in items]:
        bad.append("判成 attack 或 benign 要附至少一個證據編號；查不到任何紀錄就判 unsure")
    if wants == "contain" and v and v != "attack":
        bad.append("只有判成 attack 才能要求 contain")
    if wants == "close" and v and v != "benign":
        bad.append("只有判成 benign 才能要求 close")
    if comp == "yes" and v and v != "attack":
        bad.append("compromised=yes 時 verdict 要是 attack")
    if bad:
        return "allow", "判讀退回", {"accepted": False, "problems": bad}
    r = _soar("POST", f"/ai/verdict/{trace}", {
        "verdict": v, "compromised": comp, "wants": wants, "confidence": conf, "behaviors": beh, "summary": _clean(text)[:1200],
        "missing": _clean(args.get("missing") or "")[:500], "gap": str(args.get("visibility_gap")).lower() in ("true", "yes", "1"),
        "evidence": [{"n": i, **items[i]} for i in ids]})
    if r.status_code != 200:
        return "error", f"SOAR 沒有收下判讀：{r.text[:160]}", None
    return "allow", "通過", {"accepted": True}


HANDLERS = {"alert_summary": h_alert_summary, "search_alerts": h_search_alerts, "playbook": h_playbook, "wazuh_info": h_wazuh_info, "submit_verdict": h_submit_verdict}
