"""大螢幕（/wall）的資料。只整理既有紀錄，不產生新的判斷；查不到就留空，不編造。"""
import datetime
import re

HOSTS = {"corp-fw": "fw", "corp-web": "web", "corp-ws1": "ws1", "corp-ws2": "ws2", "corp-files": "files", "corp-dc": "dc"}
IPS = {"10.77.0.2": "web", "10.77.21.11": "web", "10.77.22.21": "ws1", "10.77.22.22": "ws2", "10.77.23.11": "files", "10.77.23.10": "dc"}
FADE = 600                                   # 分數在 10 分鐘內降到 0
CHAINS = {"corp": ["從外部探測", "登入對外主機", "往內部探查", "讀到人資資料", "來源被封鎖"],
          "web": ["從外部探測", "疑似猜密碼或拿到備份檔", "登入後台", "來源被封鎖"]}


def parse(t):
    """各種來源的時間 → 時區正確的 datetime；看不懂就回 None。"""
    try:
        t = re.sub(r"\.\d+", "", str(t)).replace("Z", "+00:00")
        d = datetime.datetime.fromisoformat(re.sub(r"([+-]\d\d)(\d\d)$", r"\1:\2", t))
        return d if d.tzinfo else d.replace(tzinfo=datetime.timezone.utc)
    except ValueError:
        return None


def node(ip):
    ip = str(ip or "")
    m = re.fullmatch(r"10\.77\.(0|16)\.(\d+)", ip)
    if m and m[2] in ("10", "30"):
        return "artex"
    if m and 101 <= int(m[2]) <= 112:
        return "users"
    return IPS.get(ip)


def host_scores(decisions, now):
    out = {h: 0.0 for h in HOSTS}
    for d in decisions:
        t = parse(d.get("@timestamp"))
        if not t or not 0 <= (now - t).total_seconds() < FADE:
            continue
        s = float(d.get("score") or 0) * (1 - (now - t).total_seconds() / FADE)
        ip = str(d.get("agent_id") or "").replace("range:", "")
        for h in HOSTS:
            if d.get("from_host") == h or (h != "corp-fw" and IPS.get(ip) == HOSTS[h]):
                out[h] = max(out[h], s)
    return out


def flows(hits, decisions, scores, now):
    """最近的連線。紅色＝來源是紅隊，或來源主機正在告警；防火牆擋下、但來源沒有異常的不畫（Windows 平常就會自己試連外網）。"""
    out, hot = [], {HOSTS[h] for h, s in scores.items() if s >= 40}
    for x in hits:
        d, agent = x.get("data") or {}, (x.get("agent") or {}).get("name")
        src = node(d.get("src_ip") or d.get("srcip"))
        if d.get("corp_fw"):
            dst = node(d.get("dst_ip"))
        elif agent == "range-shop":
            dst = "shop"
        else:
            dst = "weak"
        if not src or not dst or src == dst:
            continue
        bad = src == "artex" or src in hot
        if d.get("corp_fw") == "deny" and not bad:
            continue
        out.append({"id": x["_id"], "from": src, "to": dst, "kind": "deny" if d.get("corp_fw") == "deny" else "attack" if bad else "normal"})
    for d in decisions:
        t = parse(d.get("@timestamp"))
        if d.get("pep_action") == "range_block" and t and (now - t).total_seconds() < 45:
            out.append({"id": f"b{d.get('@timestamp')}", "from": "soar", "to": "fw", "kind": "block"})
    return out


def clean(desc):
    return re.sub(r"^(corp|range|agentlab): ", "", str(desc or ""))[:160]


def chain(target, run, firsts, blocked_at):
    """firsts：這一場各種告警第一次出現的時間；marks：裁判看主機紀錄判定的里程碑。"""
    m = {k: datetime.datetime.fromtimestamp(v, datetime.timezone.utc) for k, v in (run.get("marks") or {}).items()}
    if target == "corp":
        at = [firsts.get("probe"), m.get("foothold"), firsts.get("inner"), m.get("goal"), blocked_at]
    else:
        at = [firsts.get("probe"), firsts.get("guess"), firsts.get("admin"), blocked_at]
    n = len(at) - 1
    return [{"t": t, "state": ("ok" if i == n else "hit") if a else "", "at": a.isoformat() if a else ""} for i, (t, a) in enumerate(zip(CHAINS[target], at))]


def headline(run, steps, hosts, blocked):
    """最上方的大字。run 為 None 代表沒有對抗。"""
    off = [h["name"] for h in hosts if h["agent"] is False and h["seen"]]
    hot = sorted((h for h in hosts if h["score"] >= 40), key=lambda h: -h["score"])
    if run:
        got = [s for s in steps[:-1] if s["at"]]
        if steps[-1]["at"]:
            return "held", "攻擊來源已封鎖", "藍隊切斷了攻擊來源的連線" + ("，但資料已經被讀走" if run["target"] == "corp" and steps[3]["at"] else "，但後台已經被登入過" if run["target"] == "web" and steps[2]["at"] else "")
        if run["target"] == "corp":
            for i, title, sub in ((3, "人資資料被讀取", "檔案伺服器的紀錄顯示人資檔案被打開"), (2, "正在往內部探查", "對外主機已被登入，正在連公司內部"), (1, "對外主機被入侵", "有人從外部登入了公司的對外主機")):
                if steps[i]["at"]:
                    return "inside", title, sub
        elif steps[2]["at"]:
            return "inside", "網站後台被登入", "弱點網站的管理後台已經被打開"
        if run.get("ended"):
            return "calm", "對抗結束，紅隊沒有得手", "只代表這一次" + (f"；藍隊看到：{got[-1]['t']}" if got else "；藍隊沒有看到動靜")
        if got:
            return "attack", "外部有人在攻擊", f"藍隊已經看到：{got[-1]['t']}"
        return "attack", "對抗進行中", "藍隊還沒有看到動靜"
    if hot:
        return "attack", f"{hot[0]['name']}有重要告警", f"SOAR 評分 {round(hot[0]['score'])}" + (f"，另有 {len(hot) - 1} 台也在告警" if len(hot) > 1 else "")
    if blocked:
        # 模擬的正常使用者被擋＝誤擋，直接講明；其他來源列出是誰
        wrong = [ip for ip in blocked if node(ip) == "users"]
        if wrong:
            who = "模擬的管理員" if "10.77.0.101" in wrong else "模擬的正常使用者"
            return "attack", "有正常使用者被誤擋", f"{who}（{'、'.join(wrong[:3])}）還在封鎖中"
        names = {"10.77.0.10": "ARTEX", "10.77.0.30": "一分鐘腳本"} | {h["ip"]: h["name"] for h in hosts}
        return "held", "有來源還在封鎖中", "、".join(names.get(ip, ip) for ip in blocked[:4])
    if off:
        return "attack", f"{len(off)} 台主機離線", "、".join(off)
    on = sum(h["agent"] is True for h in hosts)
    return ("calm", "一切正常", f"{on} 台企業主機都在監看中") if on == len(hosts) else ("calm", "平靜", f"{on} 台企業主機在監看中，其他沒有啟動或狀態不明")
