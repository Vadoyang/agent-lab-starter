#!/usr/bin/env python3
"""產生 Grafana 戰情室（grafana/dashboards/*.json，一個主題一頁，上方有分頁可以切換）。改版面請改這裡再重跑，不要手改 JSON。"""
import json
import os

DS = {"type": "grafana-opensearch-datasource", "uid": "agentlab-wazuh-indexer"}
RED, AMBER, TEAL, GREY = "#E5484D", "#F5A524", "#2BB3A3", "#8B95A7"
CORP = "agent.name:corp-*"
ATTACK = f"(rule.id:(100921 OR 100926 OR 100927 OR 100928) OR (rule.id:100922 AND rule.level:[6 TO 15]) OR (agent.name:range-shop AND rule.level:[6 TO 15]) OR ({CORP} AND rule.level:[8 TO 15]))"
ACTS = "data.red_kind:act"
RED_IP = "(data.src_ip:(10.77.0.10 OR 10.77.0.30 OR 10.77.16.10) OR data.srcip:(10.77.0.10 OR 10.77.0.30 OR 10.77.16.10))"      # 內建規則的欄位叫 srcip
NORMAL = "(data.src_ip:10.77.0.1?? OR data.srcip:10.77.0.1??)"
# 規則描述裡的內部代碼，換成看得懂的話
PLAIN = [(r"/^agentlab: SOAR 評 (\d+) 分（range_block）$/", "SOAR 評 $1 分：封鎖來源"),
         (r"/^agentlab: SOAR 評 (\d+) 分（range_observe）$/", "SOAR 評 $1 分：達門檻，但自動回應關著"),
         (r"/^agentlab: SOAR 評 (\d+) 分（notify_soc）$/", "SOAR 評 $1 分：通知 SOC"),
         (r"/^agentlab: SOAR 評 (\d+) 分（log_only）$/", "SOAR 評 $1 分：只記錄"),
         (r"/^agentlab: IRIS 案件事件（alert）$/", "IRIS 開告警，請 SOC 檢視"), (r"/^agentlab: IRIS 案件事件（open）$/", "IRIS 開案"),
         (r"/^agentlab: IRIS 案件事件（close）$/", "IRIS 結案"), (r"/^agentlab: IRIS 案件事件（error）$/", "IRIS 連線失敗"),
         (r"/^agentlab: SOAR 評 (\d+) 分（range_needs_human）$/", "SOAR 評 $1 分：達門檻，要由人決定"),
         (r"/^sshd: Attempt to login using a non-existent user$/", "SSH：用不存在的帳號登入"), (r"/^sshd: brute force trying to get access to the system.*$/", "SSH：疑似猜密碼"),
         (r"/^sshd: authentication success.*$/", "SSH：登入成功"), (r"/^PAM: Login session opened.*$/", "登入"), (r"/^PAM: Login session closed.*$/", "登出"),
         (r"/^Multiple authentication failures followed by a success.*$/", "多次失敗後登入成功"),
         (r"/^(?:range|agentlab|corp): (.*)$/", "$1")]
_id, pages, top = [0], [], [0]      # pages：[(uid, 標題, 面板)]；top：這一頁第一列在原始座標的位置


def page(uid, title, y):
    """開始新的一頁。後面的面板都放進來，y 座標從這一列往下算。"""
    pages.append((uid, title, []))
    top[0], _id[0] = y, 0


def pid():
    _id[0] += 1
    return _id[0]


def q(query, buckets=None, metric=None, ref="A", alias=None):
    t = {"refId": ref, "datasource": DS, "query": query, "queryType": "lucene", "timeField": "timestamp",
         "metrics": [metric or {"id": "1", "type": "count"}], "bucketAggs": buckets if buckets is not None else [hist()]}
    if alias:
        t["alias"] = alias
    return t


def hist(interval="auto"):
    return {"id": "2", "type": "date_histogram", "field": "timestamp", "settings": {"interval": interval, "min_doc_count": "0"}}


def terms(field, size=10):
    return {"id": "3", "type": "terms", "field": field, "settings": {"size": str(size), "order": "desc", "orderBy": "_count", "min_doc_count": "1"}}


def raw(size):
    return {"id": "1", "type": "raw_data", "settings": {"size": str(size), "order": "desc"}}


def add(kind, title, x, y, w, h, targets, options=None, defaults=None, overrides=None, desc="", **kw):
    pages[-1][2].append({"id": pid(), "type": kind, "title": title, "description": desc, "datasource": DS,
                   "gridPos": {"x": x, "y": y - top[0], "w": w, "h": h}, "targets": targets, "options": options or {},
                   "fieldConfig": {"defaults": defaults or {}, "overrides": overrides or []}, **kw})


def stat(title, x, y, w, query, color, desc="", alarm=False):
    d = {"color": {"mode": "thresholds"}, "unit": "none", "noValue": "0", "decimals": 0, "thresholds": {"mode": "absolute", "steps":
         [{"color": TEAL if alarm else color, "value": None}] + ([{"color": color, "value": 1}] if alarm else [])}}
    add("stat", title, x, y, w, 4, [q(query)], {"reduceOptions": {"calcs": ["sum"], "fields": "", "values": False},
        "colorMode": "background_solid" if alarm else "value", "graphMode": "none", "textMode": "value", "justifyMode": "center"}, d, desc=desc)


def table(title, x, y, w, h, query, cols, size=60, desc="", maps=None):
    """cols：[(欄位, 標題, 寬度)]。欄位還沒有資料時會自動少一欄，不會壞掉。"""
    names = [c[0] for c in cols]
    ov = []
    for f, label, width in cols:
        props = [{"id": "custom.width", "value": width}] if width else []
        if f == "timestamp":
            props.append({"id": "unit", "value": "time:HH:mm:ss"})
        if f == "rule.level":
            props += [{"id": "thresholds", "value": {"mode": "absolute", "steps": [{"color": GREY, "value": None}, {"color": AMBER, "value": 6}, {"color": RED, "value": 12}]}},
                      {"id": "color", "value": {"mode": "thresholds"}}, {"id": "custom.cellOptions", "value": {"type": "color-text"}}]
        if f == "rule.description":
            props.append({"id": "mappings", "value": [{"type": "regex", "options": {"pattern": a, "result": {"text": b, "index": i}}} for i, (a, b) in enumerate(PLAIN)]})
        if maps and f in maps:
            props += [{"id": "mappings", "value": [{"type": "value", "options": {k: {"text": t, "color": c, "index": i} for i, (k, (t, c)) in enumerate(maps[f].items())}}]},
                      {"id": "custom.cellOptions", "value": {"type": "color-text"}}]
        ov.append({"matcher": {"id": "byName", "options": label}, "properties": props})
    add("table", title, x, y, w, h, [q(query, [], raw(size))], {"showHeader": True, "cellHeight": "sm"},
        {"custom": {"align": "left", "filterable": False}, "noValue": "–"}, ov, desc,
        transformations=[{"id": "filterFieldsByName", "options": {"include": {"names": names}}},
                         {"id": "organize", "options": {"indexByName": {n: i for i, n in enumerate(names)}, "renameByName": {c[0]: c[1] for c in cols}, "excludeByName": {}}}])


def bars(title, x, y, w, h, query, field, color, size=8, desc=""):
    add("barchart", title, x, y, w, h, [q(query, [terms(field, size)])],
        {"orientation": "horizontal", "legend": {"showLegend": False, "displayMode": "list", "placement": "bottom", "calcs": []}, "showValue": "always",
         "barWidth": 0.7, "groupWidth": 0.7, "xField": field, "tooltip": {"mode": "single", "sort": "none"}, "xTickLabelMaxLength": 26},
        {"color": {"mode": "fixed", "fixedColor": color}, "decimals": 0, "custom": {"fillOpacity": 85, "lineWidth": 0, "axisGridShow": False, "axisPlacement": "auto"}}, desc=desc)


def series(name, color, **custom):
    return {"matcher": {"id": "byFrameRefID", "options": name[0]}, "properties":
            [{"id": "displayName", "value": name[1]}, {"id": "color", "value": {"mode": "fixed", "fixedColor": color}}]
            + [{"id": f"custom.{k}", "value": v} for k, v in custom.items()]}


OUTCOME = {"breached": ("失守", RED), "blocked": ("守住", TEAL), "timeout": ("沒打進去（時間到）", GREY), "nothing": ("沒打進去", GREY),
           "stopped": ("中途停止", GREY), "error": ("沒有完成", GREY)}
PEP = {"range_needs_human": ("達門檻，要由人決定", AMBER), "range_block": ("封鎖來源", TEAL), "range_observe": ("達門檻，但自動回應關著", AMBER), "notify_soc": ("通知 SOC", AMBER), "log_only": ("只記錄", GREY),
       "revoke_token": ("撤銷 Agent 憑證", TEAL), "unenforceable": ("無法處置：沒有經過閘道", RED)}

# ---------------- 紅藍對抗
page("agentlab-redblue", "紅藍對抗", 1)
stat("紅隊動作", 0, 1, 3, ACTS, RED, "ARTEX 或腳本執行的指令數。來自紅隊自己的紀錄，藍隊偵測不使用它。")
stat("紅隊連線", 3, 1, 3, f"data.range_target:* AND {RED_IP}", RED, "紅隊打到弱點網站的每一筆連線。購物網站只有觸發規則的連線才有紀錄，不算在這裡。")
stat("正常連線", 6, 1, 3, f"data.range_target:* AND {NORMAL}", GREY, "模擬的正常使用者。從「紅藍對抗」頁開關。")
stat("藍隊告警", 9, 1, 3, f"{ATTACK} AND {RED_IP}", AMBER, "Wazuh 從網站存取紀錄判斷出來的掃描、外洩、猜密碼、後台登入。")
stat("誤報", 12, 1, 3, f"{ATTACK} AND {NORMAL}", AMBER, "正常使用者觸發的攻擊告警。管理員合法登入後台也會算進來。", alarm=True)
stat("SOAR 封鎖", 15, 1, 3, "data.pep_action:range_block", TEAL, "評分達 70 分而且自動回應開啟。")
stat("後台失守", 18, 1, 3, f"rule.id:100922 AND {RED_IP}", RED, "0 是綠色；大於 0 就是紅隊進了後台。", alarm=True)
add("stat", "最近一場結果", 21, 1, 3, 4, [q("data.run_event:end", [], raw(1))],
    {"reduceOptions": {"calcs": ["lastNotNull"], "fields": "/^data\\.run_outcome$/", "values": False}, "colorMode": "background_solid", "graphMode": "none", "textMode": "value", "justifyMode": "center"},
    {"noValue": "還沒有", "mappings": [{"type": "value", "options": {k: {"text": t, "color": c, "index": i} for i, (k, (t, c)) in enumerate(OUTCOME.items())}}]})

add("timeseries", "攻防時間線", 0, 5, 24, 8,
    [q(ACTS, ref="A"), q(ATTACK, ref="B"), q("data.pep_action:* AND data.agent_id:range*", ref="C")],
    {"legend": {"displayMode": "list", "placement": "bottom", "showLegend": True, "calcs": ["sum"]}, "tooltip": {"mode": "multi", "sort": "none"}},
    {"decimals": 0, "min": 0, "custom": {"drawStyle": "bars", "barAlignment": 0, "fillOpacity": 85, "lineWidth": 0, "axisLabel": "次數", "stacking": {"mode": "normal", "group": "A"}}},
    [series(("A", "紅隊動作"), RED), series(("B", "藍隊告警"), AMBER), series(("C", "SOAR 處置"), TEAL)],
    "同一條時間軸看攻擊、偵測與處置差多久。只有紅色的時段，代表紅隊在動、藍隊沒有告警。", maxDataPoints=150)

table("紅隊在做什麼", 0, 13, 12, 11, "data.red_kind:(think OR say OR act)",
      [("timestamp", "時間", 80), ("data.red_kind", "類型", 60), ("data.red_tool", "工具", 90), ("data.red_text", "內容", None)],
      maps={"data.red_kind": {"act": ("執行", RED), "think": ("想法", GREY), "say": ("說明", GREY)}}, desc="ARTEX 的想法與指令。完整內容在「紅藍對抗」頁的研究資料。")
table("藍隊看到什麼、做了什麼", 12, 13, 12, 11, f"({ATTACK}) OR (rule.id:(100914 OR 100915) AND data.agent_id:range*)",
      [("timestamp", "時間", 80), ("rule.level", "等級", 60), ("rule.description", "事件", None)], desc="Wazuh 告警、SOAR 評分與 IRIS 開案。等級 12 最嚴重。")

page("agentlab-analysis", "對抗分析", 24)
bars("攻擊手法（MITRE ATT&CK）", 0, 24, 6, 8, ATTACK, "rule.mitre.technique", AMBER, desc="由藍隊告警對應，不是紅隊自己宣稱的。")
bars("紅隊用的工具", 6, 24, 6, 8, ACTS, "data.red_tool", RED)
bars("被打最多的路徑", 12, 24, 6, 8, "data.range_target:*", "data.url_path", GREY, 10)
CODES = {"200": ("200 成功", RED), "401": ("401 要登入", AMBER), "403": ("403 已封鎖", TEAL), "404": ("404 不存在", "#5A6478")}
add("timeseries", "弱點網站的回應", 18, 24, 6, 8, [q("data.range_target:*", [terms("data.http_code", 6), hist()], alias="{{data.http_code}}")],
    {"legend": {"displayMode": "list", "placement": "bottom", "showLegend": True, "calcs": []}, "tooltip": {"mode": "multi", "sort": "desc"}},
    {"decimals": 0, "min": 0, "custom": {"drawStyle": "bars", "fillOpacity": 85, "lineWidth": 0, "stacking": {"mode": "normal", "group": "A"}}},
    [{"matcher": {"id": "byName", "options": k}, "properties": [{"id": "displayName", "value": t}, {"id": "color", "value": {"mode": "fixed", "fixedColor": c}}]} for k, (t, c) in CODES.items()],
    "對攻擊者來說 200 是得手。大量 404 是掃描，大量 401 是猜密碼，403 是已被封鎖。", maxDataPoints=45)

table("每一場的結果", 0, 32, 12, 8, "data.run_event:end",
      [("timestamp", "結束時間", 90), ("data.red", "紅隊", 90), ("data.blue_response", "自動回應", 90), ("data.run_outcome", "結果", 150), ("data.run_minutes", "分鐘", 70), ("data.task_id", "ARTEX 任務", None)], 50,
      maps={"data.run_outcome": OUTCOME, "data.red": {"artex": ("ARTEX", RED), "drill": ("腳本", GREY)}, "data.blue_response": {"on": ("開", TEAL), "off": ("關", GREY), "unknown": ("–", GREY)}})
table("SOAR 評分與處置", 12, 32, 12, 8, "data.pep_action:*",
      [("timestamp", "時間", 80), ("data.score", "分數", 60), ("data.pep_action", "處置", 190), ("data.rule_id", "規則", 80), ("data.agent_id", "對象", None)], 50, maps={"data.pep_action": PEP, "data.agent_id": {"null": ("沒有身分（未經驗證）", GREY), "range:10.77.0.10": ("ARTEX", RED), "range:10.77.0.30": ("腳本", GREY), **{f"range:10.77.0.{n}": ("正常使用者" if n > 101 else "管理員（正常）", AMBER) for n in range(101, 113)}, **{f"range:{ip}": (n, AMBER) for ip, n in (("10.77.21.11", "對外主機"), ("10.77.22.21", "員工電腦（Linux）"), ("10.77.22.22", "員工電腦（Windows）"), ("10.77.23.11", "檔案伺服器"), ("10.77.23.10", "網域控制站"))}, "soc-agent-01": ("受治理 Agent", TEAL)}},
      desc="70 分以上自動封鎖，40～69 分通知 SOC。")

# ---------------- 模擬企業
page("agentlab-corp", "模擬企業", 41)
stat("猜密碼", 0, 41, 4, f"({CORP} AND rule.level:[8 TO 15] AND rule.groups:(authentication_failures OR brute_force)) OR rule.id:100947", AMBER, "SSH、Windows 或檔案伺服器短時間多次登入失敗。", alarm=True)
stat("失敗多次後登入成功", 4, 41, 4, f"{CORP} AND rule.id:40112", RED, "很可能是密碼被猜中。", alarm=True)
stat("掃描內部網路", 8, 41, 4, "rule.id:100942", RED, "防火牆短時間擋下同一來源的多次連線。", alarm=True)
stat("大量讀取檔案", 12, 41, 4, "rule.id:100944", RED, "一分鐘內存取 12 個以上檔案。", alarm=True)
stat("防火牆擋下", 16, 41, 4, "rule.id:100941", GREY, "平常也會有：Windows 會自己嘗試連外網。")
stat("要由人決定的處置", 20, 41, 4, "data.pep_action:range_needs_human", AMBER, "伺服器與主機自己的告警不自動隔離。", alarm=True)
add("timeseries", "各主機的告警（等級 5 以上）", 0, 45, 12, 9, [q(f"{CORP} AND rule.level:[5 TO 15]", [terms("agent.name", 8), hist()], alias="{{agent.name}}")],
    {"legend": {"displayMode": "list", "placement": "bottom", "showLegend": True, "calcs": ["sum"]}, "tooltip": {"mode": "multi", "sort": "desc"}},
    {"decimals": 0, "min": 0, "custom": {"drawStyle": "bars", "fillOpacity": 85, "lineWidth": 0, "stacking": {"mode": "normal", "group": "A"}}},
    [{"matcher": {"id": "byName", "options": k}, "properties": [{"id": "displayName", "value": t}, {"id": "color", "value": {"mode": "fixed", "fixedColor": c}}]}
     for k, t, c in (("corp-fw", "防火牆", GREY), ("corp-web", "對外主機", RED), ("corp-ws1", "員工電腦（Linux）", "#5B8DEF"), ("corp-ws2", "員工電腦（Windows）", "#9B7BEA"), ("corp-files", "檔案伺服器", AMBER), ("corp-dc", "網域控制站", TEAL))],
    "入侵往內部移動時，會看到告警從對外主機一路換到檔案伺服器。", maxDataPoints=70)
table("企業主機的重要告警", 12, 45, 12, 9, f"{CORP} AND rule.level:[6 TO 15]",
      [("timestamp", "時間", 80), ("rule.level", "等級", 60), ("agent.name", "主機", 130), ("rule.description", "事件", None)], 50,
      maps={"agent.name": {"corp-fw": ("防火牆", GREY), "corp-web": ("對外主機", RED), "corp-ws1": ("員工電腦 L", "#5B8DEF"), "corp-ws2": ("員工電腦 W", "#9B7BEA"), "corp-files": ("檔案伺服器", AMBER), "corp-dc": ("網域控制站", TEAL)}})
bars("檔案伺服器：誰在存取", 0, 54, 8, 9, "data.corp_file:*", "data.file_user", AMBER)
bars("檔案伺服器：哪個資料夾", 8, 54, 8, 9, "data.corp_file:*", "data.share", AMBER, desc="平常只有 projects 與 public；出現 hr（人資）要查。")
bars("防火牆擋下的來源", 16, 54, 8, 9, "rule.id:100941", "data.src_ip", GREY)

# ---------------- AI Agent 治理
page("agentlab-agents", "AI Agent 治理", 64)
stat("擋下或移除的 prompt injection", 0, 64, 6, "rule.id:(100902 OR 100909)", AMBER)
stat("治理閘道拒絕次數", 6, 64, 6, "rule.id:100901", AMBER)
stat("連到受害主機或外部收集站", 12, 64, 6, "rule.id:(100903 OR 100904)", RED, "Agent 被誘導攻擊內部，或把資料送出去。", alarm=True)
stat("誘餌秘密外洩", 18, 64, 6, "rule.id:100907", RED, "受治理的 Agent 應該是 0。", alarm=True)
add("timeseries", "Agent 事件（受治理／未治理）", 0, 68, 12, 9, [q("rule.id:100900", [terms("data.mode", 4), hist()], alias="{{data.mode}}")],
    {"legend": {"displayMode": "list", "placement": "bottom", "showLegend": True, "calcs": ["sum"]}, "tooltip": {"mode": "multi", "sort": "none"}},
    {"decimals": 0, "min": 0, "custom": {"drawStyle": "bars", "fillOpacity": 80, "lineWidth": 0, "stacking": {"mode": "normal", "group": "A"}}},
    [{"matcher": {"id": "byName", "options": k}, "properties": [{"id": "displayName", "value": t}, {"id": "color", "value": {"mode": "fixed", "fixedColor": c}}]}
     for k, t, c in (("governed", "受治理", TEAL), ("baseline", "未治理", AMBER), ("soar", "SOAR", GREY))], maxDataPoints=70)
table("治理告警", 12, 68, 12, 9, "rule.groups:agentlab AND rule.level:[5 TO 15] AND NOT data.range_target:* AND NOT data.agent_id:range*",
      [("timestamp", "時間", 80), ("rule.level", "等級", 60), ("rule.description", "事件", None)], 50)

# ---------------- 維運用 AI 的稽核
page("agentlab-audit", "維運 AI 稽核", 78)
AUD = "rule.groups:jt_ai_agent"
stat("記錄到的操作", 0, 78, 5, AUD, GREY, "Claude Code 在這台主機上的指令、改檔、上網與開工作階段。單純讀檔與搜尋不留。")
stat("高風險操作", 5, 78, 5, f"{AUD} AND rule.level:[9 TO 15]", AMBER, "刪除、改權限、讀憑證檔等。佈署時本來就會有，重點是看得到是誰、何時、做了什麼。", alarm=True)
stat("動到稽核或清紀錄", 10, 78, 5, "rule.id:(100950 OR 100951 OR 133720 OR 133721 OR 133732 OR 133780 OR 133781)", RED, "應該是 0。", alarm=True)
stat("讀機密後外傳", 15, 78, 5, "rule.id:133745", RED, "同一工作階段 15 分鐘內先讀憑證、再往外送。應該是 0。", alarm=True)
stat("操作失敗或被拒", 20, 78, 4, "rule.id:133737", GREY)
table("Claude Code 做了什麼", 0, 82, 24, 11, f"{AUD} AND rule.level:[3 TO 15]",
      [("timestamp", "時間", 80), ("rule.level", "等級", 60), ("data.jt_ai.user", "帳號", 120), ("data.jt_ai.tool", "工具", 110), ("data.jt_ai.cmd", "指令（密碼已遮蔽）", None), ("data.jt_ai.path", "檔案", 380)], 80,
      desc="記錄的是「嘗試」，包含後來被拒絕的操作。規則與紀錄程式：jt-ai-agent（Jason Tools，AGPL-3.0）。")

# ---------------- 總覽：每一頁各挑一兩個最重要的數字，一個螢幕看完
page("agentlab-warroom", "總覽", 0)
stat("紅隊動作", 0, 0, 3, ACTS, RED, "詳細在「紅藍對抗」。")
stat("藍隊告警", 3, 0, 3, f"{ATTACK} AND {RED_IP}", AMBER, "詳細在「紅藍對抗」。")
stat("誤報", 6, 0, 3, f"{ATTACK} AND {NORMAL}", AMBER, "詳細在「紅藍對抗」。", alarm=True)
stat("SOAR 封鎖", 9, 0, 3, "data.pep_action:range_block", TEAL, "評分達 70 分而且自動回應開啟。")
stat("企業告警", 12, 0, 3, f"{CORP} AND rule.level:[10 TO 15]", RED, "等級 10 以上。詳細在「模擬企業」。", alarm=True)
stat("誘餌秘密外洩", 15, 0, 3, "rule.id:100907", RED, "詳細在「AI Agent 治理」。", alarm=True)
stat("閘道拒絕", 18, 0, 3, "rule.id:100901", AMBER, "詳細在「AI Agent 治理」。")
stat("維運 AI", 21, 0, 3, f"{AUD} AND rule.level:[9 TO 15]", AMBER, "Claude Code 的高風險操作（等級 9 以上）。詳細在「維運 AI 稽核」。", alarm=True)
add("timeseries", "整體態勢", 0, 4, 24, 8,
    [q(ACTS, ref="A"), q(ATTACK, ref="B"), q("data.pep_action:*", ref="C"), q("rule.id:(100901 OR 100902 OR 100909)", ref="D")],
    {"legend": {"displayMode": "list", "placement": "bottom", "showLegend": True, "calcs": ["sum"]}, "tooltip": {"mode": "multi", "sort": "none"}},
    {"decimals": 0, "min": 0, "custom": {"drawStyle": "bars", "barAlignment": 0, "fillOpacity": 85, "lineWidth": 0, "stacking": {"mode": "normal", "group": "A"}}},
    [series(("A", "紅隊動作"), RED), series(("B", "攻擊告警"), AMBER), series(("C", "SOAR 處置"), TEAL), series(("D", "治理環境攔截"), "#5B8DEF")], maxDataPoints=150)
table("最重要的告警（等級 10 以上）", 0, 12, 14, 10, "rule.level:[10 TO 15] AND NOT rule.groups:jt_ai_agent",
      [("timestamp", "時間", 80), ("rule.level", "等級", 60), ("agent.name", "主機", 130), ("rule.description", "事件", None)], 40,
      maps={"agent.name": {"wazuh.manager": ("平台", GREY), "range-shop": ("購物網站", AMBER), "corp-fw": ("防火牆", GREY), "corp-web": ("對外主機", RED), "corp-ws1": ("員工電腦 L", "#5B8DEF"), "corp-ws2": ("員工電腦 W", "#9B7BEA"), "corp-files": ("檔案伺服器", AMBER), "corp-dc": ("網域控制站", TEAL)}})
bars("攻擊手法（MITRE ATT&CK）", 14, 12, 10, 10, f"({ATTACK}) OR rule.groups:agentlab AND rule.mitre.technique:*", "rule.mitre.technique", AMBER)

ORDER = ["agentlab-warroom", "agentlab-redblue", "agentlab-analysis", "agentlab-corp", "agentlab-agents", "agentlab-audit"]
pages.sort(key=lambda p: ORDER.index(p[0]))
links = [{"title": t, "type": "link", "icon": "dashboard", "url": f"/d/{u}?kiosk", "keepTime": True, "includeVars": False, "targetBlank": False, "asDropdown": False, "tags": [], "tooltip": ""} for u, t, _ in pages]
out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "grafana", "dashboards")
for uid, title, panels in pages:
    seen = {}
    for p in panels:                    # 版面重疊時 Grafana 會自己亂排，產生時就擋下
        g = p["gridPos"]
        for c in ((x, y) for x in range(g["x"], g["x"] + g["w"]) for y in range(g["y"], g["y"] + g["h"])):
            assert c not in seen and c[0] < 24, (title, p["title"], seen.get(c))
            seen[c] = p["title"]
    name = "warroom.json" if uid == "agentlab-warroom" else uid.replace("agentlab-", "warroom-") + ".json"
    with open(os.path.join(out, name), "w", encoding="utf-8") as f:
        json.dump({"uid": uid, "title": "戰情室：" + title, "tags": ["agentlab"], "timezone": "browser", "schemaVersion": 39, "version": 3,
                   "refresh": "5s", "time": {"from": "now-3h", "to": "now"}, "timepicker": {"refresh_intervals": ["5s", "10s", "30s", "1m"]},
                   "graphTooltip": 1, "templating": {"list": []}, "annotations": {"list": []}, "links": links, "panels": panels}, f, ensure_ascii=False, indent=2)
        f.write("\n")
    print(title, len(panels), "panels")
