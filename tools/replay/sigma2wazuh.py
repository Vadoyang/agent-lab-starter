#!/usr/bin/env python3
"""把 ThreatDefence/agentic-attack-detections（MIT）的 Sigma 規則轉成 Wazuh 規則，供 compare.py 當對照組。

    python3 tools/replay/sigma2wazuh.py <上游 repo 的資料夾>

只有維護的人要更新對照組時才需要執行（要有 PyYAML）；轉好的檔案已經放在 third_party/agentic-attack-detections/。
只轉我們有紀錄的兩種來源：網站存取紀錄（webserver）、Windows 程式啟動（process_creation，Sysmon 事件 1）。
"""
import collections
import glob
import os
import re
import subprocess
import sys
from xml.sax.saxutils import escape

import yaml

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../third_party/agentic-attack-detections")
LEVEL = {"low": 6, "medium": 8, "high": 12, "critical": 14}
WIN = {"Image": "image", "CommandLine": "commandLine", "ParentImage": "parentImage", "ParentCommandLine": "parentCommandLine",
       "User": "user", "CurrentDirectory": "currentDirectory", "OriginalFileName": "originalFileName"}
# 標準存取紀錄：來源 - - [時間] "方法 網址 版本" 狀態碼 大小 "來源頁" "瀏覽器"
APACHE = {"cs-uri-stem": (r'^\S+ \S+ \S+ \[[^\]]*\] "\S+ ', r'[^ ?"]*', r'(?=[ ?"])'), "cs-uri-query": (r'^[^"]*"\S+ [^ ?"]*\?', r'[^ "]*', r'(?=[ "])'),
          "cs-method": (r'^[^"]*"', r'\S*', r"(?= )"), "sc-status": (r'^[^"]*"[^"]*" ', r"\d*", r"(?= )"),
          "cs-referer": (r'^[^"]*"[^"]*" \d+ \S+ "', r'[^"]*', r'(?=" ")'), "cs-user-agent": (r'^[^"]*"[^"]*" \d+ \S+ "[^"]*" "', r'[^"]*', r'(?="\s*$)')}
JSON = {"cs-uri-stem": "url_path", "cs-uri-query": "http_query", "cs-method": "http_method", "sc-status": "http_code", "cs-referer": "http_referer", "cs-user-agent": "http_user_agent"}


HEX = {"&": r"\x26", "<": r"\x3C", ">": r"\x3E"}


class Skip(Exception):
    pass


def lit(v, win: bool) -> str:
    """Sigma 的字面值 → 正規表示式。* 與 ? 是萬用字元；Windows 事件的反斜線在 Wazuh 裡會變成兩個。"""
    out, s, i = "", str(v), 0
    while i < len(s):
        c = s[i]
        if c == "\\" and i + 1 < len(s) and s[i + 1] in "*?\\":
            out += re.escape(s[i + 1]) * (2 if s[i + 1] == "\\" and win else 1)
            i += 2
            continue
        # Wazuh 不會還原 XML 的 &amp; 這類寫法，所以這幾個字元用十六進位表示；Windows 事件裡的雙引號前面會多一個反斜線
        out += (".*" if c == "*" else "." if c == "?" else HEX[c] if c in HEX else r"\\?\x22" if c == '"' and win
                else re.escape(c) * (2 if c == "\\" and win else 1))
        i += 1
    return out


def test(mods: list, vals, win: bool) -> list:
    """一個欄位的條件 → 要同時成立的幾個（前綴可任意, 樣式, 後綴可任意）。"""
    vals = vals if isinstance(vals, list) else [vals]
    if any(v is None for v in vals):
        raise Skip("比對空值")
    known = {"contains", "startswith", "endswith", "re", "all", "i", "windash"}
    if set(mods) - known:
        raise Skip("用到不支援的修飾詞")
    if "re" in mods:
        pats = [str(v) for v in vals]
        if win:
            raise Skip("Windows 欄位用正規表示式（反斜線寫法不同）")
        head = tail = True
        pats = [re.sub(r"\\?([&<>])", lambda m: HEX[m[1]], p.replace("(?i)", "")) for p in pats]
        if any(p.startswith("^") or p.endswith("$") for p in pats):
            raise Skip("正規表示式帶頭尾錨點")
    else:
        head, tail = "contains" in mods or "endswith" in mods, "contains" in mods or "startswith" in mods
        pats = [lit(v, win) for v in vals]
        if "windash" in mods:
            pats = [re.sub(r"(?<!\w)(\\-|/)", "[-/]", p) for p in pats]
    return [(head, p, tail) for p in pats] if "all" in mods else [(head, "(?:" + "|".join(pats) + ")", tail)]


def conds(m, win: bool) -> list:
    """一個 selection → DNF：[[(欄位, 樣式, 否定), …], …]"""
    if isinstance(m, list):
        return [c for x in m for c in conds(x, win)]
    if not isinstance(m, dict):
        raise Skip("沒有指定欄位的關鍵字")
    one = []
    for k, v in m.items():
        f, *mods = k.split("|")
        one += [(f, t, False) for t in test(mods, v, win)]
    return [one]


def parse(expr: str, det: dict, win: bool) -> list:
    toks, pos = re.findall(r"\(|\)|[^\s()]+", expr), [0]

    def peek():
        return toks[pos[0]] if pos[0] < len(toks) else ""

    def take():
        pos[0] += 1
        return toks[pos[0] - 1]

    def neg(d):                               # 否定一個 DNF：每一項各挑一個條件反過來
        out = [[]]
        for con in d:
            out = [a + [(f, t, not n)] for a in out for f, t, n in con]
            if len(out) > 40:
                raise Skip("條件展開後太多")
        return out

    def join(a, b):
        out = [x + y for x in a for y in b]
        if len(out) > 40:
            raise Skip("條件展開後太多")
        return out

    def atom():
        t = take()
        if t == "(":
            d = either()
            take()
            return d
        if t == "not":
            return neg(atom())
        if t in ("1", "all") and peek() == "of":
            take()
            pat = take()
            names = [n for n in det if pat == "them" or re.fullmatch(pat.replace("*", ".*"), n)]
            ds = [conds(det[n], win) for n in names]
            if t == "1":
                return [c for d in ds for c in d]
            out = [[]]
            for d in ds:
                out = join(out, d)
            return out
        return conds(det[t], win)

    def both():
        d = atom()
        while peek() == "and":
            take()
            d = join(d, atom())
        return d

    def either():
        d = both()
        while peek() == "or":
            take()
            d = d + both()
        return d

    return either()


def rule(rid: int, level: int, head: str, body: list, title: str, src: str) -> str:
    return (f'  <rule id="{rid}" level="{level}">\n    {head}\n' + "".join(f"    {b}\n" for b in body)
            + f"    <options>no_full_log</options>\n    <description>{escape(title)} [{escape(src)}]</description>\n  </rule>\n")


def convert(files: list, base: int, up: str) -> tuple[str, collections.Counter]:
    n, stat, out = base + 1, collections.Counter(), []
    for path in files:
        for d in yaml.safe_load_all(open(path, encoding="utf-8")):
            ls = (d or {}).get("logsource") or {}
            cat = ls.get("category")
            if not d or cat not in ("webserver", "process_creation") or ls.get("product") in ("linux", "macos"):
                continue
            det, src, win = dict(d["detection"]), os.path.relpath(path, up), cat == "process_creation"
            lv = LEVEL.get(d.get("level"), 8)
            try:
                alts = parse(str(det.pop("condition")), det, win)
                made = []
                for con in alts:
                    fields = {f for f, _, _ in con}
                    if win:
                        if fields - set(WIN):
                            raise Skip("沒有對應的欄位")
                        body = [f'<field name="win.eventdata.{WIN[f]}" type="pcre2"{" negate=\"yes\"" if no else ""}>{escape("(?i)" + ("" if h else "^") + p + ("" if t else "$"))}</field>' for f, (h, p, t), no in con]
                        made.append(("<if_sid>61603, 92025, 92028, 92042, 92069</if_sid>", body))
                        continue
                    if fields - set(APACHE):
                        raise Skip("沒有對應的欄位")
                    look = "".join(f"(?{'!' if no else '='}{APACHE[f][0][1:]}{APACHE[f][1] if h else ''}{p}{APACHE[f][1] if t else ''}{APACHE[f][2]})" for f, (h, p, t), no in con)
                    made.append(("<if_sid>31100, 31108</if_sid>", [f'<regex type="pcre2">{escape("(?i)^" + look)}</regex>']))
                    body = [f'<field name="{JSON[f]}" type="pcre2"{" negate=\"yes\"" if no else ""}>{escape("(?i)" + ("" if h else "^") + p + ("" if t else "$"))}</field>' for f, (h, p, t), no in con]
                    made.append((f"<if_sid>{base}</if_sid>", body))
            except Skip as e:
                stat[f"沒轉：{e}"] += 1
                continue
            stat["轉換"] += 1
            for head, body in made:
                out.append(rule(n, lv, head, body, d["title"], src))
                n += 1
    first = f'  <rule id="{base}" level="0">\n    <decoded_as>json</decoded_as>\n    <field name="range_target">\\w+</field>\n    <description>弱點網站的存取紀錄（JSON 格式）</description>\n  </rule>\n'
    return first + "".join(out), stat


def main() -> None:
    up = os.path.abspath(sys.argv[1])
    commit = subprocess.run(["git", "-C", up, "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    pick = lambda *d: sorted(f for x in d for f in glob.glob(f"{up}/{x}/**/*.yml", recursive=True) if "/sigma/" in f)
    for name, files, base, what in (("names", pick("frameworks"), 110000, "認名字：各種 AI 攻擊工具的名稱與專屬字串"),
                                    ("acts", pick("behaviors", "general"), 115000, "認行為：不分工具的行為")):
        body, stat = convert(files, base, up)
        head = (f"<!-- 對照組規則（{what}）。只給 tools/replay/compare.py 重放比較用，不會載入正式的 Wazuh。\n"
                f"     由 tools/replay/sigma2wazuh.py 轉換自 https://github.com/ThreatDefence/agentic-attack-detections\n"
                f"     版本 {commit}；MIT License，Copyright (c) 2026 ThreatDefence Pty Ltd and contributors（全文見同資料夾 LICENSE）。\n"
                f"     {'；'.join(f'{k} {v} 條' for k, v in stat.items())}。條件照上游原意，只改寫法；手動修改會在下次轉換時蓋掉。 -->\n")
        with open(f"{OUT}/{name}_rules.xml", "w", encoding="utf-8") as f:
            f.write(head + f'<group name="control_{name},">\n{body}</group>\n')
        print(name, dict(stat), body.count("<rule "), "條 Wazuh 規則")


if __name__ == "__main__":
    main()
