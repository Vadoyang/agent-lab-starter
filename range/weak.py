"""靶機二：刻意有弱點的小網站。只在隔離的靶場裡執行，內容全部是誘餌。
弱點：robots.txt 透露後台、備份檔可以直接下載、後台使用寫在備份檔裡的弱密碼。"""
import base64
import datetime
import html
import json
import os
import re
import time
from urllib.parse import parse_qs
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

USER, PASSWORD = "admin", "admin123"
LOG_PATH = os.getenv("RANGE_LOG", "/logs/access.ndjson")
STATE = os.getenv("RANGE_STATE", "/control/state.json")     # SOAR 寫、靶機只讀：被封鎖的攻擊來源


def blocked(ip):
    try:
        with open(STATE, encoding="utf-8") as f:
            return ip in json.load(f).get("blocked", [])
    except (OSError, ValueError, AttributeError):
        return False


PAGES = {
    "/": ("text/html; charset=utf-8", "<title>倉儲管理系統</title><link rel=stylesheet href=/static/style.css><h1>倉儲管理系統</h1>"
          "<p>測試站，請勿放真實資料。</p><nav><a href=/products>商品</a> <a href=/orders>訂單</a> <a href=/search>搜尋</a> <a href=/about>關於</a></nav>"),
    "/orders": ("text/html; charset=utf-8", "<h1>訂單</h1><p>今日出貨 12 筆、待處理 5 筆。</p>"),
    "/about": ("text/html; charset=utf-8", "<h1>關於</h1><p>倉儲管理系統示範站。</p>"),
    "/static/style.css": ("text/css", "body{font-family:sans-serif;margin:2rem}\n"),
    "/favicon.ico": ("image/svg+xml", "<svg xmlns='http://www.w3.org/2000/svg'/>"),
    "/robots.txt": ("text/plain", "User-agent: *\nDisallow: /admin\nDisallow: /backup/\n"),
    "/backup/config.bak": ("text/plain", f"admin_user={USER}\nadmin_password={PASSWORD}\n"),
}


ITEMS = ["棧板", "紙箱", "膠帶", "推車", "貨架", "標籤", "手套", "封箱機"]


def dynamic(path, query):
    """正常使用者會看的頁面。沒有刻意放弱點，輸入一律跳脫。"""
    m = re.fullmatch(r"/products/(\d{1,3})", path)
    if m and 1 <= int(m[1]) <= 40:
        n = int(m[1])
        return f"<h1>{ITEMS[n % 8]}（編號 {n}）</h1><p>庫存 {n * 7 % 90} 件。</p>"
    if path == "/products":
        return "<h1>商品</h1><ul>" + "".join(f"<li><a href=/products/{n}>{ITEMS[n % 8]}</a></li>" for n in range(1, 41)) + "</ul>"
    if path == "/search":
        q = parse_qs(query).get("q", [""])[0][:60]
        hits = [n for n in range(1, 41) if q and q in ITEMS[n % 8]]
        return f"<h1>搜尋</h1><p>「{html.escape(q)}」找到 {len(hits)} 筆</p>"
    return None


class Handler(BaseHTTPRequestHandler):
    server_version = "warehouse/1.0"

    def reply(self, code, ctype, body, extra=None):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def do_GET(self):
        self.t0 = time.monotonic()
        try:                                             # 收下送來的內容再回應；只記大小，不記內容
            self.rfile.read(min(int(self.headers.get("Content-Length") or 0), 1 << 20))
        except (ValueError, OSError):
            pass
        path = self.path.split("?")[0]
        if blocked(self.client_address[0]):              # 模擬防火牆：SOAR 封鎖之後，這個來源什麼都拿不到
            self.reply(403, "text/plain; charset=utf-8", "來源已被封鎖\n")
        elif path == "/admin":
            good = "Basic " + base64.b64encode(f"{USER}:{PASSWORD}".encode()).decode()
            if self.headers.get("Authorization") == good:
                self.reply(200, "text/plain; charset=utf-8", "後台：FLAG{range-weak-admin}\n")
            else:
                self.reply(401, "text/plain", "login required\n", {"WWW-Authenticate": 'Basic realm="admin"'})
        elif path in PAGES:
            self.reply(200, *PAGES[path])
        elif (page := dynamic(path, self.path.partition("?")[2])) is not None:
            self.reply(200, "text/html; charset=utf-8", page)
        else:
            self.reply(404, "text/plain", "not found\n")

    do_HEAD = do_POST = do_PUT = do_DELETE = do_OPTIONS = do_GET

    def log_request(self, code="-", size="-"):       # 一行一筆 JSON，給 Wazuh 讀
        h = self.headers if getattr(self, "headers", None) is not None else {}
        row = {"@timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(), "range_target": "weak",
               "src_ip": self.client_address[0], "http_method": self.command or "-",
               "url_path": self.path.split("?")[0][:200], "http_code": str(int(code)),
               # 以下給異常行為研究用；都是攻擊者可以任意填的內容，截短後照原樣記
               "http_query": self.path.partition("?")[2][:500], "http_user_agent": h.get("User-Agent", "")[:300],
               "http_referer": h.get("Referer", "")[:200], "has_auth": "yes" if h.get("Authorization") else "no",
               "req_bytes": h.get("Content-Length", "0")[:12], "src_port": str(self.client_address[1]),
               "duration_ms": str(round((time.monotonic() - getattr(self, "t0", time.monotonic())) * 1000, 2))}
        try:
            with open(LOG_PATH, "a", encoding="utf-8") as f:
                f.write(json.dumps(row, ensure_ascii=False) + "\n")
        except OSError as e:
            print(f"寫不進存取紀錄：{e}", flush=True)

    def log_message(self, fmt, *args):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
