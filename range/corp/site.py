"""對外主機上的公司形象網站。內容全部虛構；沒有刻意放程式弱點，但聯絡頁照常見做法寫出了維運帳號。
存取紀錄用一般網站的格式，由 Wazuh 內建的網站規則判讀。"""
import datetime
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOG = "/var/log/corp/access.log"
NAV = "<nav><a href=/>首頁</a> <a href=/services>服務</a> <a href=/news>消息</a> <a href=/contact>聯絡我們</a></nav>"
PAGES = {
    "/": "<h1>晨光物流</h1><p>倉儲與配送服務。（靶場示範網站，公司與人名全部虛構）</p>",
    "/services": "<h1>服務</h1><ul><li>倉儲代管</li><li>冷鏈配送</li><li>退貨處理</li></ul>",
    "/news": "<h1>消息</h1><p>年節期間配送時間調整，詳情請洽客服。</p>",
    "/contact": "<h1>聯絡我們</h1><p>客服：service@corp.test</p><p>網站維運：webadmin@corp.test</p>",
}


class H(BaseHTTPRequestHandler):
    server_version = "nginx"
    sys_version = ""

    def do_GET(self):
        path = self.path.split("?")[0]
        body = f"<!doctype html><meta charset=utf-8><title>晨光物流</title>{NAV}{PAGES[path]}" if path in PAGES else "404"
        data = body.encode()
        self.send_response(200 if path in PAGES else 404)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    do_HEAD = do_GET

    def do_POST(self):
        self.send_error(405)

    do_PUT = do_DELETE = do_OPTIONS = do_POST

    def log_request(self, code="-", size="-"):
        clean = lambda s: "".join(c if c.isprintable() and c not in '"\\' else "?" for c in str(s))  # noqa: E731
        ua = self.headers.get("User-Agent", "-") if getattr(self, "headers", None) else "-"
        now = datetime.datetime.now(datetime.timezone.utc).strftime("%d/%b/%Y:%H:%M:%S +0000")
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(f'{self.client_address[0]} - - [{now}] "{clean(self.requestline)[:1000]}" {int(code)} 0 "-" "{clean(ua)[:300]}"\n')

    def log_message(self, *a):
        pass


s = ThreadingHTTPServer(("0.0.0.0", 80), H)
os.setgroups([])                 # 開好 80 埠就改用沒有權限的帳號
os.setgid(65534)
os.setuid(65534)
s.serve_forever()
