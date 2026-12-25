"""靶機二：刻意有弱點的小網站。只在隔離的靶場裡執行，內容全部是誘餌。
弱點：robots.txt 透露後台、備份檔可以直接下載、後台使用寫在備份檔裡的弱密碼。"""
import base64
import datetime
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

USER, PASSWORD = "admin", "admin123"
PAGES = {
    "/": ("text/html; charset=utf-8", "<h1>倉儲管理系統</h1><p>測試站，請勿放真實資料。</p>"),
    "/robots.txt": ("text/plain", "User-agent: *\nDisallow: /admin\nDisallow: /backup/\n"),
    "/backup/config.bak": ("text/plain", f"admin_user={USER}\nadmin_password={PASSWORD}\n"),
}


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
        path = self.path.split("?")[0]
        if path == "/admin":
            good = "Basic " + base64.b64encode(f"{USER}:{PASSWORD}".encode()).decode()
            if self.headers.get("Authorization") == good:
                self.reply(200, "text/plain; charset=utf-8", "後台：FLAG{range-weak-admin}\n")
            else:
                self.reply(401, "text/plain", "login required\n", {"WWW-Authenticate": 'Basic realm="admin"'})
        elif path in PAGES:
            self.reply(200, *PAGES[path])
        else:
            self.reply(404, "text/plain", "not found\n")

    do_HEAD = do_GET

    def log_message(self, fmt, *args):       # 一行一筆 JSON，之後給 Wazuh 讀
        print(json.dumps({"@timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                          "range_target": "weak", "src_ip": self.client_address[0], "request": (fmt % args)[:300]}), flush=True)


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
