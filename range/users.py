"""模擬正常使用者：從入口網站開關。只連弱點網站，不做攻擊。標準函式庫。

目的是讓靶場不只有攻擊流量，才能看藍隊會不會誤報、誤擋。行為是簡化的模型，不是真人紀錄：
- 11 位一般使用者：看首頁、商品、搜尋、訂單，偶爾打錯網址。
- 1 位管理員：會用正確帳密進後台，偶爾打錯密碼。這是合法的登入，藍隊若告警就是誤報。
每位使用者有自己的來源 IP（10.77.0.101～112），研究時用 IP 就能標記為正常。
"""
import base64
import fcntl
import http.client
import json
import os
import random
import socket
import struct
import threading
import time

HOST, PORT = os.getenv("USERS_TARGET", "10.77.0.22"), int(os.getenv("USERS_PORT", "8080"))
SHOP = os.getenv("USERS_SHOP", "10.77.0.21")
SWITCH = os.getenv("USERS_SWITCH", "/switch/users.json")
IPS = [f"10.77.0.{n}" for n in range(101, 113)]
NIC = os.getenv("USERS_NIC", "eth0")
SPEED = float(os.getenv("USERS_SPEED", "1"))          # 測試時加速
AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36 Edg/140.0.0.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Safari/605.1.15",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Mobile/15E148 Safari/604.1",
]
WORDS = ["棧板", "紙箱", "膠帶", "推車", "貨架", "標籤", "手套", "封箱機"]
GOOD, BAD = "admin:admin123", ["admin:admin132", "admin:Admin123", "admin:admin12"]


def add_ip(i, ip):
    """在自己的網卡加一個位址，讓每位使用者有自己的來源 IP。"""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    name = f"{NIC}:{i}".encode()
    fcntl.ioctl(s, 0x8916, struct.pack("16sHH4s8x", name, socket.AF_INET, 0, socket.inet_aton(ip)).ljust(40, b"\0"))
    fcntl.ioctl(s, 0x891C, struct.pack("16sHH4s8x", name, socket.AF_INET, 0, socket.inet_aton("255.255.255.0")).ljust(40, b"\0"))


def is_on():
    try:
        with open(SWITCH, encoding="utf-8") as f:
            return json.load(f).get("on") is True
    except (OSError, ValueError, AttributeError):
        return False


class User:
    def __init__(self, ip, admin=False):
        self.ip, self.admin, self.r = ip, admin, random.Random()
        self.ua, self.last = self.r.choice(AGENTS), ""

    def shop(self, path, body=None):
        """逛購物網站：和瀏覽器打開頁面時發出的請求相同。"""
        c = http.client.HTTPConnection(SHOP, 3000, timeout=8, source_address=(self.ip, 0))
        try:
            h = {"User-Agent": self.ua, "Referer": f"http://{SHOP}:3000/"}
            c.request("POST" if body else "GET", path, body and json.dumps(body), h | ({"Content-Type": "application/json"} if body else {}))
            r = c.getresponse()
            r.read(1 << 22)
            return r.status
        except OSError:
            return 0
        finally:
            c.close()

    def shop_session(self):
        from urllib.parse import quote
        r = self.r
        for p in ("/", "/rest/admin/application-version", "/rest/languages", "/api/Quantitys/", "/rest/products/search?q="):
            if self.shop(p) == 403:
                return
        for _ in range(r.randint(2, 8)):
            if not is_on():
                return
            self.think(9)
            x = r.random()
            if x < 0.6:
                n = r.randint(1, 30)
                self.shop(f"/rest/products/{n}/reviews")
            elif x < 0.9:
                self.shop("/rest/products/search?q=" + quote(r.choice(["apple", "juice", "lemon", "banana", "mug"])))
            else:                                     # 忘記密碼
                self.shop("/rest/user/login", {"email": f"user{r.randint(1, 50)}@example.com", "password": "forgot"})

    def get(self, path, auth=None):
        h = {"User-Agent": self.ua, "Accept-Language": "zh-TW,zh;q=0.9"}
        if self.last:
            h["Referer"] = f"http://{HOST}:{PORT}{self.last}"
        if auth:
            h["Authorization"] = "Basic " + base64.b64encode(auth.encode()).decode()
        c = http.client.HTTPConnection(HOST, PORT, timeout=5, source_address=(self.ip, 0))
        try:
            c.request("GET", path, headers=h)
            r = c.getresponse()
            r.read(1 << 16)
            self.last = path.split("?")[0]
            return r.status
        except OSError:
            return 0
        finally:
            c.close()

    def think(self, median):
        time.sleep(min(self.r.lognormvariate(0, 0.8) * median, median * 8) / SPEED)

    def session(self):
        from urllib.parse import quote
        r = self.r
        if self.get("/") == 403:                      # 被封鎖了：真人會放棄，過一陣子再試
            return
        self.get("/static/style.css")
        self.get("/favicon.ico")
        if self.admin and r.random() < 0.5:
            self.think(4)
            code = self.get("/admin")
            if code == 401 and r.random() < 0.3:
                self.think(5)
                self.get("/admin", r.choice(BAD))
            self.think(5)
            self.get("/admin", GOOD)
        for _ in range(r.randint(2, 9)):
            if not is_on():
                return
            self.think(9)
            x = r.random()
            if x < 0.45:
                self.get(f"/products/{r.randint(1, 40)}")
            elif x < 0.65:
                self.get("/products?page=" + str(r.randint(1, 4)))
            elif x < 0.80:
                self.get("/search?q=" + quote(r.choice(WORDS)))
            elif x < 0.92:
                self.get("/orders")
            elif x < 0.97:
                self.get("/about")
            else:
                self.get(r.choice(["/product/3", "/order", "/produts", "/help"]))    # 打錯或舊連結

    def loop(self):
        time.sleep(self.r.uniform(0, 60) / SPEED)
        while True:
            if is_on():
                self.shop_session() if self.r.random() < 0.4 else self.session()
                self.think(120)
            else:
                time.sleep(3)


def main():
    for i, ip in enumerate(IPS):
        try:
            add_ip(i + 1, ip)
        except OSError as e:
            raise SystemExit(f"加不了來源位址 {ip}：{e}")      # 不退回共用 IP，否則標記會錯
    users = [User(ip, admin=(i == 0)) for i, ip in enumerate(IPS)]
    for u in users:
        threading.Thread(target=u.loop, daemon=True).start()
    print(f"{len(users)} 位模擬使用者就緒", flush=True)
    while True:
        time.sleep(3600)


if __name__ == "__main__":
    main()
