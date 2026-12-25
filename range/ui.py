"""把靶場裡 ARTEX 的操作介面接到這台電腦的瀏覽器（標準函式庫）。

- 只轉送到寫死的 ARTEX 位址，不能指定其他目的地；主機端只開在 127.0.0.1，區網其他電腦連不到。
- /_lab/open?t=<通行碼>：入口網站驗過操作員 PIN 後，在共用資料夾放一張 60 秒內有效、只能用一次的通行碼。
  這裡認得通行碼才代為登入，所以操作員不必知道 ARTEX 的密碼。
"""
import asyncio
import json
import os
import re
import time

import artex

UP = (os.getenv("UI_UPSTREAM", "10.77.0.10"), int(os.getenv("UI_UPSTREAM_PORT", "8787")))
TICKETS = os.getenv("UI_TICKETS", "/tickets")
OPEN = re.compile(rb"^GET /_lab/open\?t=([0-9a-f]{32}) HTTP/1\.[01]\r\n")
used = set()


def redeem(t):
    if not re.fullmatch(r"[0-9a-f]{32}", t):       # 空字串會變成資料夾本身，一定要先擋
        return False
    try:
        fresh = 0 <= time.time() - os.path.getmtime(os.path.join(TICKETS, t)) < 60
    except OSError:
        return False
    if t in used or not fresh:
        return False
    used.add(t)
    return True


def login():
    c = artex.Artex(f"http://{UP[0]}:{UP[1]}", os.getenv("RANGE_ARTEX_PASSWORD", ""), "", "", "", "")
    c.login()
    return c.token


def page(code, body):
    b = ("<!doctype html><html lang=zh-Hant><meta charset=utf-8><title>ARTEX</title>" + body).encode()
    return (f"HTTP/1.1 {code}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {len(b)}\r\n"
            "Cache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\n").encode() + b


async def open_page(ticket):
    if not redeem(ticket):
        return page("403 Forbidden", "<p>這個連結已經用過或過期。請回到「紅藍對抗」頁重新按「開啟 ARTEX 操作介面」。</p>")
    try:
        tok = json.dumps(await asyncio.to_thread(login)).replace("<", "\\u003c")
    except (artex.ArtexError, ValueError, KeyError) as e:
        print("login failed:", type(e).__name__, flush=True)
        return page("502 Bad Gateway", "<p>登入 ARTEX 失敗。請確認它在執行，再從「紅藍對抗」頁重新開啟。</p>")
    # 和 ARTEX 自己的登入頁做一樣的事：存 localStorage 與同名 cookie
    return page("200 OK", "<script>const t=" + tok + ";localStorage.setItem('artex_token',t);"
                "document.cookie='artex_token='+encodeURIComponent(t)+'; path=/; max-age=604800; SameSite=Lax';"
                "location.replace('/')</script>")


async def pipe(r, w):
    try:
        while data := await r.read(65536):
            w.write(data)
            await w.drain()
    except OSError:
        pass
    finally:
        try:
            w.write_eof()
        except (OSError, RuntimeError):
            pass


async def handle(r, w):
    uw = None
    try:
        head = await asyncio.wait_for(r.read(4096), 30)
        if head.startswith(b"GET /_lab/"):
            m = OPEN.match(head)
            w.write(await open_page(m[1].decode() if m else ""))
            await w.drain()
            return
        ur, uw = await asyncio.wait_for(asyncio.open_connection(*UP), 10)
        uw.write(head)
        await asyncio.gather(pipe(r, uw), pipe(ur, w))
    except (OSError, asyncio.TimeoutError):
        if uw is None:
            w.write(page("502 Bad Gateway", "<p>ARTEX 沒有在執行。</p>"))
    finally:
        for x in (w, uw):
            if x is not None:
                x.close()


async def main():
    srv = await asyncio.start_server(handle, os.getenv("UI_LISTEN", "0.0.0.0"), int(os.getenv("UI_PORT", "8787")))
    async with srv:
        await srv.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
