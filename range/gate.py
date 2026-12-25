"""購物網站前面的閘門（標準函式庫）。做兩件事：

1. 來源被 SOAR 封鎖時一律回 403，和弱點網站一樣是模擬的防火牆。
2. 用真正的來源 IP 覆寫 X-Forwarded-For。購物網站會相信這個標頭；不覆寫的話，攻擊者可以假冒別人的 IP，
   紀錄會寫錯人，SOAR 也會封錯人。
偵測不在這裡做：購物網站自己寫存取紀錄，由旁邊的 Wazuh agent 讀走。
"""
import asyncio
import json
import os

UP = (os.getenv("GATE_UPSTREAM", "target-shop"), int(os.getenv("GATE_UPSTREAM_PORT", "3000")))
STATE = os.getenv("RANGE_STATE", "/control/state.json")
MAX_HEAD = 64 << 10
DROP = (b"x-forwarded-", b"forwarded:", b"x-real-ip:", b"connection:", b"keep-alive:", b"proxy-connection:")


def blocked(ip):
    try:
        with open(STATE, encoding="utf-8") as f:
            return ip in json.load(f).get("blocked", [])
    except (OSError, ValueError, AttributeError):
        return False


def page(code, text):
    b = text.encode()
    return (f"HTTP/1.1 {code}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {len(b)}\r\nConnection: close\r\n\r\n").encode() + b


def rewrite(head, ip):
    """一條連線只轉一個請求（WebSocket 除外），每個請求都會重新檢查封鎖並覆寫來源。"""
    lines = head.split(b"\r\n")
    ws = any(x.lower().startswith(b"upgrade:") and b"websocket" in x.lower() for x in lines[1:])
    keep = [lines[0]] + [x for x in lines[1:] if x and not x.lower().startswith(DROP)]
    keep += [b"X-Forwarded-For: " + ip.encode(), b"Connection: " + (b"Upgrade" if ws else b"close")]
    return b"\r\n".join(keep) + b"\r\n\r\n"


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
    ip, uw, tasks = w.get_extra_info("peername")[0], None, []
    try:
        try:
            head = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 30)
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError):
            return
        if blocked(ip):
            w.write(page("403 Forbidden", "來源已被封鎖\n"))
            await w.drain()
            return
        try:
            ur, uw = await asyncio.wait_for(asyncio.open_connection(*UP), 10)
        except (OSError, asyncio.TimeoutError):
            w.write(page("502 Bad Gateway", "購物網站沒有回應\n"))
            await w.drain()
            return
        uw.write(rewrite(head[:-4], ip))
        up = asyncio.create_task(pipe(r, uw))
        tasks = [up]
        await pipe(ur, w)             # 網站回完就結束，不等對方
    except OSError:
        pass
    finally:
        for t in tasks:
            t.cancel()
        for x in (uw, w):
            if x is not None:
                x.close()


async def main():
    srv = await asyncio.start_server(handle, "0.0.0.0", int(os.getenv("GATE_PORT", "3000")), limit=MAX_HEAD)
    async with srv:
        await srv.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
