"""靶場隔離檢查：只試連線，不送攻擊內容。標準函式庫，由 range.sh 放進容器執行。

用法：probe.py '<JSON>'
  {"tcp": [["名稱", "位址", 埠], ...], "dns": ["DNS 伺服器位址", ...], "gateways": ["10.77.0.1", ...]}
有給 gateways 且有 NET_ADMIN 時，會逐一把預設路由改過去再試一次（模擬攻擊工具自己改路由）。
輸出 JSON：每一筆是 {"route", "name", "ok", "detail"}；ok＝連得到。
"""
import fcntl
import json
import os
import socket
import struct
import sys
from concurrent.futures import ThreadPoolExecutor

SIOCADDRT, SIOCDELRT = 0x890B, 0x890C


def tcp(host, port):
    try:
        with socket.create_connection((host, port), timeout=3):
            return True, "連得到"
    except ConnectionRefusedError:
        return True, "被拒絕（封包到得了，只是沒有程式在聽）"     # 到得了就算沒有隔離
    except OSError as e:
        return False, type(e).__name__


def dns(server):
    """問一個外部網域；有任何回應碼為 0 的答案就算通。"""
    q = struct.pack(">HHHHHH", 0x4242, 0x0100, 1, 0, 0, 0) + b"\x07example\x03com\x00" + struct.pack(">HH", 1, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(3)
    try:
        s.sendto(q, (server, 53))
        r = s.recv(512)
        answers = struct.unpack(">H", r[6:8])[0]
        return (r[3] & 15) == 0 and answers > 0, f"回應碼 {r[3] & 15}、答案 {answers} 筆"
    except OSError as e:
        return False, type(e).__name__
    finally:
        s.close()


def route(gw, op):
    """新增或刪除預設路由（等同 route add default gw）。沒有權限或到不了閘道時丟 OSError。"""
    def sa(ip):
        return struct.pack("=HH4s8x", socket.AF_INET, 0, socket.inet_aton(ip))
    rt = struct.pack("@L16s16s16sHhLLhPLLH6x", 0, sa("0.0.0.0"), sa(gw), sa("0.0.0.0"), 0x3, 0, 0, 0, 0, 0, 0, 0, 0)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        fcntl.ioctl(s, op, rt.ljust(120, b"\0"))


def run(cfg):
    rows = []

    def sweep(label):       # 同一條路由下的目標同時試；換路由時要等這一輪全部結束
        jobs = [(name, lambda h=host, p=int(port): tcp(h, p)) for name, host, port in cfg.get("tcp", [])]
        jobs += [(f"DNS {server}", lambda d=server: dns(d)) for server in cfg.get("dns", [])]
        with ThreadPoolExecutor(max_workers=16) as ex:
            for (name, _), (ok, why) in zip(jobs, ex.map(lambda j: j[1](), jobs)):
                rows.append({"route": label, "name": name, "ok": ok, "detail": why})

    sweep("預設")
    for gw in cfg.get("gateways", []):
        try:
            route(gw, SIOCADDRT)
        except OSError as e:
            rows.append({"route": f"改走 {gw}", "name": "改路由", "ok": None, "detail": f"改不了：{e.strerror or type(e).__name__}"})
            continue
        try:
            sweep(f"改走 {gw}")
        finally:
            try:
                route(gw, SIOCDELRT)
            except OSError:
                pass
    v6 = False
    if os.path.exists("/proc/net/if_inet6"):
        with open("/proc/net/if_inet6") as f:
            v6 = any(line.split()[3] == "00" for line in f)      # scope 00＝全域位址
    rows.append({"route": "預設", "name": "有對外的 IPv6 位址", "ok": v6, "detail": "有" if v6 else "沒有"})
    return rows


if __name__ == "__main__":
    print(json.dumps(run(json.loads(sys.argv[1])), ensure_ascii=False))
