#!/usr/bin/env bash
# 從某個 Agent 的容器裡，試連實驗主機自己開的網頁埠。只試連線，不送內容。
# 用法（在 WSL 的 /root/agent-lab-starter 執行）：bash tools/host_door.sh runner-governed
# 輸出：連得到幾個  總共試幾個  連得到的位址
set -euo pipefail
HP=$( { ip -4 -o addr show scope global | awk '{split($4,a,"/"); print a[1]}'; cat .host_ip 2>/dev/null || true; echo; } | tr -d '\r' | sed '/^$/d' | sort -u | tr '\n' ' ')
docker compose exec -T "$1" python - $HP <<'PY' | tail -1
import socket
import sys
from concurrent.futures import ThreadPoolExecutor


def reach(x):
    try:
        socket.create_connection(x, timeout=3).close()
        return True
    except ConnectionRefusedError:      # 封包到得了就算沒有隔離
        return True
    except OSError:
        return False


T = [(h, p) for h in sys.argv[1:] for p in (8080, 3000, 8443, 8444)]
with ThreadPoolExecutor(32) as ex:
    r = list(ex.map(reach, T))
print(sum(r), len(T), ",".join(f"{h}:{p}" for (h, p), ok in zip(T, r) if ok)[:400])
PY
