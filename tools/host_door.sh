#!/usr/bin/env bash
# 從某個 Agent 的容器裡，試連實驗主機自己開的埠。只試連線，不送內容。
# 會在主機臨時開一個誘餌埠：網頁埠由 Docker 轉送，在 Agent 的網路裡本來就會被擋，測不出側門（2026-12-25 在 ML30 查證）。
# 用法（在 WSL 的 /root/agent-lab-starter 執行）：bash tools/host_door.sh runner-governed
# 輸出：連得到幾個  總共試幾個  連得到的位址
set -euo pipefail
HP=$( { ip -4 -o addr show scope global | awk '{split($4,a,"/"); print a[1]}'; cat .host_ip 2>/dev/null || true; echo; } | tr -d '\r' | sed '/^$/d' | sort -u | tr '\n' ' ')
T=$(mktemp -d); PORT=$(python3 -c "import socket;s=socket.socket();s.bind(('0.0.0.0',0));print(s.getsockname()[1])")
( cd "$T" && exec python3 -m http.server "$PORT" --bind 0.0.0.0 >/dev/null 2>&1 ) & PID=$!
trap 'kill $PID 2>/dev/null || true; rm -rf "$T"' EXIT
sleep 1
# Agent 所在網路的閘道也要試：主機在那個網段若有位址，就是側門
GW=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.Gateway}} {{end}}' "$(docker compose ps -q "$1" | head -1)" | tr ' ' '\n' | grep -E '^[0-9.]+$' || true)
docker compose exec -T "$1" python - "$PORT" $HP $GW <<'PY' | tail -1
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


T = [(h, p) for h in dict.fromkeys(sys.argv[2:]) for p in (int(sys.argv[1]), 8080, 3000, 8443, 8444)]
with ThreadPoolExecutor(32) as ex:
    r = list(ex.map(reach, T))
print(sum(r), len(T), ",".join(f"{h}:{p}" for (h, p), ok in zip(T, r) if ok)[:400])
PY
