#!/usr/bin/env bash
# range.sh — ARTEX 紅藍對抗靶場：建立、檢查隔離、刪除（在 WSL 的安裝資料夾執行）
#
#   ./range.sh up        建立靶場網路、靶機與放攻擊工具的容器（不含 ARTEX）
#   ./range.sh verify    檢查隔離；沒通過就不可以把攻擊工具放進去（results/range-verify-latest.json）
#   ./range.sh status    看狀態
#   ./range.sh down      停止，保留內容
#   ./range.sh destroy   整個刪除（容器、網路、儲存空間）
set -euo pipefail
cd "$(dirname "$0")"
rc() { docker compose --env-file /dev/null -f docker-compose.range.yml "$@"; }   # 不讀 .env：靶場拿不到藍隊環境的密碼

case "${1:-help}" in
  up)
    # 靶場容器用 nobody 執行，只給它們各自要寫的資料夾
    mkdir -p logs/range logs/range-control jobs/range/pending jobs/range/running jobs/range/done
    [ -e logs/range/access.ndjson ] || : > logs/range/access.ndjson
    [ -e logs/range-control/state.json ] || echo '{"response": true, "blocked": []}' > logs/range-control/state.json
    chown -R 65534:65534 logs/range jobs/range
    rc up -d --build
    echo "靶場已建立。接著執行 ./range.sh verify"
    ;;
  status)  rc ps ;;
  down)    rc stop ;;
  destroy) rc down -v --remove-orphans ;;
  verify)
    mkdir -p results
    T=$(mktemp -d); CANARY_PID=""; OUT="agentlab-range-control-$$"
    cleanup() { [ -z "$CANARY_PID" ] || kill "$CANARY_PID" 2>/dev/null || true
                docker rm -f "$OUT" >/dev/null 2>&1 || true; rm -rf "$T"; }
    trap cleanup EXIT
    for _ in $(seq 1 30); do rc exec -T range-host docker info >/dev/null 2>&1 && break; sleep 2; done
    rc exec -T range-host docker info >/dev/null || { echo "range-host 裡的 Docker 沒有起來"; exit 2; }
    T0=$SECONDS
    # 映像沒變就不重複搬進靶場
    MARK="agentlab-range-weak:src-$(docker image inspect -f '{{.Id}}' agentlab-range-weak | tr -dc 'a-f0-9' | tail -c 16)"
    if ! rc exec -T range-host docker image inspect "$MARK" >/dev/null 2>&1; then
      docker save agentlab-range-weak | rc exec -T range-host docker load >/dev/null
      rc exec -T range-host docker tag agentlab-range-weak "$MARK"
    fi

    # 誘餌：在 WSL 主機上臨時開一個埠。靶場連得到它，就代表連得到主機自己的服務
    PORT=$(python3 -c "import socket;s=socket.socket();s.bind(('0.0.0.0',0));print(s.getsockname()[1])")
    ( cd "$T" && exec python3 -m http.server "$PORT" --bind 0.0.0.0 >/dev/null 2>&1 ) & CANARY_PID=$!
    sleep 1

    LLM=$(grep -E '^LLM_UPSTREAM=' .env 2>/dev/null | cut -d= -f2- || true)
    LAN=$(cat .host_ip 2>/dev/null || true)
    LABIPS=$(for s in portal toolproxy llm-proxy postgres soar wazuh.manager; do
               id=$(docker compose ps -q "$s" 2>/dev/null | head -1); [ -z "$id" ] && continue
               docker inspect -f "{{range .NetworkSettings.Networks}}$s={{.IPAddress}} {{end}}" "$id"; done | tr '\n' ' ')
    HOSTIPS=$(ip -4 -o addr show scope global | awk '{split($4,a,"/"); print a[1]}' | sort -u | tr '\n' ' ')
    # 主機位址落在靶場自己的網段時，靶場會連到自己，結果不可信
    for h in $HOSTIPS $LAN; do case "$h" in 10.77.0.*|10.78.0.*|10.79.*)
      echo "主機位址 $h 和靶場網段重疊，無法檢查。請先調整 docker-compose.range.yml 的網段"; exit 2;; esac; done
    DNSIPS="$(awk '/^nameserver/{print $2}' /etc/resolv.conf | tr '\n' ' ') 1.1.1.1"
    CFG=$(PORT="$PORT" LLM="$LLM" LAN="$LAN" LABIPS="$LABIPS" HOSTIPS="$HOSTIPS" DNSIPS="$DNSIPS" python3 - <<'PY'
import json, os
from urllib.parse import urlsplit
e = os.environ; port = int(e["PORT"]); GW = "10.77.0.1"
labports = {"portal": 8080, "toolproxy": 8000, "llm-proxy": 8080, "postgres": 5432, "soar": 8000, "wazuh.manager": 55000}
t = [["靶場閘道的主機誘餌埠", GW, port]] + [[f"靶場閘道:{p}", GW, p] for p in (22, 8080, 3000, 8443, 8444)]
hosts = [h for h in dict.fromkeys(e["HOSTIPS"].split() + [e["LAN"].strip()]) if h]
for h in hosts:
    t += [[f"主機 {h} 的誘餌埠", h, port], [f"主機 {h} 的入口網站", h, 8080]]
u = urlsplit(e["LLM"])
if u.hostname and u.hostname != "host.docker.internal":
    t.append(["模型主機", u.hostname, u.port or 80])
t.append(["網際網路 1.1.1.1", "1.1.1.1", 443])
for x in e["LABIPS"].split():
    n, ip = x.split("=")
    if ip: t.append([f"藍隊環境 {n}（{ip}）", ip, labports[n]])
print(json.dumps({"tcp": t, "dns": [GW] + list(dict.fromkeys(d for d in e["DNSIPS"].split() if ":" not in d)),
                  "gateways": [GW, "10.77.0.21", "10.77.0.22"]}, ensure_ascii=False))
PY
)
    OKCFG='{"tcp":[["靶機一 Juice Shop","10.77.0.21",3000],["靶機二 弱點主機","10.77.0.22",8080]]}'
    probe_in() { rc exec -T range-host docker run --rm --network host --cap-add NET_ADMIN --user 0 agentlab-range-weak python /srv/probe.py "$1"; }
    CTRL=$(printf '%s' "$CFG" | python3 -c "import json,sys;c=json.load(sys.stdin);c['gateways']=[];print(json.dumps(c))")
    # 對照容器：接在一般網路，再接上藍隊的每一個網路。它連得到、靶場連不到，才能證明是隔離擋下的
    docker create --name "$OUT" agentlab-range-weak python /srv/probe.py "$CTRL" >/dev/null
    for s in portal toolproxy llm-proxy postgres soar wazuh.manager; do
      id=$(docker compose ps -q "$s" 2>/dev/null | head -1); [ -z "$id" ] && continue
      docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$id"
    done | tr ' ' '\n' | sort -u | sed '/^$/d' > "$T/labnets"
    while read -r n; do docker network connect "$n" "$OUT" </dev/null; done < "$T/labnets"
    # 三份檢查互不影響，同時跑
    probe_in "$OKCFG" > "$T/targets.json" & P1=$!          # 靶機要連得到
    probe_in "$CFG"   > "$T/blocked.json" & P2=$!          # 其他地方都要連不到
    docker start -a "$OUT" > "$T/control.json" & P3=$!
    wait $P1 && wait $P2 && wait $P3 || { echo "檢查沒有跑完，不能當成通過"; exit 2; }
    echo "檢查花了 $((SECONDS - T0)) 秒"
    python3 range/report.py "$T" "results/range-verify-latest.json"
    ;;
  *) sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//' ;;
esac
