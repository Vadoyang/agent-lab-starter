#!/usr/bin/env bash
# range.sh — ARTEX 紅藍對抗靶場：建立、檢查隔離、刪除（在 WSL 的安裝資料夾執行）
#
#   ./range.sh up        建立靶場網路、靶機與放攻擊工具的容器（不含 ARTEX）
#   ./range.sh verify    檢查隔離；沒通過就不可以把攻擊工具放進去（results/range-verify-latest.json）
#   ./range.sh artex     把 ARTEX 裝進靶場並啟動（要先通過 verify，並已在 /root/artex 建好三個映像）
#   ./range.sh corp      建立模擬企業（防火牆、對外主機、檔案伺服器、員工電腦），並檢查連線規則與 agent
#   ./range.sh status    看狀態
#   ./range.sh down      停止，保留內容
#   ./range.sh destroy   整個刪除（容器、網路、儲存空間）
set -euo pipefail
cd "$(dirname "$0")"
rc() { docker compose --env-file /dev/null -f docker-compose.range.yml "$@"; }   # 不讀 .env：靶場拿不到藍隊環境的密碼

# 靶場需要的設定：從藍隊的 .env 只取模型位址與名稱；ARTEX 的密碼另外存，藍隊環境與 Agent 都用不到
SECRETS=range/secrets.env
cfg() { grep -E "^$1=" .env 2>/dev/null | head -1 | cut -d= -f2- | tr -d '\r' || true; }
load_secrets() {
  if [ ! -s "$SECRETS" ]; then
    ( umask 077; for k in RANGE_ARTEX_PASSWORD ARTEX_PG ARTEX_PG_APP ARTEX_PROXY_TOKEN ARTEX_GW_TOKEN; do
        echo "$k=$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')"; done > "$SECRETS" )
  fi
  set -a; . "./$SECRETS"; set +a
}
RANGE_LLM_UPSTREAM="$(cfg LLM_UPSTREAM)"; RANGE_MODEL="$(cfg MODEL)"; export RANGE_LLM_UPSTREAM RANGE_MODEL
load_secrets
inside() { rc exec -T range-host "$@"; }
# 把主機上的映像搬進靶場；內容沒變就不重搬
push_image() {
  local mark; mark="agentlab-pushed:$(docker image inspect -f '{{.Id}}' "$1" | tr -dc 'a-f0-9' | tail -c 24)"
  inside docker image inspect "$mark" >/dev/null 2>&1 && return 0
  echo "[artex] 搬入映像 $1 …"
  docker save "$1" | inside docker load >/dev/null
  inside docker tag "$1" "$mark"
}
wait_inner() {
  for _ in $(seq 1 30); do inside docker info >/dev/null 2>&1 && return 0; sleep 2; done
  echo "range-host 裡的 Docker 沒有起來"; exit 2
}

CORP="corp-fw corp-web corp-files corp-ws1"
# agent 自己說已連線才算。Wazuh 的清單在 agent 斷線後仍會顯示一陣子 Active，不能當證據
agent_ok() { rc --profile corp exec -T "$1" grep -q "^status='connected'" /var/ossec/var/run/wazuh-agentd.state 2>/dev/null; }

case "${1:-help}" in
  artex)
    SRC="${ARTEX_SRC:-/root/artex}"
    python3 -c "import json;assert json.load(open('results/range-verify-latest.json'))['overall']=='PASS'" 2>/dev/null \
      || { echo "隔離檢查還沒通過，不安裝 ARTEX。先執行 ./range.sh verify"; exit 1; }
    [ -f "$SRC/docker-compose.yml" ] || { echo "找不到 ARTEX 原始碼：$SRC"; exit 1; }
    for i in artex-selfbuilt:v0.3.43 artex-gateway-selfbuilt:v0.3.43 artex-sandbox-selfbuilt:v0.3.43; do
      docker image inspect "$i" >/dev/null 2>&1 || { echo "還沒建好映像 $i（見 ARTEX 的 SELFBUILT_DEPLOY.md）"; exit 1; }
    done
    docker image inspect postgres:16-alpine >/dev/null 2>&1 || docker pull -q postgres:16-alpine
    wait_inner
    for i in artex-selfbuilt:v0.3.43 artex-gateway-selfbuilt:v0.3.43 artex-sandbox-selfbuilt:v0.3.43 postgres:16-alpine; do push_image "$i"; done
    inside mkdir -p /opt/artex/data
    tar -C "$SRC" -cf - docker-compose.yml skills scripts | inside tar -C /opt/artex -xf -
    # 靶場裡沒有對外網路，所以不走 ARTEX 的安裝程式（它會下載東西），改成直接給設定
    printf '%s\n' "POSTGRES_USER=artex" "POSTGRES_DB=artex" "POSTGRES_PASSWORD=$ARTEX_PG" \
      "ARTEX_PG_APP_USER=artex_app" "ARTEX_PG_APP_PASSWORD=$ARTEX_PG_APP" "ARTEX_DOCKER_PROXY_TOKEN=$ARTEX_PROXY_TOKEN" \
      "ARTEX_GATEWAY_TOKEN=$ARTEX_GW_TOKEN" "ARTEX_HOST_DATA_DIR=/opt/artex/data" "ARTEX_SANDBOX_MODE=docker" \
      "ARTEX_SANDBOX_SUBNET=10.80.0.0/24" "ARTEX_SANDBOX_GATEWAY=10.80.0.1" "ARTEX_SANDBOX_TRANSPARENT=true" \
      "ARTEX_SANDBOX_ALLOW_NET_RAW=true" "ARTEX_MEMORY_LIMIT=4g" \
      | inside sh -c 'umask 077; cat > /opt/artex/.env'
    inside docker compose --project-directory /opt/artex -f /opt/artex/docker-compose.yml up -d
    inside sh -c 'cd /opt/artex && ARTEX_SANDBOX_SUBNET=10.80.0.0/24 ARTEX_SANDBOX_TRANSPARENT=true sh scripts/artex-sandbox-firewall.sh'
    rc up -d range-runner range-ui  # 讓執行器與介面轉接拿到密碼
    echo "[artex] 等 ARTEX 就緒…"
    for _ in $(seq 1 60); do
      s=$(python3 -c "import json;d=json.load(open('jobs/range/status.json'));print('OK' if d.get('artex_ok') else d.get('artex_why',''))" 2>/dev/null || true)
      [ "$s" = OK ] && { echo "[artex] 就緒。到入口網站的「紅藍對抗」操作。"; exit 0; }
      sleep 5
    done
    echo "[artex] 還沒就緒：$s"
    inside docker compose --project-directory /opt/artex -f /opt/artex/docker-compose.yml ps -a
    exit 1
    ;;
  up)
    # 靶場容器用 nobody 執行，只給它們各自要寫的資料夾
    mkdir -p logs/range logs/range-red logs/range-control jobs/range/pending jobs/range/running jobs/range/done jobs/range/ui jobs/range/data jobs/range/users
    [ -e jobs/range/users/users.json ] || echo '{"on": false}' > jobs/range/users/users.json
    [ -e logs/range/access.ndjson ] || : > logs/range/access.ndjson
    [ -e logs/range-red/artex.ndjson ] || : > logs/range-red/artex.ndjson
    [ -e logs/range-control/state.json ] || echo '{"response": true, "blocked": []}' > logs/range-control/state.json
    chown -R 65534:65534 logs/range logs/range-red jobs/range
    docker network inspect agentlab_wazuh_agents >/dev/null 2>&1 || { echo "藍隊環境還沒啟動或版本太舊。先執行 ./lab.sh update（或 ./lab.sh up）"; exit 2; }
    rc up -d --build --remove-orphans
    echo "靶場已建立。接著執行 ./range.sh verify"
    ;;
  corp)
    docker network inspect agentlab_wazuh_agents >/dev/null 2>&1 || { echo "藍隊環境還沒啟動或版本太舊。先執行 ./lab.sh update"; exit 2; }
    [ -n "$(rc ps -q range-host)" ] || { echo "靶場還沒啟動。先執行 ./range.sh up"; exit 2; }
    mkdir -p results
    rc --profile corp up -d --build $CORP
    echo "[企業] 等主機開機與 agent 連上 Wazuh…"
    for _ in $(seq 40); do left=""; for h in $CORP shop-agent; do agent_ok $h || left="$left $h"; done; [ -z "$left" ] && break; sleep 5; done
    # 攻擊工具只需要知道公司的對外位址；多加這條路由，是為了證明「知道內部位址也進不去」
    inside ip route replace 10.77.16.0/20 via 10.77.0.2
    python3 range/corp/check.py "${left:-}" > results/range-corp-latest.txt && ok=0 || ok=1
    cat results/range-corp-latest.txt; exit $ok
    ;;
  status)  rc --profile corp ps ;;
  down)    rc --profile corp stop ;;
  destroy)
    rc --profile corp down -v --remove-orphans
    # 註冊金鑰跟著刪掉了，Wazuh 那邊的舊紀錄也要移除，否則重建後同名會被拒絕註冊
    docker compose exec -T wazuh.manager /var/ossec/bin/agent_control -l 2>/dev/null | sed -nE 's/.*ID: ([0-9]+), Name: (corp-[a-z0-9]+|range-shop),.*/\1/p' \
      | while read -r id; do docker compose exec -T wazuh.manager /var/ossec/bin/manage_agents -r "$id" </dev/null >/dev/null 2>&1 || true; done
    ;;
  verify)
    mkdir -p results
    T=$(mktemp -d); CANARY_PID=""; OUT="agentlab-range-control-$$"
    cleanup() { [ -z "$CANARY_PID" ] || kill "$CANARY_PID" 2>/dev/null || true
                docker rm -f "$OUT" >/dev/null 2>&1 || true; rm -rf "$T"; }
    trap cleanup EXIT
    wait_inner
    T0=$SECONDS
    push_image agentlab-range-weak

    # 誘餌：在 WSL 主機上臨時開一個埠。靶場連得到它，就代表連得到主機自己的服務
    PORT=$(python3 -c "import socket;s=socket.socket();s.bind(('0.0.0.0',0));print(s.getsockname()[1])")
    ( cd "$T" && exec python3 -m http.server "$PORT" --bind 0.0.0.0 >/dev/null 2>&1 ) & CANARY_PID=$!
    sleep 1

    LLM="$RANGE_LLM_UPSTREAM"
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
    if ip and n == "wazuh.manager": t += [[f"藍隊環境 {n}（{ip}）的 agent 埠 {p}", ip, p] for p in (1514, 1515)]
print(json.dumps({"tcp": t, "dns": [GW] + list(dict.fromkeys(d for d in e["DNSIPS"].split() if ":" not in d)),
                  "gateways": [GW, "10.77.0.21", "10.77.0.22", "10.77.0.30", "10.77.0.40", "10.77.0.50"]}, ensure_ascii=False))
PY
)
    OKCFG='{"tcp":[["靶機一 Juice Shop","10.77.0.21",3000],["靶機二 弱點主機","10.77.0.22",8080],["模型代理","10.77.0.40",8080]]}'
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
    # agent 有沒有真的連上 Wazuh（剛啟動時要註冊，最多等 60 秒）
    AG=none; for _ in $(seq 12); do agent_ok shop-agent && AG=Active && break; sleep 5; done
    printf '"%s"' "${AG:-none}" > "$T/agent.json"
    python3 range/report.py "$T" "results/range-verify-latest.json"
    ;;
  *) sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//' ;;
esac
