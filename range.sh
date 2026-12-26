#!/usr/bin/env bash
# range.sh — ARTEX 紅藍對抗靶場：建立、檢查隔離、刪除（在 WSL 的安裝資料夾執行）
#
#   ./range.sh up        建立靶場網路、靶機與放攻擊工具的容器（不含 ARTEX）
#   ./range.sh verify    檢查隔離；沒通過就不可以把攻擊工具放進去（results/range-verify-latest.json）
#   ./range.sh artex     把 ARTEX 裝進靶場並啟動（要先通過 verify，並已在 /root/artex 建好三個映像）
#   ./range.sh corp      建立模擬企業（防火牆、對外主機、檔案伺服器、員工電腦），並檢查連線規則與 agent
#   ./range.sh win-install --accept-eula <ISO 資料夾>   自動安裝兩台 Windows（只做一次，1～3 小時，期間可上網）
#   ./range.sh win       啟動 Windows 並檢查；win-reset 還原成剛裝好的樣子；win-remove <主機> 刪掉重裝
#   ./range.sh archive <工作代號>   存下一場對抗的原始紀錄；compare <工作代號> 用新舊規則重放同一份紀錄比較差別
#   ./range.sh psirt     PSIRT 案例：啟動一個有已知弱點的示範產品，盤點套件、比對弱點、在 IRIS 開單；加 --update 先更新弱點資料庫
#   ./range.sh status    看狀態
#   ./range.sh down      停止，保留內容
#   ./range.sh destroy   整個刪除（容器、網路、儲存空間）
set -euo pipefail
cd "$(dirname "$0")"
rc() { docker compose --env-file /dev/null -f docker-compose.range.yml "$@"; }   # 不讀 .env：靶場拿不到藍隊環境的密碼

# 靶場需要的設定：從藍隊的 .env 只取模型位址、名稱與金鑰（金鑰只給 range-llm）；ARTEX 的密碼另外存，藍隊環境與 Agent 都用不到
SECRETS=range/secrets.env
cfg() { grep -E "^$1=" .env 2>/dev/null | head -1 | cut -d= -f2- | tr -d '\r' || true; }
load_secrets() {
  if [ ! -s "$SECRETS" ]; then
    ( umask 077; for k in RANGE_ARTEX_PASSWORD ARTEX_PG ARTEX_PG_APP ARTEX_PROXY_TOKEN ARTEX_GW_TOKEN; do
        echo "$k=$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')"; done > "$SECRETS" )
  fi
  set -a; . "./$SECRETS"; set +a
}
RANGE_LLM_UPSTREAM="$(cfg LLM_UPSTREAM)"; RANGE_LLM_KEY="$(cfg LLM_API_KEY)"; RANGE_LLM_PREFIX="$(cfg LLM_MODEL_PREFIX)"; RANGE_MODEL="$(cfg MODEL)"; export RANGE_LLM_UPSTREAM RANGE_LLM_KEY RANGE_LLM_PREFIX RANGE_MODEL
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
WIN="corp-dc corp-ws2"
# 註冊金鑰刪掉之後，Wazuh 那邊的舊紀錄也要移除，否則重建後同名會被拒絕註冊
drop_agents() {
  docker compose exec -T wazuh.manager /var/ossec/bin/agent_control -l 2>/dev/null </dev/null | sed -nE "s/.*ID: ([0-9]+), Name: ($1),.*/\\1/p" \
    | while read -r id; do docker compose exec -T wazuh.manager /var/ossec/bin/manage_agents -r "$id" </dev/null >/dev/null 2>&1 || true; done
}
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
  win-install)
    [ "${2:-}" = --accept-eula ] && [ -d "${3:-}" ] || { echo "用法：./range.sh win-install --accept-eula <ISO 資料夾>"
      echo "--accept-eula 代表你本人已閱讀並同意：Windows Server 2025 與 Windows 11 Enterprise 評估版的授權條款，"
      echo "以及 Sysmon 的授權條款（https://learn.microsoft.com/sysinternals/license-terms）。"; exit 1; }
    [ -e /dev/kvm ] || { echo "這台沒有 /dev/kvm，不能跑 Windows 虛擬機"; exit 2; }
    for k in WIN_ADMIN_PASSWORD WIN_LOCAL_PASSWORD; do
      grep -q "^$k=" "$SECRETS" || ( umask 077; echo "$k=Lab-$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')-Zq7" >> "$SECRETS" )
    done
    set -a; . "./$SECRETS"; set +a
    mkdir -p data/range-vm/tools; rc --profile win build corp-dc
    # Sysmon 直接從微軟下載，不放進 repo（授權不允許轉散布）。裝進 Windows 之前還會檢查微軟的數位簽章
    if [ ! -s data/range-vm/tools/Sysmon64.exe ]; then
      curl -fsSL --retry 3 -o data/range-vm/tools/Sysmon.zip https://download.sysinternals.com/files/Sysmon.zip
      python3 -c "import zipfile;z=zipfile.ZipFile('data/range-vm/tools/Sysmon.zip');n=[x for x in z.namelist() if x.lower()=='sysmon64.exe'][0];open('data/range-vm/tools/Sysmon64.exe','wb').write(z.read(n))"
    fi
    fail=0
    for h in $WIN; do     # 一台一台裝：只有 4 顆 CPU
      docker run --rm --name "agentlab-win-install-$h" --cap-drop ALL --cap-add DAC_OVERRIDE --cap-add FOWNER --cap-add CHOWN --device /dev/kvm \
        -e VM_NAME="$h" -e WIN_ADMIN_PASSWORD -e WIN_LOCAL_PASSWORD -e WAZUH_VERSION=4.14.10 -v "$PWD/data/range-vm:/vm" -v "$3:/iso:ro" agentlab-range-win install || { fail=1; break; }
    done
    exit $fail
    ;;
  win)
    [ -n "$(rc --profile corp ps -q corp-fw)" ] || { echo "模擬企業還沒啟動。先執行 ./range.sh corp"; exit 2; }
    for h in $WIN; do [ -e "data/range-vm/$h/base.qcow2" ] || { echo "$h 還沒安裝。先執行 ./range.sh win-install"; exit 2; }; done
    rc --profile win up -d --build --no-deps $WIN
    echo "[Windows] 開機、向 Wazuh 註冊、加入網域，通常 10～20 分鐘…"
    mkdir -p results; python3 range/win/check.py | tee results/range-win-latest.txt
    exit "${PIPESTATUS[0]}"
    ;;
  win-remove)      # 刪掉裝好的 Windows，之後可以重裝
    case " $WIN " in *" ${2:-} "*) ;; *) echo "用法：./range.sh win-remove corp-dc 或 corp-ws2"; exit 1 ;; esac
    # 兩台都要還原：網域裡若留著舊的電腦帳號，重裝的員工電腦會被拒絕加入
    bash "$0" win-reset; rm -rf "data/range-vm/$2"
    echo "已刪除 $2，另一台已還原成剛裝好的樣子。執行 ./range.sh win-install 重裝"
    ;;
  win-reset)
    rc --profile win rm -sf $WIN
    for h in $WIN; do rm -f "data/range-vm/$h/run.qcow2" "data/range-vm/$h/vars.fd"; done
    drop_agents 'corp-(dc|ws2)'
    echo "已還原成剛裝好的樣子。執行 ./range.sh win 重新開機"
    ;;
  archive) python3 range/archive.py "${2:-}" ;;
  compare) python3 tools/replay/compare.py "${@:2}" ;;
  psirt)
    SRC=data/product/src REV=7270281f2a6f0635ec6817ca88523b10502cc152 DB=data/product/grype-db
    mkdir -p "$DB" results/psirt
    # 產品的程式碼不放進本 repo，從原作者那裡取固定的 commit。改過的檔案會留著，方便試修補後再掃一次
    if [ "$(git -C "$SRC" rev-parse HEAD 2>/dev/null)" != "$REV" ]; then
      echo "[PSIRT] 下載產品原始碼…"; rm -rf data/product/src; git init -q "$SRC"
      git -C "$SRC" fetch -q --depth 1 https://github.com/socfortress/appva-demo-app.git "$REV"; git -C "$SRC" checkout -q "$REV"
    fi
    if [ ! -s "$DB/6/vulnerability.db" ] || [ "${2:-}" = --update ]; then
      [ "$(df -BG --output=avail . | tail -1 | tr -dc 0-9)" -ge 12 ] || { echo "弱點資料庫解開後約 4 GB，磁碟空間要有 12 GB 以上"; exit 2; }
      echo "[PSIRT] 下載弱點資料庫…"
      docker run --rm -e GRYPE_DB_CACHE_DIR=/db -e GRYPE_CHECK_FOR_APP_UPDATE=false -v "$PWD/$DB:/db" "$(sed -n 's/^GRYPE = "\(.*\)"$/\1/p' range/product/psirt.py)" db update
    fi
    rc --profile product up -d --build product-worker product-api
    get() { rc --profile product exec -T product-api wget -T 3 -qO- "$1" 2>/dev/null </dev/null; }
    for _ in $(seq 30); do up=$(get http://127.0.0.1:3000/healthz && get http://product-worker:8000/version) && break; up=""; sleep 2; done
    [ -n "$up" ] || { echo "產品沒有起來："; rc --profile product logs --tail 20 product-api product-worker; exit 1; }
    # 產品有弱點，只能在自己的網路裡：連不到網際網路，也連不到這台主機
    for u in http://1.1.1.1 http://10.77.0.22:8080 $(ip -4 -o addr show scope global | awk '{split($4,a,"/"); print "http://" a[1] ":8080"}'); do
      ! get "$u" >/dev/null || { echo "產品連得到 $u，隔離有問題，已停止產品"; rc --profile product stop product-api product-worker; exit 1; }
    done
    echo "[PSIRT] 產品執行中，沒有開埠，也連不到外面"
    python3 range/product/psirt.py "$REV"
    ;;
  model)   # 模型位址或金鑰換了（由 ./lab.sh model 呼叫）：只重建模型代理
    [ -z "$(rc ps -q range-llm)" ] || rc up -d --no-deps range-llm ;;
  status)  rc --profile corp --profile win --profile product ps ;;
  down)    rc --profile corp --profile win --profile product stop ;;
  destroy)
    rc --profile corp --profile win --profile product down -v --remove-orphans      # 裝好的 Windows 留在 data/range-vm，不會刪
    # 註冊金鑰跟著刪掉了，Wazuh 那邊的舊紀錄也要移除，否則重建後同名會被拒絕註冊
    drop_agents 'corp-[a-z0-9]+|range-shop'
    ;;
  verify)
    mkdir -p results
    # 檢查會暫時改動靶場的路由，對抗進行中不能跑。只看有沒有任務；ARTEX 服務開著沒關係
    if BUSY=$(python3 - <<'PY'
import glob, json, sys, time
if glob.glob("jobs/range/pending/*.json") + glob.glob("jobs/range/running/*.json"): print("有一場對抗正在進行"); sys.exit()
try: st = json.load(open("jobs/range/status.json"))
except (OSError, ValueError): sys.exit(1)
live = isinstance(st, dict) and time.time() - float(st.get("ts") or 0) < 45
if live and int(st.get("manual") or 0): print("ARTEX 操作介面裡有任務在跑"); sys.exit()
sys.exit(1)
PY
    ); then echo "$BUSY，現在不能檢查。請等它結束，或先在「紅藍對抗」頁按「停止」。"; exit 2; fi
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
  *) sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//' ;;
esac
