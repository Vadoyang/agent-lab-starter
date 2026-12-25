#!/usr/bin/env bash
# 由 update-windows.ps1 呼叫：把 Windows 端的程式碼同步進 WSL（保留 .env、紀錄、憑證、結果），再套用更新。
# 用法：sync_from_windows.sh <來源> <目的> <來源最新修改時間>
set -euo pipefail
SRC="$1"; DST="$2"; STAMP="$3"
[ -f "$SRC/lab.sh" ] || { echo "來源不是套件資料夾：$SRC"; exit 1; }
[ -f "$DST/lab.sh" ] && [ -f "$DST/.env" ] || { echo "WSL 裡還沒安裝：$DST。第一次安裝請用 install-windows.ps1"; exit 1; }
case "$STAMP" in ''|*[!0-9]*) echo "時間戳記格式不對"; exit 1;; esac
tar -C "$SRC" --exclude=./.env --exclude=./.host_ip --exclude=./logs --exclude=./results --exclude=./jobs \
    --exclude=./deploy-logs --exclude=./.git --exclude=./.claude --exclude=./ai-audit --exclude=./CLAUDE.local.md --exclude=./range/secrets.env \
    --exclude='./config/wazuh_indexer_ssl_certs/*' --exclude='*/__pycache__' -cf - . | tar -C "$DST" -xf -
cd "$DST"
{ grep -rlIZ $'\r' --exclude-dir=.git --exclude-dir=logs --exclude-dir=results --exclude-dir=jobs --exclude='*.ps1' . || true; } | xargs -0 -r sed -i 's/\r$//'
# Windows 磁碟上的檔案在 WSL 裡一律是 777；Wazuh 會拒絕執行別人可寫入的整合腳本
chmod 755 ./*.sh tools/*.py tools/*.sh config/wazuh_integrations/custom-soar
echo "$STAMP" > .synced_src_mtime
echo "[sync] 已同步到 $DST"
# Claude Code 在 Windows 端執行，稽核紀錄寫在來源資料夾；告訴 Wazuh 去那裡讀
mkdir -p "$SRC/ai-audit"; [ -e "$SRC/ai-audit/actions.log" ] || : > "$SRC/ai-audit/actions.log"
sed -i '/^AI_AUDIT_DIR=/d' .env; echo "AI_AUDIT_DIR=$SRC/ai-audit" >> .env
./lab.sh update
