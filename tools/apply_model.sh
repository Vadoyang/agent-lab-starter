#!/usr/bin/env bash
# 模型主機的網址或金鑰改過之後：只重建會用到的容器，再從受治理 Agent 的容器確認真的連得到。在 WSL 的安裝資料夾執行。
set -euo pipefail
echo "套用新設定…"
out=$( { docker compose up -d --no-deps llm-proxy runner-baseline && ./range.sh model; } 2>&1 ) || { echo "$out"; exit 1; }
for _ in $(seq 1 12); do
  s=$(docker compose exec -T runner-governed python -c "import runner; ok,d,_=runner.model_status(); print('OK' if ok else '還不行', d)" </dev/null 2>/dev/null | tail -1) || true
  case "$s" in OK*) break ;; esac; sleep 5
done
echo "受治理 Agent 經模型代理連模型：${s:-沒有回應}"
case "${s:-}" in OK*) echo "【完成】模型已經接上。" ;; *) echo "【失敗】設定已經寫入，但 Agent 還連不到模型。"; exit 1 ;; esac
