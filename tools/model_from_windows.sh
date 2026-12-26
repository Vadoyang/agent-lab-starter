#!/usr/bin/env bash
# 由 model-key.ps1 呼叫。金鑰從標準輸入進來，不會出現在指令或紀錄裡；先測通才寫設定，再套用。
# 用法：model_from_windows.sh <Windows 端資料夾> <WSL 安裝資料夾> <網址> [主機名稱]
set -euo pipefail
cd "$2"
python3 "$1/tools/set_model.py" --key-stdin "$3" "${4:-}"
exec bash "$1/tools/apply_model.sh" </dev/null
