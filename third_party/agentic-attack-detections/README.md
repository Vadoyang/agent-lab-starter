# agentic-attack-detections（第三方，MIT）

來源：https://github.com/ThreatDefence/agentic-attack-detections ，commit `19e7f5e98dc23261f237b7686ea1fdb6b0b34855`。
作者：ThreatDefence。授權見 `LICENSE`。

這裡放的不是原檔：原本是 Sigma 規則，由 `tools/replay/sigma2wazuh.py` 自動轉成 Wazuh 規則，條件不變，寫法改變。

| 檔案 | 內容 | 規則 |
|---|---|---|
| `names_rules.xml` | 認名字：工具的網址特徵、瀏覽器識別字串、程式名稱 | 122 條 Sigma → 380 條 Wazuh（編號 110000 起） |
| `acts_rules.xml` | 認行為：不管叫什麼名字，只看做了什麼 | 16 條 Sigma → 49 條 Wazuh（編號 115000 起） |

用途只有一個：`./range.sh compare <工作代號>` 重放同一場對抗時的對照組。**正式環境的 Wazuh 沒有載入這些規則。**

轉換結果用上游自己附的測試資料核對過：認名字 525 筆該響的響了 523 筆、318 筆不該響的都沒響；
認行為 115 筆該響的響了 111 筆（另外 4 筆被 Wazuh 內建規則先認走）、89 筆不該響的都沒響。

只轉了我們有紀錄可以比的兩種來源：網站存取紀錄，以及 Windows 程式啟動（Sysmon 事件 1）。
