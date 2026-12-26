# wazuh-mcp-server（第三方，AGPL-3.0-only）

來源：https://github.com/socfortress/wazuh-mcp-server ，commit `06db9fbb952a195366fa747b9b4076c69ba369e3`。
作者：SOCFortress。授權全文：上面網址的 `LICENSE`。

這個 repo 裡**沒有它的程式碼**。`docker-compose.wazuh.yml` 直接執行作者發布的映像，未修改，並用內容雜湊固定版本：

`ghcr.io/socfortress/wazuh-mcp-server@sha256:56c15b9797956a72fff0a0cb9e2ba21c95518e7538dfe088913d28a97f2a35c5`

2026-12-26 核對過：映像標示的 commit 和上面相同，映像裡的 `server.py` 和該 commit 的檔案一致。

## 在這裡怎麼用

讓 AI 藍隊分析員查主機的程序、連接埠、套件、agent 狀態，以及規則說明。它沒有查告警的工具，那一部分由治理閘道自己做（`app/bluetools.py`）。

| 限制 | 做法 |
|---|---|
| AI 不能直接連 | 只在 `svc_net`，不開埠；連線 token 只有治理閘道有 |
| 只能讀 | Wazuh 帳號 `agentlab-mcp-ro` 只有唯讀角色（`app/wazuh_ro.py`）；另外設 `WAZUH_READ_ONLY=true` |
| 只開需要的工具 | 停用讀規則檔與設定檢核；閘道的 `policy.yaml` 再列一次允許清單 |
| 每次呼叫都有紀錄 | 經過閘道，寫進 `logs/toolproxy-decisions.ndjson` |

更新版本時：換映像的雜湊與上面的 commit，重跑 `./lab.sh verify` 的 B17。
