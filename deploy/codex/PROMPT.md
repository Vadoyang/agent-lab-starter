# 貼給 AI 佈署代理（Claude Code 或 ChatGPT／Codex）的指令

完整的新手步驟（準備 GB10、裝 Git、下載、開啟佈署代理、按核准）見 `docs/新手操作手冊_GitHub與ChatGPT佈署_v4.md`。這裡只放要貼的文字。
下面的指令兩種佈署代理通用；文中的「你」指佈署代理。

開始前，模型主機（GB10）要先照手冊 B 部分準備好：對外監聽、關閉雲端、已下載模型、防火牆只放行實驗主機。`MODEL` 要和 GB10 上 `ollama list` 顯示的名稱一字不差。

使用前：
1. 用 `git clone` 把套件下載到 Windows 主機，例如 `D:\agentlab\agent-lab-starter`（放 C 槽也可以；不要用 zip，否則佈署代理的修正送不回 GitHub）。
   已經下載過的話，在那個資料夾執行 `git pull` 取得最新版。
2. 開啟佈署代理（擇一）：
   - **Claude Code**：用系統管理員身分開 PowerShell，`cd` 到這個資料夾，執行 `claude`。第一次會問是否信任這個資料夾，選信任。
   - **ChatGPT（Codex）**：以系統管理員身分開啟 Codex（開始功能表找不到 Codex 時，開 ChatGPT 桌面程式，從左上角切到 Codex），
     把專案設成這個資料夾，權限選「Ask for approval」（中文介面為「要求核准」）。
3. 把方框裡的 `<…>` 換成實際值，整段貼上。

## 一、第一次佈署

```text
請在這台 Windows 11 Pro 主機上佈署「AI Agent 治理藍隊實驗環境」，遇到問題自己診斷、修復，直到驗收通過；
如果你為了佈署而修正了安裝包的腳本，最後把修正用 PR 送回 GitHub，讓安裝包本身變好。

開始前先完整讀過這三個檔案，並嚴格照做：
- AGENTS.md（工作規則：自癒迴圈、允許自行做的動作、絕對禁止的事、要先問我的事、紀錄格式、把修正送回 GitHub）
- deploy/codex/RUNBOOK.md（第 0 到第 5 階段與每一關的判斷）
- deploy/codex/TROUBLESHOOTING.md（每個錯誤代碼的意思與修法）

參數：
- REPO_DIR = <D:\agentlab\agent-lab-starter>
- WSL_DIR = <D:\agentlab\wsl；WSL 虛擬磁碟（Docker 映像與資料）要放的資料夾，留空＝放系統碟>
- LLM_URL = <http://DGX的IP:11434>
- MODEL = <模型名稱，例如 gemma4:31b>
- HOST_IP = <這台主機的區網 IP；不確定就寫「請列出候選讓我選」>
- GUARD_MODEL = <留空，或本地防護模型名稱>

執行方式：
- 依 RUNBOOK 一階段一階段做，每個階段結束時用中文告訴我：執行的指令、結束代碼、報告檔路徑、關鍵結果。我是電腦新手，需要我做的事請一步一步講清楚要按哪裡。
- 任何步驟失敗，不要先停：照 AGENTS.md 的自癒迴圈，先 repair-windows.ps1 -Diagnose 看問題，再 -Auto 自動修，
  再查 TROUBLESHOOTING.md 處理剩下的項目，修完重新驗收。同一個問題最多處理 3 次。
- 只有這些情況停下來問我：需要重新開機、需要我手動操作、要刪除資料或環境、代碼是 M 開頭、安全控制項目（M21）未通過。
- 可以修正佈署腳本的錯誤，但不可以放寬任何安全控制或驗收條件；每個修改都寫進 deploy-logs\deploy-log.md（改了什麼、為什麼），
  改完先執行 install-windows.ps1 -Update 再驗收。
- 驗收通過後，若有修改佈署檔，照 RUNBOOK 第 5 階段開 deploy/fix-… 分支並建立 PR；不可以 push 到 main，不可以自己合併。
- 不要顯示 .env 裡的 token 與密碼；入口網站的管理員由我雙擊桌面「AgentLab 帳號」建立。
- 最後依 RUNBOOK 第 4 階段的格式回報，包含「自動排除過的問題」、「我修改過的佈署腳本」與 PR 網址。
```

## 二、重新開機之後

安裝 WSL 後要求重新開機（結束代碼 3010）時，重開機、登入後：
- **Claude Code**：用系統管理員身分開 PowerShell，`cd` 到同一個資料夾，執行 `claude --continue`（接續上次的對話），再貼這段。
- **ChatGPT（Codex）**：以系統管理員身分重開 Codex，打開同一個專案，再貼這段。

```text
我已經重新開機。請重新讀 AGENTS.md、deploy/codex/RUNBOOK.md、deploy/codex/TROUBLESHOOTING.md，
先讀 deploy-logs\deploy-log.md 了解上次做到哪裡，再從第 2 階段重跑同一個安裝指令，參數與上次相同；
之後照常進行驗收、自癒與第 5 階段：
REPO_DIR = <…>  WSL_DIR = <…>  LLM_URL = <…>  MODEL = <…>  HOST_IP = <…>  GUARD_MODEL = <…>
```

## 三、環境出問題時（已經佈署過）

```text
環境好像有問題（<簡單描述你看到的狀況，例如入口網站打不開>）。請依 AGENTS.md 的自癒迴圈處理：
先 repair-windows.ps1 -Diagnose，再 -Auto，剩下的查 TROUBLESHOOTING.md。
修好後執行 verify-windows.ps1 -Stage Post -WithModel，並依 RUNBOOK 第 4 階段回報。
如果修正了佈署腳本，照第 5 階段送 PR。
```

## 四、我在 GitHub 合併了 PR，或安裝包有新版

```text
GitHub 上的安裝包有新版（我剛合併了 PR／維護者更新了）。請 git switch main、git pull --ff-only，
再執行 install-windows.ps1 -Update 同步進 WSL，依 RUNBOOK 第 3 階段驗收與自癒，最後回報。
不要重新安裝、不要重新產生 .env。
```

## 五、別人用一行指令安裝失敗，請佈署代理修安裝包

別人回報失敗時，請他把 `C:\agentlab\agent-lab-starter\deploy-logs\` 整個資料夾壓縮傳給你，解壓到 `REPO_DIR\deploy-logs\incoming-<日期>\`，再貼：

```text
有使用者用一行指令（get.ps1）安裝失敗，他的紀錄在 deploy-logs\incoming-<日期>\。
請讀這些紀錄與報告，找出原因。屬於佈署腳本的問題就照 AGENTS.md 的規則修正，
在這台主機上用 install-windows.ps1 -Update 與 verify-windows.ps1 -Stage Post 確認沒有弄壞，再照 RUNBOOK 第 5 階段送 PR。
屬於對方主機的問題（硬體、BIOS、權限、網路），就寫一段給對方的中文處理步驟給我，不要改安裝包。
incoming 資料夾不要 commit。
```
