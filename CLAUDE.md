# CLAUDE.md — 給 Claude Code 的入口

Claude Code 在這個資料夾工作時，遵守的規則與其他佈署代理（例如 ChatGPT／Codex）相同，全部寫在 `AGENTS.md`，由下一行匯入：

@AGENTS.md

## Claude Code 的補充規則

- **你的角色是佈署代理**：照 `deploy/codex/RUNBOOK.md` 佈署，照 `deploy/codex/TROUBLESHOOTING.md` 排除問題。
  資料夾名稱 `deploy/codex/` 是沿用的舊名，內容適用所有佈署代理。
- **專案權限設定**：`.claude/settings.json` 把 `AGENTS.md`「絕對禁止」的主要項目設成拒絕（deny），
  把「要先問」的破壞性動作設成每次都問（ask），並停用 bypassPermissions 模式。這些規則只比對指令文字，不是安全邊界：
  - 被擋下時停下來，把被擋的指令與原因回報使用者；**不要換一種寫法再試**。
  - 不修改 `.claude/`、`CLAUDE.md`、`AGENTS.md`（給佈署代理的規則本身）。
- **系統管理員權限**：`install-windows.ps1` 與 `repair-windows.ps1 -Auto／-Fix` 需要。先在 PowerShell 確認：
  `([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)`。
  回 `False` 時照 `AGENTS.md`「沒辦法以系統管理員身分執行時」處理，並告訴使用者要在 Windows 跳出的視窗按「是」。
- **執行腳本的寫法**：用 RUNBOOK 的形式 `powershell -NoProfile -ExecutionPolicy Bypass -File <腳本> <參數>`。
  在 Bash 工具（Git Bash）裡路徑要寫成 `./verify-windows.ps1`，因為反斜線會被 bash 吃掉；在 PowerShell 工具裡兩種寫法都可以。
  `AGENTS.md` 裡的指令是 PowerShell 寫法，在 Git Bash 裡要改寫（例如 `$env:COMPUTERNAME` 改成 `$COMPUTERNAME`）。
  WSL 內的指令：`wsl -d Ubuntu-24.04 -u root -- bash -lc "cd /root/agent-lab-starter && ./lab.sh status"`。
- **機密不進對話**：你讀到的內容會送進模型的對話紀錄。不要讀取或印出 `.env`、`config/wazuh_indexer_ssl_certs/` 的內容。
  要確認某個非秘密設定，只讀那一行（例如 `grep '^MODEL=' .env`）；入口網站的帳號密碼也不要讀：請使用者自己雙擊桌面「AgentLab 帳號」建立管理員，不要代為執行 `./lab.sh user first-admin`、`reset`、`add`（會把密碼印進對話），除非使用者明確要求。
- **需要重新開機（結束代碼 3010）**：先把進度寫進 `deploy-logs\deploy-log.md`，再停下來告訴使用者：
  重開機登入後，用系統管理員身分開 PowerShell，`cd <REPO_DIR>`，執行 `claude --continue`，再貼 `deploy/codex/PROMPT.md` 的「二、重新開機之後」。
- **把修正送回 GitHub**：分支名稱用 `deploy/fix-<yyyyMMdd>-<簡短英文描述>`，作者名照 `AGENTS.md` 設定。不可 push 到 `main`，不可自己合併 PR。
