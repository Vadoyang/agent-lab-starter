# Audit hook for Claude Code working in this folder: one line per tool call in ai-audit\actions.log, read by Wazuh.
# Called from .claude/settings.json. The recorder itself (it also masks secrets) is third_party\jt-ai-agent, unmodified.
# It only records and always exits 0, so it never blocks the work.
# Limit: this is a project-level setting that the local user can remove; see docs (operations manual, AI audit).
# ASCII only: Windows PowerShell 5.1 misreads UTF-8 files without a BOM.
try {
    $root = Split-Path -Parent $PSScriptRoot
    $dir = Join-Path $root 'ai-audit'
    $log = Join-Path $dir 'actions.log'
    if (-not (Test-Path -LiteralPath $log)) {
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        New-Item -ItemType File -Path $log -ErrorAction SilentlyContinue | Out-Null
    }
    $env:JT_AI_AGENT_LOG = $log
    $env:JT_AI_AGENT_PROMPT_LOG = Join-Path $dir 'prompts.log'
    $env:JT_AI_AGENT_CONFIG = Join-Path $dir 'config'      # no such file = prompts are not recorded
    & (Join-Path $root 'third_party/jt-ai-agent/jt-ai-agent-hook.ps1') -Agent claude-code
} catch { }
exit 0
