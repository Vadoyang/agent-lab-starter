#!/bin/sh
# 每分鐘把 agent 清單寫給入口網站看（由 Wazuh manager 執行）。先寫暫存檔再換名，讀的人不會讀到一半
/var/ossec/bin/agent_control -l > /agentlab-agents/.tmp 2>/dev/null && mv /agentlab-agents/.tmp /agentlab-agents/agents.txt
