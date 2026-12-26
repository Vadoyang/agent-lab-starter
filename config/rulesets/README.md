# 規則版本

每一版規則的成績分開計算，不回頭改舊版。`tools/replay/compare.py` 用這裡的版本，把同一份對抗紀錄重放一次比較差別。

| 版本 | 內容 | 用在哪些對抗 |
|---|---|---|
| v1 | `v1/local_rules.xml`（2026-12-25 到 26 日使用） | 第一場企業對抗（40edb8ddf9b241ea）與更早的對抗 |
| v2 | 目前的 `config/wazuh_cluster/local_rules.xml` 加上 `corp_windows_rules.xml` | 2026-12-26 更新之後 |

目前使用的版本寫在 `CURRENT`，每一場對抗開始時會記進 `runs.ndjson`。

改規則時：先把現在的檔案複製成 `vN/`，再改，最後把 `CURRENT` 加一。
