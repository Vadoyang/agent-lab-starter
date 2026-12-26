# appva-demo-app（第三方，MIT）

來源：https://github.com/socfortress/appva-demo-app ，commit `7270281f2a6f0635ec6817ca88523b10502cc152`。
作者：SOCFortress。授權全文：上面網址的 `LICENSE`。

它是一個叫 Parcelly 的示範產品，套件版本**故意停在有已知弱點的舊版**。這個 repo 裡**沒有它的程式碼**：
`./range.sh psirt` 直接從原作者那裡取上面那個 commit，放在 `data/product/src`（不進版控）。

## 在這裡怎麼用

| 用途 | 做法 |
|---|---|
| 當成 PSIRT 案例的「產品」 | `range/product/Dockerfile` 建成兩個容器，只在自己的隔離網路，不開埠 |
| 盤點套件、比對弱點 | `range/product/psirt.py`，用 Syft 1.58.0 與 Grype 0.124.0（Anchore，Apache-2.0，官方映像，固定雜湊），執行時沒有網路 |
| 標準答案 | 它自己的 `docs/EXPECTED_FINDINGS.md`（2026-08-19 產生，31 個套件） |

原始碼和套件版本都沒有修改。只有一處例外寫在 Dockerfile：它的 worker 用了 Flask 2.0 才有的 `@app.get`，
在它自己指定的 Flask 1.1.2 上啟動不了（2026-12-26 實測），所以啟動時補上這個寫法。

**不要**把這兩個容器接到其他網路，也不要把它的套件版本用在別的地方。
