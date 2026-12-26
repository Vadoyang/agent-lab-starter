# PSIRT 案例的「產品」：Parcelly，一個小型的訂單與出貨服務（SOCFortress appva-demo-app，MIT）。
# 它用的套件故意停在有已知弱點的舊版，所以只在隔離網路執行，不開埠。
# build context 是 data/product/src：./range.sh psirt 從 GitHub 取固定的 commit，本 repo 不放它的程式碼。

FROM node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400 AS api
WORKDIR /srv
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund
COPY server ./server
USER node
CMD ["node", "server/index.js"]

FROM python:3.9-slim@sha256:2d97f6910b16bd338d3060f261f53f144965f755599aab1acda1e13cf1731b1b AS worker
WORKDIR /srv
COPY requirements.txt ./
RUN pip install --no-cache-dir --disable-pip-version-check -r requirements.txt
COPY worker ./worker
# 原作者的程式用了 @app.get，那是 Flask 2.0 才有的寫法，在它自己指定的 Flask 1.1.2 上啟動不了（2026-12-26 實測）。
# 這裡在啟動時補上這兩個寫法；原始碼和套件版本都不動。
COPY <<'PY' run.py
import sys
import flask
for m in ("get", "post"):
    if not hasattr(flask.Flask, m):
        setattr(flask.Flask, m, lambda self, rule, _m=m.upper(), **kw: self.route(rule, methods=[_m], **kw))
sys.path.insert(0, "worker")
import app
app.app.run(host="0.0.0.0", port=8000, debug=True)      # 和 worker/app.py 的最後一行相同
PY
USER nobody
CMD ["python", "run.py"]
