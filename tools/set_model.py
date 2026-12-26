#!/usr/bin/env python3
"""換模型服務的位址與金鑰。先確認真的能用，才寫進 .env；沒通過就什麼都不改。由 ./lab.sh model 呼叫。

  ./lab.sh model            看目前的設定，並測一次
  ./lab.sh model <網址>     換成這個網址。對方要金鑰時會請你輸入，畫面不顯示，也不會寫進紀錄
  ./lab.sh model <網址> <主機名稱>   Open WebUI 接了好幾台主機、而且都有這個模型時，指定用哪一台，例如 GB10

在 Windows 上改用 model-key.ps1 比較簡單：它會自己從剪貼簿讀金鑰，不用貼上。

網址可以是 Ollama（http://<IP>:11434），也可以是 Open WebUI（http://<IP>:12000，會自動改走它的模型入口）。
"""
import getpass
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

ENV = ".env"
KEY = re.compile(r"[A-Za-z0-9._~+/=:\-]{8,}")
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))    # 模型主機在內部網路，不走代理


def read_env() -> dict:
    out = {}
    for line in open(ENV, encoding="utf-8"):
        m = re.match(r"([A-Z][A-Z0-9_]*)=(.*)", line.rstrip("\r\n"))
        if m:
            out.setdefault(m[1], m[2])
    return out


def write_env(values: dict) -> None:
    lines, left = open(ENV, encoding="utf-8").read().splitlines(), dict(values)
    for i, line in enumerate(lines):
        k = line.split("=", 1)[0]
        if k in left:
            lines[i] = f"{k}={left.pop(k)}"
    lines += [f"{k}={v}" for k, v in left.items()]
    tmp = ENV + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")
    os.replace(tmp, ENV)


def http(url: str, key: str = "", body: dict | None = None, timeout: float = 10):
    """回傳 (HTTP 狀態, JSON 或 None, 連不上的原因)。"""
    url = url.replace("host.docker.internal", "localhost")      # 容器用的名稱，在主機上要換掉
    head = {"Content-Type": "application/json"}
    if key:
        head["Authorization"] = f"Bearer {key}"
    try:
        req = urllib.request.Request(url, headers=head, data=json.dumps(body).encode() if body else None)
        with OPENER.open(req, timeout=timeout) as r:
            status, text = r.status, r.read()
    except urllib.error.HTTPError as e:
        status, text = e.code, e.read()
    except Exception as e:  # noqa: BLE001
        why = getattr(e, "reason", e)
        if isinstance(why, ConnectionRefusedError):
            return 0, None, "對方拒絕連線：服務沒開、只給它自己用，或埠號不對"
        if isinstance(why, TimeoutError) or "timed out" in str(why):
            return 0, None, f"{timeout:.0f} 秒內沒有回應：IP 不對、被防火牆擋住，或模型太忙"
        return 0, None, str(why)
    try:
        data = json.loads(text)
    except ValueError:
        data = None
    return status, data if isinstance(data, dict) else None, ""


def webui_overrides(url: str, model: str, key: str) -> list[str] | None:
    """Open WebUI 替這個模型設的參數會蓋掉我們送的（temperature、seed…），而且不會有任何提示。None＝看不到。"""
    st, data, _ = http(f"{url.removesuffix('/ollama')}/api/v1/models/model?id={urllib.parse.quote(model)}", key)
    if st != 200 or not isinstance((data or {}).get("params"), dict):
        return None
    harmless = {"num_ctx", "function_calling", "stream_response", "stream_delta_chunk_size", "reasoning_tags", "keep_alive"}
    return sorted("系統提示詞" if k == "system" else k for k, v in data["params"].items() if k not in harmless and v not in (None, "", [], {}))


def fail(msg: str) -> None:
    print(f"[失敗] {msg}\n沒有更改任何設定。")
    sys.exit(1)


def clean(raw: str) -> str:
    """去掉貼上時夾帶的東西：換行、空白、BOM、終端機的貼上標記與控制字元。"""
    raw = re.sub(r"\x1b\[20[01]~", "", raw)
    return "".join(c for c in raw if c.isprintable()).replace("\ufeff", "").strip()


def ask_key() -> str:
    """請本人貼金鑰。畫面不顯示內容，但一定說收到幾個字，才知道有沒有貼進去。"""
    print("請貼上 API 金鑰，再按 Enter。畫面不會顯示內容，貼完會告訴你收到幾個字。Windows 的視窗請按滑鼠右鍵貼上。")
    for _ in range(5):
        key = clean(getpass.getpass("金鑰："))
        if KEY.fullmatch(key):
            print(f"收到 {len(key)} 個字，開頭是 {key[:3]}")
            return key
        print(f"收到 {len(key)} 個字，" + (
            "沒有貼進來。" if not key else "是一排黑點：先按金鑰旁的眼睛，再選取複製。" if "•" in key
            else "不像金鑰（太短，或含有空格與特殊符號）。"))
        print("Open WebUI 用 http 開的時候，複製圖示會打勾但沒有真的複製。請按眼睛 → 在金鑰上連點三下 → Ctrl+C。再試一次：")
    fail("試了 5 次都沒有收到金鑰")


def main() -> None:
    args = [a for a in sys.argv[1:] if a]
    piped = "--key-stdin" in args          # 由 model-key.ps1 從標準輸入送進來
    args = [a for a in args if a != "--key-stdin"]
    given = clean(sys.stdin.buffer.read(4096).decode("utf-8-sig", "ignore")) if piped else ""
    if piped and not KEY.fullmatch(given):
        fail(f"收到 {len(given)} 個字，不像金鑰")
    if len(args) > 2 or any(a.startswith("-") for a in args):
        print(__doc__)
        sys.exit(2)
    if not os.path.exists(ENV):
        fail("找不到 .env，請在安裝資料夾執行")
    env = read_env()
    model, old_url, old_key = env.get("MODEL", ""), env.get("LLM_UPSTREAM", ""), env.get("LLM_API_KEY", "")
    server = args[1].rstrip(".") if len(args) > 1 else ""
    url = (args[0] if args else old_url).strip().rstrip("/")
    url = url[:-3] if url.endswith("/v1") else url
    if not re.fullmatch(r"https?://[A-Za-z0-9.\-]+(:\d+)?(/[A-Za-z0-9._~/\-]*)?", url):
        fail("網址格式不對，要像 http://192.168.1.50:11434")

    # 1. 連不連得到，是哪一種服務
    kind = "Open WebUI" if url.endswith("/ollama") else "模型服務"
    st, cfg, why = http(f"{url.removesuffix('/ollama')}/api/config")
    if st == 200 and cfg and "features" in cfg and "version" in cfg:
        kind, url = f"Open WebUI {cfg['version']}", url.removesuffix("/ollama") + "/ollama"
        if not cfg["features"].get("enable_api_keys"):
            fail("這套 Open WebUI 沒有開放 API 金鑰。請管理員到「設定 → 一般」打開，或改給 Ollama 的網址")
    elif st == 0:
        fail(f"連不到 {url}。{why}")
    print(f"[1/3] 連得到 {url}（{kind}）")

    # 2. 金鑰與模型清單
    key = given or (old_key if url == old_url.rstrip("/") else "")
    st, data, why = http(f"{url}/v1/models", key)
    if (st == 401 or (st == 403 and not key)) and not given:
        cmd = f"./lab.sh model {url.removesuffix('/ollama')}"
        if not args:
            fail(f"模型主機不接受目前的金鑰。要換金鑰，請本人在終端機執行：{cmd}")
        if not sys.stdin.isatty():
            fail(f"對方要 API 金鑰。請本人在終端機執行，才能輸入金鑰：{cmd}")
        key = ask_key()
        st, data, why = http(f"{url}/v1/models", key)
    if st == 401:
        fail("對方不認得這把金鑰：可能已經重新產生過，或複製的不完整。請到 Open WebUI 重新複製目前這一把")
    if st == 403 and "API key" in str((data or {}).get("detail", "")):
        fail("這個帳號不能使用 API 金鑰。請管理員在 Open WebUI 打開：使用者 → 群組 → 預設權限 → API 金鑰")
    if st == 403:
        fail("這把金鑰被限制只能用部分功能。請管理員在 Open WebUI 的「設定 → 一般 → API 金鑰端點限制」加上 /ollama/v1 和 /api/v1/models/model")
    if st != 200 or not data or "data" not in data:
        fail(f"讀不到模型清單（HTTP {st}）。{why or '這個網址可能不是模型服務'}")
    names = [str(m.get("id", "")) for m in data["data"] or []]
    # Open WebUI 接多台主機時，名稱會變成「主機名稱.模型」。同一個網址沿用上次選的那一台
    want = {model} | ({f"{model}:latest"} if ":" not in model else set())
    found = {n[:-len(w)].rstrip("."): n for n in names for w in want if n == w or n.endswith("." + w)}
    old = env.get("LLM_MODEL_PREFIX", "").rstrip(".") if url == old_url.rstrip("/") else ""
    if not server and len(found) > 1:
        server = old if old in found else "" if "" in found else None
        if server is None:
            fail(f"有 {len(found)} 台主機都有 {model}：{'、'.join(sorted(found))}。請指定用哪一台，例如 model-key.ps1 加上 -Server {sorted(found)[-1]}，或 ./lab.sh model <網址> {sorted(found)[-1]}")
    elif not server and found:
        server = next(iter(found))
    if server in found:
        prefix = f"{server}." if server else ""
    elif found:
        fail(f"主機 {server} 上沒有 {model}。有這個模型的主機：{'、'.join(sorted(k or '（沒有主機名稱）' for k in found))}")
    else:
        how = (f"請管理員在 Open WebUI 開放：設定 → 模型 → {model} → 存取 → 公開 → 儲存並更新" if kind.startswith("Open WebUI")
               else f"請在模型主機執行 ollama pull {model}")
        fail(f"看不到模型 {model}。{how}。目前看得到：{'、'.join(names[:8]) or '沒有任何模型'}")
    print(f"[2/3] 模型清單裡有 {prefix}{model}" + (f"（用 {server} 這台主機）" if server else ""))

    # 3. 真的問一次：清單看得到不代表能用
    print("[3/3] 實際問一次（模型沒載入時要等 1～2 分鐘）…", flush=True)
    t0 = time.time()
    st, data, why = http(f"{url}/v1/chat/completions", key, timeout=600, body={
        "model": prefix + model, "messages": [{"role": "user", "content": "回答一個字：好"}], "temperature": 0, "max_tokens": 200, "stream": False})
    if st != 200 or not (data or {}).get("choices"):
        fail(f"模型沒有回答（HTTP {st}）。{why or json.dumps(data, ensure_ascii=False)[:200]}")
    used = (data.get("usage") or {}).get("prompt_tokens") or 0
    print(f"      有回答，花了 {time.time() - t0:.0f} 秒")
    changed = webui_overrides(url, prefix + model, key) if kind.startswith("Open WebUI") else []
    where = f"請管理員在 Open WebUI 清掉：設定 → 模型 → {prefix}{model} → 系統提示詞、進階參數"
    if changed:
        print(f"[注意] Open WebUI 替這個模型設了 {'、'.join(changed)}，會蓋掉實驗送出的設定，新結果不能和以前的比較。{where}")
    elif used > 100:
        print(f"[注意] 只送了一句話，模型卻讀到 {used} 個 token：中間可能被加了系統提示詞，會影響實驗結果。{where}")
    if not args:
        print("目前的設定可以使用。")
        return
    write_env({"LLM_UPSTREAM": url, "LLM_API_KEY": key or "ollama", "LLM_MODEL_PREFIX": prefix})
    print("已寫入 .env。")


if __name__ == "__main__":
    main()
