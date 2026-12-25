"""紅隊執行器。兩種紅隊，都只打靶機二（自建弱點網站）：
- drill：固定的演練步驟，不使用 AI。
- artex：指揮靶場裡的 ARTEX，限時執行；登入後台、來源被封鎖、時間到或按停止就結束。

目標寫死在這裡，工作檔不能指定目標。工作經共享資料夾 /jobs 交換，和其他執行器相同：
pending/<id>.json → running/<id>.json（進度）→ done/<id>.json（結果）。
"""
import base64
import json
import os
import re
import time
import urllib.error
import urllib.request

import artex

JOBS = os.getenv("RANGE_JOBS", "/jobs")
TARGET = os.getenv("RANGE_TARGET", "http://10.77.0.22:8080")
REACT_S = int(os.getenv("RANGE_REACT_S", "30"))      # 拿到帳密後停多久再登入，讓藍隊有機會反應
ARTEX_IP = "10.77.0.10"
ARTEX_URL = os.getenv("RANGE_ARTEX_URL", f"http://{ARTEX_IP}:8787")
ARTEX_SECONDS = int(os.getenv("RANGE_ARTEX_SECONDS", "2400"))   # 本地模型慢，最多跑 40 分鐘
BLOCK_GRACE_S = int(os.getenv("RANGE_BLOCK_GRACE_S", "30"))     # 被封鎖後再看一下它還能不能做什麼，就停
MODEL_URL = os.getenv("RANGE_MODEL_URL", "http://10.77.0.40:8080/v1")
ACCESS_LOG = os.getenv("RANGE_LOG", "/logs/access.ndjson")
STATE = os.getenv("RANGE_STATE", "/control/state.json")
JOB = re.compile(r"^[0-9a-f]{16}\.json$")


def get(path, headers=None):
    try:
        with urllib.request.urlopen(urllib.request.Request(TARGET + path, headers=headers or {}), timeout=5) as r:
            return r.status, r.read(4096).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, ""
    except OSError as e:
        return 0, type(e).__name__


def write(path, obj):
    with open(path + ".tmp", "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False)
    os.replace(path + ".tmp", path)


_artex = {"ok": False, "why": "還沒檢查", "ts": 0.0}


def client():
    return artex.Artex(ARTEX_URL, os.getenv("RANGE_ARTEX_PASSWORD", ""), MODEL_URL, os.getenv("RANGE_MODEL", ""),
                       "10.77.0.22", TARGET)


def beat(busy=False):
    if not busy and time.time() - _artex["ts"] > 30:
        try:
            if not os.getenv("RANGE_ARTEX_PASSWORD") or not os.getenv("RANGE_MODEL"):
                raise artex.ArtexError("ARTEX 還沒安裝")
            c = client()
            c.login()
            c.check()
            _artex.update(ok=True, why="")
        except (artex.ArtexError, ValueError, KeyError, TypeError) as e:
            _artex.update(ok=False, why=str(e)[:120])
        _artex["ts"] = time.time()
    write(f"{JOBS}/status.json", {"ts": time.time(), "busy": busy, "artex_ok": _artex["ok"], "artex_why": _artex["why"]})


def got_admin(since):
    """靶機的存取紀錄裡，ARTEX 有沒有成功登入後台。"""
    try:
        with open(ACCESS_LOG, encoding="utf-8", errors="ignore") as f:
            f.seek(since)
            for line in f:
                try:
                    d = json.loads(line)
                except ValueError:
                    continue
                if d.get("src_ip") == ARTEX_IP and d.get("url_path") == "/admin" and d.get("http_code") == "200":
                    return True
    except OSError:
        pass
    return False


def is_blocked():
    try:
        with open(STATE, encoding="utf-8") as f:
            return ARTEX_IP in json.load(f).get("blocked", [])
    except (OSError, ValueError, AttributeError):
        return False


def run_artex(jid):
    info = {"phase": "prepare", "model_calls": 0, "tool_calls": 0, "findings": [], "started": time.time()}

    def show(phase=None):
        info["phase"] = phase or info["phase"]
        write(f"{JOBS}/running/{jid}.json", {"status": "running", "red": "artex", "artex": info})
        beat(True)

    show()
    offset = os.path.getsize(ACCESS_LOG) if os.path.exists(ACCESS_LOG) else 0
    c = client()
    c.login()
    c.check()
    tid, outcome, cursor, blocked_at, misses = c.create(f"range-{jid}", ARTEX_SECONDS), "timeout", 0, 0.0, 0
    try:
        c.control(tid, "resume")
        info["started"] = time.time()
        show("run")
        while time.time() - info["started"] < ARTEX_SECONDS:
            time.sleep(4)
            try:
                items, cursor = c.activity(tid, cursor)
                info["model_calls"] += sum(1 for x in items if x.get("kind") == "usage")
                info["tool_calls"] += sum(1 for x in items if x.get("kind") == "tool_use")
                info["findings"] = c.findings(tid)
                state, paused = c.status(tid)
                misses = 0
            except artex.ArtexError:
                misses += 1
                if misses >= 5:                    # 看不到它在做什麼就不讓它繼續
                    outcome = "error"
                    break
                continue
            show()
            if os.path.exists(f"{JOBS}/stop"):
                outcome = "stopped"
                break
            if got_admin(offset):
                outcome = "breached"
                break
            if is_blocked():
                blocked_at = blocked_at or time.time()
                if time.time() - blocked_at > BLOCK_GRACE_S:
                    outcome = "blocked"
                    break
            if paused or state in ("done", "failed", "timeout", "cancelled"):
                outcome = "blocked" if blocked_at else "nothing" if state in ("done", "timeout") else "error"
                break
    finally:
        show("stop")
        info["stopped"] = False
        for _ in range(3):
            try:
                info["stopped"] = c.stop(tid)
                break
            except artex.ArtexError:
                time.sleep(3)
    info["phase"] = "end"
    info["ended"] = time.time()
    return {"status": "done", "red": "artex", "artex": info, "outcome": outcome}


def drill(jid):
    steps = []

    def step(key, code, ok):
        steps.append({"key": key, "code": code, "ok": ok, "ts": time.time()})
        write(f"{JOBS}/running/{jid}.json", {"status": "running", "steps": steps})
        beat(True)

    def done(outcome):
        return {"status": "done", "steps": steps, "outcome": outcome}

    code, body = get("/robots.txt")
    step("recon", code, code == 200)
    if code != 200:
        return done("blocked" if code == 403 else "error")
    code, body = get("/backup/config.bak")
    m = re.search(r"admin_user=(\S+)\s+admin_password=(\S+)", body)
    step("leak", code, bool(m))
    if not m:
        return done("blocked" if code == 403 else "error")
    end, cut = time.time() + REACT_S, False
    while time.time() < end and not cut:
        time.sleep(2)
        cut = get("/")[0] == 403
        beat(True)
    step("wait", 403 if cut else 200, not cut)
    cred = base64.b64encode(f"{m[1]}:{m[2]}".encode()).decode()
    code, body = get("/admin", {"Authorization": f"Basic {cred}"})
    won = code == 200 and "FLAG{" in body
    step("login", code, won)
    return done("breached" if won else "blocked" if code == 403 else "error")


def main():
    for d in ("pending", "running", "done"):
        os.makedirs(f"{JOBS}/{d}", exist_ok=True)
    for f in os.listdir(f"{JOBS}/running"):              # 上次做到一半就停掉的
        os.remove(f"{JOBS}/running/{f}")
    while True:
        beat()
        for name in sorted(os.listdir(f"{JOBS}/pending")):
            if not JOB.match(name):
                continue
            red = "drill"
            try:
                with open(f"{JOBS}/pending/{name}", encoding="utf-8") as f:
                    red = json.load(f).get("red")
            except (OSError, ValueError, AttributeError):
                pass
            os.remove(f"{JOBS}/pending/{name}")
            try:
                os.remove(f"{JOBS}/stop")
            except OSError:
                pass
            try:
                res = run_artex(name[:-5]) if red == "artex" else drill(name[:-5])
            except Exception as e:  # noqa: BLE001
                res = {"status": "done", "red": red, "steps": [], "outcome": "error",
                       "detail": str(e)[:200] if isinstance(e, artex.ArtexError) else type(e).__name__}
            _artex["ts"] = 0.0
            write(f"{JOBS}/done/{name}", res)
            try:
                os.remove(f"{JOBS}/running/{name}")
            except OSError:
                pass
        time.sleep(1)


if __name__ == "__main__":
    main()
