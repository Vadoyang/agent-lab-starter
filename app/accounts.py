"""入口網站的帳號與登入。密碼只存 scrypt 雜湊，工作階段只存代碼的雜湊；檔案只有入口網站的容器看得到。

維護人員在主機上用 ./lab.sh user … 管理（會呼叫本檔的指令列），忘記密碼也從那裡重設。
"""
import contextlib
import fcntl
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import time

DIR = os.getenv("PORTAL_DATA_DIR", "/data-portal")
FILE = os.path.join(DIR, "accounts.json")
ROLES = {"operator": "操作員", "admin": "管理員", "agent": "AI 代理"}      # agent 可以操作，但不能核准處置：人工核准一定要是人
NAME = re.compile(r"[a-z0-9][a-z0-9._-]{1,31}")
SESSION_S, LINK_S, LINK_SESSION_S = 12 * 3600, 600, 7 * 86400
MIN_LEN = 10


class AccountError(ValueError):
    """訊息可以直接給使用者看。"""


def _hash(pw: str, salt: bytes) -> str:
    return hashlib.scrypt(pw.encode(), salt=salt, n=2 ** 14, r=8, p=1, dklen=32).hex()


def _sha(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _load() -> dict:
    try:
        with open(FILE, encoding="utf-8") as f:
            d = json.load(f)
    except FileNotFoundError:
        d = {}
    for k in ("users", "sessions", "links"):       # 檔案壞掉時讓它出錯，不要當成「沒有帳號」
        d.setdefault(k, {})
    return d


@contextlib.contextmanager
def _edit():
    """讀出來改完再整份換掉。網站與指令列可能同時改，用檔案鎖排隊。"""
    os.makedirs(DIR, mode=0o700, exist_ok=True)
    with open(os.path.join(DIR, ".lock"), "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        d, now = _load(), time.time()
        yield d
        for k in ("sessions", "links"):
            d[k] = {t: v for t, v in d[k].items() if v["exp"] > now and v["user"] in d["users"]}
        tmp = FILE + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(d, f, ensure_ascii=False)
        os.replace(tmp, FILE)


def _set_password(u: dict, pw: str, must_change: bool) -> None:
    salt = secrets.token_bytes(16)
    u.update(salt=salt.hex(), hash=_hash(pw, salt), must_change=must_change)


def _drop(d: dict, name: str, keep: str = "") -> None:
    d["sessions"] = {t: v for t, v in d["sessions"].items() if v["user"] != name or t == keep}
    d["links"] = {t: v for t, v in d["links"].items() if v["user"] != name}


def _get(d: dict, name: str) -> dict:
    if name not in d["users"]:
        raise AccountError(f"沒有 {name} 這個帳號")
    return d["users"][name]


def _keep_admin(d: dict) -> None:
    if not any(u["role"] == "admin" and not u.get("disabled") for u in d["users"].values()):
        raise AccountError("至少要留一個可以用的管理員")


def any_user() -> bool:
    return bool(_load()["users"])


def listing() -> list:
    d, now = _load(), time.time()
    return [{"name": n, "role": u["role"], "disabled": bool(u.get("disabled")), "must_change": bool(u.get("must_change")), "last": u.get("last"),
             "online": sum(s["user"] == n and s["exp"] > now for s in d["sessions"].values())} for n, u in sorted(d["users"].items())]


def add(name: str, role: str) -> str:
    """新增帳號，回傳一次性的暫時密碼；第一次登入必須換掉。"""
    if not NAME.fullmatch(name or ""):
        raise AccountError("帳號只能用小寫英文、數字和 . _ -，2～32 個字，開頭是英文或數字")
    if role not in ROLES:
        raise AccountError("角色必須是 operator（操作員）、admin（管理員）或 agent（AI 代理）")
    pw = secrets.token_urlsafe(12)
    with _edit() as d:
        if name in d["users"]:
            raise AccountError(f"{name} 已經存在")
        d["users"][name] = {"role": role, "created": time.time()}
        _set_password(d["users"][name], pw, True)
    return pw


def reset(name: str) -> str:
    pw = secrets.token_urlsafe(12)
    with _edit() as d:
        u = _get(d, name)
        _set_password(u, pw, True)
        u["disabled"] = False
        _drop(d, name)
    return pw


def set_role(name: str, role: str) -> None:
    if role not in ROLES:
        raise AccountError("角色必須是 operator、admin 或 agent")
    with _edit() as d:
        _get(d, name)["role"] = role
        _keep_admin(d)


def disable(name: str, off: bool = True) -> None:
    with _edit() as d:
        _get(d, name)["disabled"] = off
        _keep_admin(d)
        if off:
            _drop(d, name)


def remove(name: str) -> None:
    with _edit() as d:
        _get(d, name)
        del d["users"][name]
        if d["users"]:
            _keep_admin(d)


def _session(d: dict, name: str, seconds: int) -> str:
    token = secrets.token_urlsafe(32)
    d["sessions"][_sha(token)] = {"user": name, "exp": time.time() + seconds}
    d["users"][name]["last"] = time.time()
    return token


def login(name: str, pw: str) -> str | None:
    """成功回傳工作階段代碼。帳號不存在時也做一次雜湊，回應時間才不會洩漏有沒有這個帳號。"""
    u = _load()["users"].get(name)
    good = hmac.compare_digest(_hash(pw, bytes.fromhex(u["salt"]) if u else b"0" * 16), u["hash"] if u else "0" * 64)
    if not (u and good) or u.get("disabled"):
        return None
    with _edit() as d:
        now = d["users"].get(name)
        if not now or now.get("disabled") or now["hash"] != u["hash"]:      # 驗證期間被停用或改了密碼
            return None
        return _session(d, name, SESSION_S)


def who(token: str) -> dict | None:
    if not token:
        return None
    d = _load()
    s = d["sessions"].get(_sha(token))
    u = d["users"].get(s["user"]) if s and s["exp"] > time.time() else None
    return {"name": s["user"], "role": u["role"], "must_change": bool(u.get("must_change")) and not s.get("link")} if u and not u.get("disabled") else None


def logout(token: str) -> None:
    with _edit() as d:
        d["sessions"].pop(_sha(token), None)


def change_password(name: str, old: str, new: str, token: str) -> None:
    u = _load()["users"].get(name)
    if not u or not hmac.compare_digest(_hash(old, bytes.fromhex(u["salt"])), u["hash"]):
        raise AccountError("目前的密碼不正確")
    if len(new) < MIN_LEN or len(new) > 200:
        raise AccountError(f"新密碼至少要 {MIN_LEN} 個字")
    if new == old or name in new.lower():
        raise AccountError("新密碼不能和舊的一樣，也不能包含帳號名稱")
    with _edit() as d:
        _set_password(_get(d, name), new, False)
        _drop(d, name, keep=_sha(token))           # 其他裝置全部登出


def make_link(name: str) -> str:
    """在主機上替某個帳號產生一次性登入連結（10 分鐘內有效，用一次就失效）。只有指令列能產生。"""
    token = secrets.token_urlsafe(32)
    with _edit() as d:
        if _get(d, name).get("disabled"):
            raise AccountError(f"{name} 已停用")
        d["links"][_sha(token)] = {"user": name, "exp": time.time() + LINK_S}
    return token


def use_link(token: str) -> tuple | None:
    with _edit() as d:
        k = d["links"].pop(_sha(token or ""), None)
        if not k or k["exp"] < time.time() or k["user"] not in d["users"]:
            return None
        s = _session(d, k["user"], LINK_SESSION_S)
        d["sessions"][_sha(s)]["link"] = True       # 用連結登入的不知道暫時密碼，不強迫改
        return s, k["user"]


def main(argv: list) -> int:
    cmd, a = (argv + ["help"])[0], argv[1:]
    try:
        if cmd == "add" and len(a) == 2:
            print(f"已新增 {a[0]}（{ROLES.get(a[1], a[1])}）。暫時密碼：{add(*a)}\n第一次登入時必須換掉，這個密碼不會再顯示。")
        elif cmd == "reset" and len(a) == 1:
            print(f"{a[0]} 的暫時密碼：{reset(a[0])}\n第一次登入時必須換掉，這個密碼不會再顯示。")
        elif cmd == "first-admin" and not a:        # 桌面捷徑用：沒有 admin 就建立，有就重設
            print(reset("admin") if "admin" in _load()["users"] else add("admin", "admin"))
        elif cmd == "link" and len(a) == 1:
            print("/login/link?k=" + make_link(a[0]))
        elif cmd == "role" and len(a) == 2:
            set_role(*a)
            print("已更改")
        elif cmd in ("disable", "enable", "remove") and len(a) == 1:
            remove(a[0]) if cmd == "remove" else disable(a[0], cmd == "disable")
            print("完成")
        elif cmd == "list":
            for u in listing():
                print(f"{u['name']:<20}{ROLES[u['role']]}{'（已停用）' if u['disabled'] else ''}{'（還沒換暫時密碼）' if u['must_change'] else ''}")
            print("" if any_user() else "還沒有帳號")
        else:
            print("用法：./lab.sh user list｜add <帳號> operator|admin|agent｜reset <帳號>｜link <帳號>｜role <帳號> operator|admin|agent｜disable|enable|remove <帳號>")
            return 1
    except AccountError as e:
        print(f"[錯誤] {e}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
