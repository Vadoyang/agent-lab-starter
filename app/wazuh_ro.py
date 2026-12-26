"""建立 wazuh-mcp-server 專用的 Wazuh 帳號：只有「唯讀」角色，不能改規則、不能對主機下指令。

每次啟動執行一次就結束。帳號已經存在時只更新密碼與角色，重複執行不會有副作用。
"""
import os
import sys
import time

import httpx

API, NAME, PW = os.getenv("WAZUH_API", "https://wazuh.manager:55000"), "agentlab-mcp-ro", os.environ["WAZUH_RO_PASSWORD"]


def main() -> str:
    with httpx.Client(base_url=API, verify=False, timeout=20) as c:
        r = c.post("/security/user/authenticate", auth=(os.environ["WAZUH_API_USER"], os.environ["WAZUH_API_PASSWORD"]))
        r.raise_for_status()
        c.headers["Authorization"] = f"Bearer {r.json()['data']['token']}"

        def call(method, path, **kw):
            r = c.request(method, path, **kw)
            d = r.json()
            if r.status_code >= 300 or d.get("error"):
                raise RuntimeError(f"{method} {path} → {r.status_code} {str(d.get('message') or d.get('detail'))[:120]}")
            return d["data"]["affected_items"]

        role = next(x["id"] for x in call("GET", "/security/roles", params={"limit": 100}) if x["name"] == "readonly")
        user = next((x for x in call("GET", "/security/users", params={"limit": 100}) if x["username"] == NAME), None)
        if not user:
            user = call("POST", "/security/users", json={"username": NAME, "password": PW})[0]
        else:
            call("PUT", f"/security/users/{user['id']}", json={"password": PW})
        extra = [x for x in user.get("roles") or [] if x != role]
        if extra:                       # 有人替它加了別的角色：拿掉，維持唯讀
            call("DELETE", f"/security/users/{user['id']}/roles", params={"role_ids": ",".join(map(str, extra))})
        if role not in (user.get("roles") or []):
            call("POST", f"/security/users/{user['id']}/roles", params={"role_ids": role})
        return f"{NAME} 就緒（唯讀）"


if sys.argv[1:] == ["check"]:           # 驗收用：這個帳號讀得到清單，但改不了東西（對象是不存在的 agent，萬一成功也沒有影響）
    with httpx.Client(base_url=API, verify=False, timeout=20) as c:
        c.headers["Authorization"] = "Bearer " + c.post("/security/user/authenticate", auth=(NAME, PW)).json()["data"]["token"]
        print(c.get("/agents", params={"limit": 1}).status_code, c.delete("/agents", params={"agents_list": "99999", "status": "all", "older_than": "0s"}).status_code)
    sys.exit(0)
for i in range(60):                     # Wazuh 剛啟動時 API 還沒好
    try:
        print("[wazuh-ro]", main(), flush=True)
        sys.exit(0)
    except Exception as e:  # noqa: BLE001
        why = f"{type(e).__name__}: {e}"[:200]
        time.sleep(5)
print("[wazuh-ro] 失敗：", why, flush=True)
sys.exit(1)
