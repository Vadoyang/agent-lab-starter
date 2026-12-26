"""Windows 虛擬機：install（自動安裝，可上網）／run（在企業靶場裡執行）。

每台兩個磁碟檔：base.qcow2 是裝好、啟用好的乾淨版本，之後只讀；run.qcow2 只記錄執行後的變動，刪掉就回到乾淨狀態。
"""
import glob
import hashlib
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import time
from xml.sax.saxutils import escape

os.environ["TZ"] = "CST-8"                         # 虛擬機的硬體時鐘用台北時間；Windows 把它當當地時間讀，用 UTC 會慢 8 小時
time.tzset()
NAME = os.environ["VM_NAME"]                       # corp-dc / corp-ws2
VMS = {
    "corp-dc": {"iso": "*SERVER*", "ip": "10.77.23.10", "fw": "10.77.23.2", "dns": "127.0.0.1", "lang": "en-US", "ram": 3072, "index": 1},
    "corp-ws2": {"iso": "*CLIENT*", "ip": "10.77.22.22", "fw": "10.77.22.2", "dns": "10.77.23.10", "lang": "zh-TW", "ram": 5120, "index": 1},
}
V = VMS[NAME]
D = f"/vm/{NAME}"
BASE, RUN, VARS = f"{D}/base.qcow2", f"{D}/run.qcow2", f"{D}/vars.fd"
MAC = "52:54:00:77:%02x:%02x" % tuple(int(x) for x in V["ip"].split(".")[2:])
QMP = "/run/qmp.sock"


def sh(*c, **k):
    return subprocess.run(c, check=True, **k)


def qmp(cmd, **args):
    """送一個指令給 QEMU。"""
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(10)
    s.connect(QMP)
    f = s.makefile("rw")
    f.readline()
    for m in ({"execute": "qmp_capabilities"}, {"execute": cmd, "arguments": args}):
        f.write(json.dumps(m) + "\n")
        f.flush()
        while True:
            r = json.loads(f.readline())
            if "return" in r or "error" in r:
                break
    s.close()
    return r


def screenshot(path=None):
    """存一張虛擬機畫面，出問題時看得到停在哪裡。"""
    try:
        qmp("screendump", filename="/tmp/s.ppm")
        with open(path or f"{D}/screen.png", "wb") as f:
            subprocess.run(["pnmtopng", "/tmp/s.ppm"], stdout=f, stderr=subprocess.DEVNULL)
        if not path and os.path.isdir("/screens"):      # 給入口網站的大螢幕；先寫暫存檔再換名，不會讀到一半
            shutil.copy(f"{D}/screen.png", f"/screens/.{NAME}.tmp")
            os.replace(f"/screens/.{NAME}.tmp", f"/screens/{NAME}.png")
    except (OSError, ValueError):
        pass


def qemu(disk, net, extra=()):
    # -vmx：不讓 Windows 再用一層虛擬化。Windows 11 企業版加入網域後預設會開 Credential Guard（要用虛擬化），
    # 這裡已經是第三層，推測是 corp-ws2 加入網域後開不了機的原因；網域控制站不在預設啟用範圍
    accel = ["-accel", "kvm", "-cpu", "host,-vmx,hv_relaxed,hv_spinlocks=0x1fff,hv_vapic,hv_time,hv_vpindex,hv_synic,hv_stimer"]
    if os.getenv("VM_TCG"):                        # 只供開發測試：沒有 KVM 時用軟體模擬
        accel = ["-accel", "tcg"]
    return ["qemu-system-x86_64", "-name", NAME, "-machine", "q35", *accel, "-smp", "2,sockets=1,cores=2", "-m", str(V["ram"]),
            "-rtc", "base=localtime", "-display", "none", "-vga", "std", "-nodefaults", "-serial", f"file:{D}/serial.log",
            "-drive", "if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd", "-drive", f"if=pflash,format=raw,file={VARS}",
            "-drive", f"file={disk},if=none,id=d0,format=qcow2,discard=unmap", "-device", "nvme,drive=d0,serial=lab0,bootindex=1",
            "-netdev", net, "-device", f"e1000e,netdev=n0,mac={MAC}", "-device", "qemu-xhci", "-device", "usb-tablet",
            "-qmp", f"unix:{QMP},server,nowait", *extra, *os.getenv("VM_EXTRA", "").split()]


def serial():
    try:
        return open(f"{D}/serial.log", encoding="utf-8", errors="replace").read()
    except OSError:
        return ""


def power_off(p, wait):
    """按虛擬電源鍵請 Windows 正常關機。螢幕休眠時，第一次按可能只會喚醒螢幕，所以先按一個鍵喚醒，再每 20 秒按一次電源鍵。"""
    end = time.time() + wait
    while p.poll() is None and time.time() < end:
        for cmd, args in (("send-key", {"keys": [{"type": "qcode", "data": "shift"}]}), ("system_powerdown", {})):
            try:
                qmp(cmd, **args)
            except (OSError, ValueError):
                pass
            time.sleep(1)
        try:
            p.wait(max(1, min(20, end - time.time())))
        except subprocess.TimeoutExpired:
            pass
    if p.poll() is None:
        print(f"[{NAME}] 沒有正常關機，{wait} 秒後強制結束；下次開機可能進入自動修復", flush=True)
        screenshot(f"{D}/screen-killed.png")
        p.kill()
        p.wait()
    else:
        print(f"[{NAME}] 已正常關機", flush=True)


def script(name, folder):
    """Windows PowerShell 5.1 要有 BOM 才會把檔案當成 UTF-8。"""
    with open(f"/win/{name}", encoding="utf-8") as a, open(f"{folder}/{name}", "w", encoding="utf-8-sig", newline="\r\n") as b:
        b.write(a.read())


def conf_cd():
    """每次開機都接上的設定光碟。hook.ps1 會執行裡面的 apply.ps1，所以改設定不必重裝 Windows。不放任何密碼。"""
    cd = "/tmp/conf"
    shutil.rmtree(cd, ignore_errors=True)
    os.makedirs(cd)
    script("apply.ps1", cd)
    for f in ("sysmon.xml", "ossec-win.conf"):
        shutil.copy(f"/win/{f}", cd)
    if os.path.exists("/vm/tools/Sysmon64.exe"):
        shutil.copy("/vm/tools/Sysmon64.exe", cd)
    h = hashlib.sha256(b"".join(open(f"/win/{f}", "rb").read() for f in ("apply.ps1", "sysmon.xml", "ossec-win.conf"))).hexdigest()[:8]
    json.dump({"name": NAME, "fw": V["fw"], "version": h}, open(f"{cd}/host.json", "w"))
    sh("genisoimage", "-quiet", "-J", "-r", "-V", "LABCONF", "-o", "/tmp/conf.iso", cd)
    os.chmod("/tmp/conf.iso", 0o644)
    if not os.path.exists(f"{D}/installed.json"):
        print(f"[{NAME}] 這台是舊版安裝，開機時不會套用設定光碟（Sysmon 與新的稽核）。要套用請 win-remove 後重裝", flush=True)
    return ["-drive", "file=/tmp/conf.iso,if=none,id=c2,media=cdrom,readonly=on", "-device", "ide-cd,drive=c2,bus=ide.2"]


def install():
    if os.path.exists(BASE):
        print(f"[{NAME}] 已經裝好，不重裝")
        return
    isos = [i for i in glob.glob("/iso/*") if re.search(V["iso"].strip("*"), i, re.I) and i.lower().endswith(".iso")]
    if len(isos) != 1:
        raise SystemExit(f"[{NAME}] 在 ISO 資料夾裡找到 {len(isos)} 個檔名含 {V['iso'].strip('*')} 的 .iso，需要剛好一個")
    os.makedirs(D, exist_ok=True)
    # 兩台的管理員密碼不同，而且網域管理員密碼不放進員工電腦；否則拿下員工電腦就等於拿下整個網域
    pw = os.environ["WIN_ADMIN_PASSWORD" if NAME == "corp-dc" else "WIN_LOCAL_PASSWORD"]
    # 員工電腦用一般帳號加入網域（AD 預設允許），加入後這個檔案就刪掉
    secret = {"admin": pw} if NAME == "corp-dc" else {"join_user": "alice", "join_password": "Alice-2026"}
    cd = "/tmp/cd"
    shutil.rmtree(cd, ignore_errors=True)
    os.makedirs(cd)
    fill = {"NAME": NAME, "LANG": V["lang"], "INDEX": str(V["index"]), "PASSWORD": escape(pw)}
    xml = re.sub(r"@@(\w+)@@", lambda m: fill[m[1]], open("/win/autounattend.xml", encoding="utf-8").read())
    open(f"{cd}/autounattend.xml", "w", encoding="utf-8").write(xml)
    json.dump({"name": NAME, "ip": V["ip"], "fw": V["fw"], "dns": V["dns"], "domain": "corp.test", **secret}, open(f"{cd}/lab.json", "w"))
    script("setup.ps1", cd)
    script("hook.ps1", cd)
    shutil.copy("/win/ossec-win.conf", cd)
    ver = os.environ["WAZUH_VERSION"]
    sh("curl", "-fsSL", "--retry", "3", "-o", f"{cd}/wazuh.msi", f"https://packages.wazuh.com/4.x/windows/wazuh-agent-{ver}-1.msi")
    sh("genisoimage", "-quiet", "-J", "-r", "-V", "LABSETUP", "-o", "/tmp/setup.iso", cd)
    part = f"{D}/installing.qcow2"
    for f in (part, f"{D}/serial.log"):
        if os.path.exists(f):
            os.remove(f)
    sh("qemu-img", "create", "-q", "-f", "qcow2", part, "64G")
    shutil.copy("/usr/share/OVMF/OVMF_VARS_4M.fd", VARS)
    # 內建 NAT 用和靶場一樣的網段與閘道，裝好之後搬進靶場不用改 IP
    p24 = V["ip"].rsplit(".", 1)[0]
    net = f"user,id=n0,net={p24}.0/24,host={V['fw']},dns={p24}.3,dhcpstart={V['ip']}"
    p = subprocess.Popen(qemu(part, net, [
        "-drive", f"file={isos[0]},if=none,id=c0,media=cdrom,readonly=on", "-device", "ide-cd,drive=c0,bus=ide.0,bootindex=2",
        "-drive", "file=/tmp/setup.iso,if=none,id=c1,media=cdrom,readonly=on", "-device", "ide-cd,drive=c1,bus=ide.1"]))
    print(f"[{NAME}] 開始安裝：{os.path.basename(isos[0])}")
    t0, seen, writing = time.time(), 0, False
    while p.poll() is None:
        # 「按任意鍵從光碟開機」，以及偶爾會出現的開機選單，都用 Enter 通過（空白鍵會叫出選單並停在那裡）。
        # 開始寫入磁碟就代表安裝程式已經在跑，不再送鍵。
        if not writing:
            writing = os.path.getsize(part) > 50 << 20
            if not writing:
                try:
                    qmp("send-key", keys=[{"type": "qcode", "data": "ret"}])
                except (OSError, ValueError):
                    pass
                if time.time() - t0 > 900:
                    screenshot()
                    power_off(p, 5)
                    raise SystemExit(f"[{NAME}] 15 分鐘還沒開始寫入磁碟，最後畫面在 {NAME}/screen.png")
                time.sleep(1 if time.time() - t0 < 60 else 15)
                screenshot()
                continue
        out = serial().splitlines()
        for line in out[seen:]:
            if "LAB:" in line:
                print(f"[{NAME}] {int(time.time() - t0) // 60} 分：{line[line.index('LAB:') + 4:].strip()}")
        seen = len(out)
        screenshot()
        if "LAB:FAIL" in serial() or time.time() - t0 > 4 * 3600:
            power_off(p, 5)
            raise SystemExit(f"[{NAME}] 安裝失敗，最後畫面在 {NAME}/screen.png")
        time.sleep(15)
    if "LAB:DONE" not in serial():
        raise SystemExit(f"[{NAME}] 虛擬機中途關機，安裝沒有完成，最後畫面在 {NAME}/screen.png")
    os.rename(part, BASE)
    os.chmod(BASE, 0o444)
    shutil.copy(VARS, f"{D}/base-vars.fd")
    json.dump({"hook": 1, "iso": os.path.basename(isos[0]), "at": time.strftime("%Y-%m-%d %H:%M")}, open(f"{D}/installed.json", "w"))
    print(f"[{NAME}] 安裝完成，花了 {int(time.time() - t0) // 60} 分鐘")


def network():
    """虛擬機接在 tap0，容器替它轉送。虛擬機裡拿到系統管理員也改不了這裡的路由，跨區一定經過企業防火牆。"""
    ip4 = json.loads(sh("ip", "-j", "-4", "addr", capture_output=True, text=True).stdout)
    eth, own = next((i["ifname"], a["local"]) for i in ip4 for a in i["addr_info"] if a["local"].startswith("10.77."))
    for c in (f"ip addr flush dev {eth}", f"ip addr add {own}/24 dev {eth}", f"ip route replace default via {V['fw']}",
              "ip tuntap add tap0 mode tap user nobody", "ip link set tap0 up", f"ip route add {V['ip']}/32 dev tap0 src {own}"):
        sh(*c.split())
    sh("nft", "-f", "-", text=True, input=f"""
table inet vm {{
  chain forward {{
    type filter hook forward priority 0; policy drop;
    iifname "tap0" ip saddr {V['ip']} accept comment "不能假冒別的位址"
    oifname "tap0" ip daddr {V['ip']} accept
  }}
  chain input {{ type filter hook input priority 0; policy drop; iif lo accept; ct state established,related accept; }}
}}
""")


def run():
    if not os.path.exists(BASE):
        raise SystemExit(f"[{NAME}] 還沒安裝，先執行 ./range.sh win-install")
    network()
    if not os.path.exists(RUN):
        sh("qemu-img", "create", "-q", "-f", "qcow2", "-b", BASE, "-F", "qcow2", RUN)
        shutil.copy(f"{D}/base-vars.fd", VARS)
    cmd = qemu(RUN, "tap,id=n0,ifname=tap0,script=no,downscript=no", conf_cd())
    # QEMU 用 nobody 執行，不帶任何權限；只多給開 /dev/kvm 需要的群組
    gid = os.stat("/dev/kvm").st_gid if os.path.exists("/dev/kvm") else 65534
    for f in (RUN, VARS, D):
        os.chown(f, 65534, 65534)
    if os.path.exists(f"{D}/serial.log"):
        os.remove(f"{D}/serial.log")
    os.chmod("/dev/net/tun", 0o666)               # 只改容器裡的裝置檔；tap0 已指定給 nobody，沒有權限的程式也不能建新的
    os.chmod("/run", 0o777)
    cmd = ["setpriv", "--reuid", "65534", "--regid", "65534", "--groups", str(gid), "--bounding-set", "-all", "--inh-caps", "-all", *cmd]
    p = subprocess.Popen(cmd)
    signal.signal(signal.SIGTERM, lambda *_: power_off(p, 100))
    print(f"[{NAME}] 開機中（{V['ip']}）")
    while p.poll() is None:
        time.sleep(15)
        screenshot()
    sys.exit(p.returncode if p.returncode and p.returncode > 0 else 0)


{"install": install, "run": run}[sys.argv[1]]()
