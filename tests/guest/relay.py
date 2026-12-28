#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""relay.py - "rmc-radiusd portal --stations --relay" end to end on a Linux build host, without root: its own user and
network namespace is the AP, a second one the guest, and between them a veth pair stands in for the guest network wlan40.
This script plays the driver with the patched module: it takes the guest's web requests off wlan40 while the guest is not
signed in and hands them over on lo.

Usage: unshare -Urnm python3 tests/guest/relay.py <host build of the roles>"""
import http.client, os, re, select, socket, struct, subprocess, sys, tempfile, threading, time, urllib.parse

GUEST_MAC, GUEST = "02:00:00:00:01:01", "10.95.0.5"
AP_MAC = "02:00:00:00:00:aa"
WEB = "93.184.216.34"
passed = failed = 0


def check(what, ok):
    global passed, failed
    passed, failed = passed + bool(ok), failed + (not ok)
    print(("ok   " if ok else "FAIL ") + what, flush=True)


def sh(cmd):
    subprocess.run(cmd, shell=True, check=True)


def guest_run(code, *args, timeout=20):
    r = subprocess.run(["nsenter", f"--net=/proc/{guest_ns.pid}/ns/net", sys.executable, "-c", code, *args],
                       capture_output=True, text=True, timeout=timeout)
    return r.stdout.strip() + r.stderr.strip()[-300:]


HTTP = """
import http.client, sys
host, method, path, body = sys.argv[1:5]
c = http.client.HTTPConnection(host, 80, timeout=float(sys.argv[5]))
try:
    c.request(method, path, body or None, {"Host": "www.example.test"})
    r = c.getresponse()
    print(r.status, r.getheader("Location") or "-", r.read().decode()[:6000].replace(chr(10), " "))
except Exception as e:
    print("none", type(e).__name__)
"""


def get(path, method="GET", body="", host=WEB, wait=3):
    return guest_run(HTTP, host, method, path, body, str(wait))


def signed_in():
    with open(stations) as f:
        return f.read().split()[2] == "1"


def driver():
    """The driver and the module of 9.12.3, for this one guest."""
    rx = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800))
    rx.bind(("wlan40", 0x0800))
    lo = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
    lo.bind(("lo", 0))
    while True:
        f, a = rx.recvfrom(2048)
        if a[2] == socket.PACKET_OUTGOING or f[6:12] != bytes.fromhex(GUEST_MAC.replace(":", "")):
            continue
        cleared = open(stations + ".redirect").read().split()[1] == "0"
        if not signed_in() and cleared and f[23] == 6 and f[36:38] == b"\0\x50" and module:
            lo.send(bytes.fromhex(AP_MAC.replace(":", "")) + f[6:12] + b"\x88\xb5" + f[14:])


binary = os.path.abspath(sys.argv[1])
tmp = tempfile.mkdtemp()
stations = tmp + "/stations"
module = True
with open(stations, "w") as f:
    f.write(f"{GUEST} {GUEST_MAC} 0\n")
with open(stations + ".redirect", "w") as f:
    f.write("wlan40 1\n")

guest_ns = subprocess.Popen(["unshare", "-n", "sleep", "300"])
portal = None
try:
    time.sleep(0.5)
    sh("ip link set lo up; ip link add wlan40 address " + AP_MAC + " type veth peer name g0 address " + GUEST_MAC)
    sh(f"ip link set g0 netns {guest_ns.pid}; ip link set wlan40 up")
    # As on the AP: the interface is there for frames only, and nothing on it has an address.
    sh("sysctl -qw net.ipv6.conf.all.disable_ipv6=1; ethtool -K wlan40 tx off >/dev/null 2>&1 || true")
    sh(f"nsenter --net=/proc/{guest_ns.pid}/ns/net sh -c 'ip addr add {GUEST}/24 dev g0; ip link set g0 up; "
       f"ip route add default via 10.95.0.1; ip neigh add 10.95.0.1 lladdr 02:00:00:00:00:01 dev g0; "
       f"ethtool -K g0 tx off >/dev/null 2>&1 || true'")
    threading.Thread(target=driver, daemon=True).start()

    tainted, off = tmp + "/tainted", tmp + "/guest-page.off"
    with open(tainted, "w") as f:
        f.write("1\n")
    env = dict(os.environ, RMC_STATIONS=stations, RMC_TAINTED=tainted, RMC_GUEST_PAGE_OFF=off)
    cmd = [binary, "portal", "--stations", "--relay", "--address", "169.254.17.11", "--terms", "--sessions", tmp + "/sessions",
           "--session", "60", "--grace", "30", "--log", tmp + "/log"]
    check("another address is refused", subprocess.run([c if c != "169.254.17.11" else "10.0.0.1" for c in cmd], env=env,
                                                      capture_output=True, timeout=10).returncode == 2)
    check("nothing answers without the portal", get("/", wait=1.5).startswith("none"))
    # /sys shows the devices of the namespace it was mounted in.
    def device():
        return subprocess.run(["ip", "-d", "addr", "show", "dev", "rmcguest"], capture_output=True, text=True).stdout
    # A tun device faults the kernel of 9.12.3: one that has the name already is not used either.
    sh("ip tuntap add dev rmcguest mode tun")
    portal = subprocess.Popen(cmd, env=env)
    time.sleep(1.5)
    check("a tun device of that name is not used", get("/", wait=1.5).startswith("none") and "type tun" in device()
          and "169.254.17.11" not in device() and "UP" not in device())
    sh("ip tuntap del dev rmcguest mode tun")
    time.sleep(1.5)
    check("its own is a tap device", "type tap" in device() and "link/ether" in device())

    r = get("/news?x=1")
    m = re.match(r"302 (/login\?t=\S+)", r)
    check("a web request is sent to the form", m)
    form = get(m.group(1)) if m else ""
    check("the form is on the address the guest asked for", form.startswith("200") and "Accept and connect" in form)
    check("the guest is not signed in by that", not signed_in())
    check("a long answer arrives whole", "</html>" in form)
    ticket = re.search(r'name="t" value="([^"]+)"', form)
    body = urllib.parse.urlencode({"t": ticket.group(1) if ticket else "", "accept": "1"})
    module = False
    check("without the module nothing answers", get("/login", "POST", body, wait=1.5).startswith("none") and not signed_in())
    module = True
    listening = subprocess.run("ss -Hltn", shell=True, capture_output=True, text=True).stdout
    check("the portal listens on its own device alone", re.findall(r"\S+:9999", listening) == ["169.254.17.11%rmcguest:9999"])
    # Even when it sends to the AP's own MAC and the AP has an address on that network.
    sh(f"ip addr add 10.95.0.2/24 dev wlan40; nsenter --net=/proc/{guest_ns.pid}/ns/net ip neigh replace 10.95.0.1 lladdr {AP_MAC} dev g0")
    direct = guest_run("import socket\ns=socket.socket(); s.settimeout(1.5)\ntry:\n s.connect(('169.254.17.11',9999)); print('open')\n"
                       "except Exception as e: print('closed')")
    check("a guest cannot reach it past the redirect", direct == "closed")
    sh(f"ip addr del 10.95.0.2/24 dev wlan40; nsenter --net=/proc/{guest_ns.pid}/ns/net ip neigh replace 10.95.0.1 lladdr 02:00:00:00:00:01 dev g0")

    with open(stations + ".redirect", "w") as f:
        f.write("wlan40 1\n")
    time.sleep(2.2)
    check("a redirect the firmware sets again is taken again", open(stations + ".redirect").read().split()[1] == "0"
          and get("/").startswith("302"))

    # Killed outright: the keeper starts it again, and the form of before is no longer good.
    children = subprocess.run(["pgrep", "-P", str(portal.pid)], capture_output=True, text=True).stdout.split()
    os.kill(int(children[0]), 9)
    time.sleep(3.5)
    form = get(re.match(r"302 (\S+)", get("/")).group(1))
    check("it comes back after it was killed", form.startswith("200"))
    ticket = re.search(r'name="t" value="([^"]+)"', form).group(1)

    r = get("/login", "POST", urllib.parse.urlencode({"t": ticket, "accept": "1"}))
    check("accepting signs the guest in", r.startswith("200") and "You are connected" in r and signed_in())
    check("its requests are its own from then on", get("/", wait=1.5).startswith("none"))

    # The kernel faults, whatever the reason: the device goes at once, and does not come back at the next start either.
    with open(tainted, "w") as f:
        f.write("129\n")
    time.sleep(1.5)
    check("after a kernel fault the device is gone", not device())
    check("and the next start is told", open(off).read() == "fault\n")
    with open(stations, "w") as f:
        f.write(f"{GUEST} {GUEST_MAC} 0\n")
    check("a session goes on without it", time.sleep(2) or signed_in())
    with open(tainted, "w") as f:
        f.write("1\n")
    time.sleep(1.5)
    check("the mark alone keeps it off", not device())
    os.unlink(off)
    time.sleep(1.5)
    check("without the mark it is there again", device())

    # A second portal while the first is ending waits for the device.
    other = subprocess.Popen(cmd, env=env)
    time.sleep(1.5)
    portal.terminate()
    portal.wait(5)
    portal = other
    with open(stations, "w") as f:
        f.write(f"{GUEST} {GUEST_MAC} 0\n")
    time.sleep(3)
    check("the next one takes the device over and knows the session", signed_in())
    portal.terminate()
    portal.wait(5)
    portal = None
    check("the device goes with it", "rmcguest" not in subprocess.run(["ip", "link"], capture_output=True, text=True).stdout)
    if failed:
        print(open(tmp + "/log").read())
finally:
    if portal:
        portal.kill()
    guest_ns.kill()
print(f"relay: {passed} passed, {failed} failed")
sys.exit(failed != 0)
