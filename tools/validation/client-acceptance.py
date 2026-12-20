#!/usr/bin/env python3
"""Private isolated operator-side acceptance for a reviewed domain-mode deployment."""
import argparse
import collections
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit

HOST = SERVER = IP = SSH_HOST = None
SUB_PORT = 8448
USE_SUDO = False
EXPECTED_USAGE_TOTAL = None
PROFILES = {"mihomo": "mihomo.yaml", "shadowrocket": "shadowrocket.txt", "v2rayng": "v2rayng.txt"}
PORTS = {"REALITY": 443, "XHTTP": 8443, "AnyTLS": 2053, "Hysteria2": 8444,
         "TUIC": 8445, "Shadowsocks": 8388, "Trojan": 8446, "VMess": 8447}
TYPES = ["vless", "vless", "anytls", "hysteria2", "tuic", "ss", "trojan", "vmess"]

class CheckError(Exception):
    pass

def require(condition, message):
    if not condition:
        raise CheckError(message)

def private_write(path, data):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
        f.write(data)

def run(cmd, **kwargs):
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          timeout=kwargs.pop("timeout", 40), **kwargs)

def get_ssh_metadata():
    prefix = "sudo -n " if USE_SUDO else ""
    command = (prefix + "/usr/local/bin/vpn-sub urls && " + prefix + "sha256sum /etc/vpn-deploy/subscriptions/mihomo.yaml "
               "/etc/vpn-deploy/subscriptions/shadowrocket.txt /etc/vpn-deploy/subscriptions/v2rayng.txt")
    ret = run(["ssh", "-n", "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
               SSH_HOST, command])
    require(ret.returncode == 0, "SSH or noninteractive sudo failed. Check the selected alias and access.")
    urls, hashes, tokens = {}, {}, set()
    for line in ret.stdout.decode("ascii").splitlines():
        if "\t" in line:
            label, url = line.split("\t", 1)
            require(label in PROFILES and label not in urls, "Unexpected subscription URL inventory.")
            match = re.fullmatch(r"https://" + re.escape(HOST) + rf":{SUB_PORT}/([0-9a-f]{{64}})/" +
                                 re.escape(PROFILES[label]), url)
            require(match is not None, "Unexpected subscription URL.")
            urls[label] = url
            tokens.add(match[1])
        else:
            match = re.fullmatch(r"([0-9a-f]{64})  /etc/vpn-deploy/subscriptions/([a-z0-9.]+)", line)
            require(match is not None and match[2] in PROFILES.values() and match[2] not in hashes,
                    "Unexpected remote checksum inventory.")
            hashes[match[2]] = match[1]
    require(set(urls) == set(PROFILES) and set(hashes) == set(PROFILES.values()) and len(tokens) == 1,
            "Incomplete remote subscription inventory.")
    return urls, hashes

def curl(url, *extra, timeout=30):
    # Avoid exposing the private URL in process arguments or curl diagnostics.
    require(not any(c in url for c in '\r\n"\\'), "Unsafe URL.")
    return run(["curl", "-q", "--silent", "--show-error", "--fail",
                "--proto", "=https", "--connect-timeout", "8", "--max-time", str(timeout-2),
                *extra, "--config", "-"],
               input=('url = "' + url + '"\n').encode(), timeout=timeout)

def verify_usage(raw,expected_total):
    values=[]
    for line in raw.decode('iso-8859-1').splitlines():
        if line.lower().startswith('subscription-userinfo:'):
            values.append(line.split(':',1)[1].strip())
    require(len(values)==1,"Missing or duplicate subscription-userinfo response header.")
    m=re.fullmatch(r"upload=([0-9]+); download=([0-9]+); total=([0-9]+)(?:; expire=([0-9]+))?",values[0])
    require(m is not None,"Invalid subscription-userinfo response header.")
    up,down,total=map(int,m.groups()[:3])
    require(total==expected_total and all(0<=x<=2**63-1 for x in (up,down,total)) and up+down<=2**63-1,
            "Unexpected usage quota or counters.")
    return up,down,total

def check_exports(work, urls, hashes):
    private_write(work/"subscription-urls.txt", "".join(f"{k}\t{v}\n" for k,v in urls.items()).encode())
    for label, filename in PROFILES.items():
        result = curl(urls[label], "--noproxy", "*", "--ipv4")
        require(result.returncode == 0, f"Public HTTPS download failed for {filename} (curl {result.returncode}).")
        body = result.stdout
        require(hashlib.sha256(body).hexdigest() == hashes[filename], f"Checksum mismatch for {filename}.")
        private_write(work/filename, body)
        if label == "mihomo":
            profile = json.loads(body)
            nodes = profile["proxies"]
            require([n["name"] for n in nodes] == list(PORTS) and
                    [n["type"] for n in nodes] == TYPES and
                    all(n["server"] == SERVER and n["port"] == PORTS[n["name"]]
                        and not n.get("skip-cert-verify", False) for n in nodes),
                    "Unexpected Mihomo proxy inventory or TLS setting.")
            require(profile["proxy-groups"] == [{"name":"VPN","type":"select","proxies":list(PORTS)}]
                    and profile["rules"] == ["MATCH,VPN"], "Unexpected routing policy.")
            count = len(nodes)
        else:
            links = body.decode().splitlines()
            expected = ["vless", "vless", "anytls", "hysteria2", "tuic", "ss", "trojan", "vmess"]
            if label == "v2rayng":
                expected = [expected[i] for i in (0,1,5,6,7)]
            require([urlsplit(x).scheme for x in links] == expected, "Unexpected link inventory.")
            count = len(links)
        if EXPECTED_USAGE_TOTAL is not None:
            head=curl(urls[label],"--head","--noproxy","*","--ipv4")
            require(head.returncode==0,f"Usage header request failed for {filename}.")
            up,down,total=verify_usage(head.stdout,EXPECTED_USAGE_TOTAL)
            print(f"PASS: {filename} usage header: {up+down}/{total} bytes (subscription metadata)")
        print(f"PASS: external HTTPS + server checksum + {filename} ({count} nodes/links)", flush=True)
    return json.loads((work/"mihomo.yaml").read_bytes())

def select_core(explicit):
    if explicit:
        p = Path(explicit).expanduser()
        require(p.is_file() and os.access(p, os.X_OK), "Specified Mihomo binary is not executable.")
        return p.resolve()
    found = shutil.which("mihomo")
    if found:
        return Path(found).resolve()
    names = {"mihomo", "verge-mihomo", "mihomo-alpha", "clash-meta", "verge-mihomo-alpha"}
    for base in (Path("/Applications/Clash Verge.app/Contents"), Path.home()/"Applications/Clash Verge.app/Contents"):
        if base.is_dir():
            for p in sorted(base.rglob("*")):
                if p.name in names and p.is_file() and os.access(p, os.X_OK):
                    return p.resolve()
    return None

def free_ports():
    with socket.socket() as a, socket.socket() as b:
        a.bind(("127.0.0.1", 0)); b.bind(("127.0.0.1", 0))
        return a.getsockname()[1], b.getsockname()[1]

def controller(port, secret, path, method="GET", payload=None):
    with_context = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        with_context.request(method, path, json.dumps(payload).encode() if payload is not None else None,
                             {"Authorization":"Bearer "+secret, "Content-Type":"application/json"})
        resp = with_context.getresponse()
        return resp.status, resp.read(262144)
    finally:
        with_context.close()

def select_node(port, secret, node):
    code, _ = controller(port, secret, "/proxies/VPN", "PUT", {"name":node})
    require(code == 204, "Mihomo API selector update failed.")
    code, body = controller(port, secret, "/proxies/VPN")
    require(code == 200 and json.loads(body).get("now") == node, "Mihomo selection verification failed.")

def recv_exact(sock, n):
    data = bytearray()
    while len(data) < n:
        part = sock.recv(n-len(data))
        if not part:
            raise OSError("SOCKS control channel closed")
        data.extend(part)
    return bytes(data)

def shadowsocks_udp(port):
    # Send a conventional DNS query through a SOCKS5 UDP relay on the chosen node.
    # DNS service is disabled in the temporary local core configuration.
    with socket.create_connection(("127.0.0.1", port), timeout=8) as tcp,          socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.bind(("127.0.0.1", 0))
        udp.settimeout(8)
        tcp.sendall(b"\x05\x01\x00")
        require(recv_exact(tcp, 2) == b"\x05\x00", "SOCKS5 UDP greeting rejected.")
        tcp.sendall(b"\x05\x03\x00\x01" + socket.inet_aton("127.0.0.1") +
                    struct.pack("!H", udp.getsockname()[1]))
        header = recv_exact(tcp, 4)
        require(header[:3] == b"\x05\x00\x00", "SOCKS5 UDP associate rejected.")
        if header[3] == 1:
            relay = socket.inet_ntoa(recv_exact(tcp, 4))
        elif header[3] == 3:
            relay = recv_exact(tcp, recv_exact(tcp,1)[0]).decode("ascii")
        else:
            raise CheckError("SOCKS5 returned a non-IPv4 UDP relay.")
        relay_port = struct.unpack("!H", recv_exact(tcp, 2))[0]
        require(relay in ("127.0.0.1", "0.0.0.0", "localhost") and relay_port > 0,
                "SOCKS5 relay is not local.")
        for resolver in ("1.1.1.1", "8.8.8.8"):
            ident = secrets.randbelow(65536)
            question = struct.pack("!6H",ident,0x0100,1,0,0,0) + b"\x07example\x03com\x00\x00\x01\x00\x01"
            header = b"\0\0\0\x01" + socket.inet_aton(resolver) + struct.pack("!H",53)
            udp.sendto(header+question, ("127.0.0.1",relay_port))
            try:
                datagram, sender = udp.recvfrom(4096)
            except socket.timeout:
                continue
            if sender[0] != "127.0.0.1" or datagram[:4] != b"\0\0\0\x01" or len(datagram) < 22:
                continue
            if datagram[4:10] != header[4:10]:
                continue
            rid, flags, qd, an, _, _ = struct.unpack("!6H",datagram[10:22])
            if rid == ident and flags & 0x8000 and flags & 0xF == 0 and qd == 1 and an >= 1:
                return True
        return False

def test_core(work, profile, core):
    v = run([str(core), "-v"], timeout=10)
    require(v.returncode == 0 and b"Mihomo" in v.stdout + v.stderr, "Selected executable did not identify as Mihomo.")
    print("Client core:", core)
    print((v.stdout or v.stderr).decode(errors="replace").splitlines()[0])
    sandbox = work/"temporary-core"
    sandbox.mkdir(mode=0o700)
    mixed, api = free_ports()
    secret = secrets.token_hex(32)
    cfg = dict(profile)
    cfg.update({"mixed-port":mixed, "allow-lan":False, "bind-address":"127.0.0.1",
                "external-controller":f"127.0.0.1:{api}", "secret":secret,
                "mode":"rule", "ipv6":False, "tun":{"enable":False},
                "dns":{"enable":False}, "profile":{"store-selected":False,"store-fake-ip":False},
                "log-level":"warning"})
    config = sandbox/"acceptance.json"
    private_write(config,json.dumps(cfg).encode())
    cmd = [str(core), "-d", str(sandbox), "-f", str(config)]
    checked = run(cmd+["-t"],timeout=30)
    private_write(work/"mihomo-config-test.log",checked.stdout+checked.stderr)
    require(checked.returncode == 0, "Mihomo config validation failed. Private log retained.")
    results = {}
    with os.fdopen(os.open(work/"mihomo-runtime.log",os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),"wb") as log:
        process = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=log, stderr=log)
        try:
            for _ in range(60):
                require(process.poll() is None,"Temporary Mihomo exited. Private log retained.")
                try:
                    code,_ = controller(api,secret,"/version")
                    if code == 200:
                        break
                except (OSError,http.client.HTTPException):
                    pass
                time.sleep(0.5)
            else:
                raise CheckError("Temporary Mihomo controller did not become ready.")
            for name in PORTS:
                select_node(api,secret,name)
                started = time.monotonic()
                result = False
                for endpoint in ("https://api.ipify.org/", "https://checkip.amazonaws.com/"):
                    res = curl(endpoint, "--noproxy", "", "--proxy", f"http://127.0.0.1:{mixed}", timeout=25)
                    try:
                        seen = str(ipaddress.IPv4Address(res.stdout.decode().strip())) if res.returncode == 0 else ""
                    except (ValueError,UnicodeError):
                        seen = ""
                    if seen == IP:
                        result = True
                        break
                results[name] = result
                print(("PASS" if result else "FAIL")+f": {name} — verified egress "+
                      (IP if result else "not verified")+f" ({time.monotonic()-started:.1f}s)",flush=True)
            select_node(api,secret,"Shadowsocks")
            try:
                udp_ok = shadowsocks_udp(mixed)
            except (OSError,CheckError,ValueError):
                udp_ok = False
            print(("PASS" if udp_ok else "FAIL")+": Shadowsocks UDP relay DNS test",flush=True)
            return all(results.values()) and udp_ok
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
            # Remove the temporary configuration containing the controller secret and proxy credentials.
            shutil.rmtree(sandbox)

def main():
    global HOST, SERVER, IP, SSH_HOST, SUB_PORT, USE_SUDO, EXPECTED_USAGE_TOTAL
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host",required=True,help="existing SSH alias")
    parser.add_argument("--sudo",action="store_true")
    parser.add_argument("--subscription-host",required=True)
    parser.add_argument("--server",required=True)
    parser.add_argument("--egress-ip",required=True)
    parser.add_argument("--subscription-port",type=int,default=8448)
    parser.add_argument("--expected-usage-total",type=int,help="Expected subscription-userinfo total in bytes; also validate header")
    parser.add_argument("--mihomo",help="Path to an already installed Mihomo executable")
    parser.add_argument("--profiles-only",action="store_true",help="Only download and verify the three profiles")
    args=parser.parse_args()
    require(sys.platform=="darwin" and os.geteuid()!=0,"Run as your ordinary Mac user.")
    require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}",args.host),"Invalid SSH alias.")
    host_re=r"[a-zA-Z0-9](?:[a-zA-Z0-9.-]{0,251}[a-zA-Z0-9])?"
    require(all(re.fullmatch(host_re,x) for x in (args.subscription_host,args.server)),"Invalid DNS hostname.")
    require(1<=args.subscription_port<=65535,"Invalid subscription port.")
    HOST,SERVER= args.subscription_host,args.server
    IP=str(ipaddress.IPv4Address(args.egress_ip))
    SSH_HOST,SUB_PORT,USE_SUDO=args.host,args.subscription_port,args.sudo
    EXPECTED_USAGE_TOTAL=args.expected_usage_total
    require(EXPECTED_USAGE_TOTAL is None or 0<EXPECTED_USAGE_TOTAL<=2**63-1,"Invalid usage quota.")
    os.umask(0o077)
    work=Path(tempfile.mkdtemp(prefix="vpn-client-acceptance-",dir=Path.home()))
    print("Private results directory:",work,flush=True)
    print("========== PUBLIC SUBSCRIPTION VERIFICATION ==========",flush=True)
    urls,hashes=get_ssh_metadata()
    profile=check_exports(work,urls,hashes)
    if args.profiles_only:
        print("PASS: public subscription profiles. Client traffic not tested.")
        return 0
    core=select_core(args.mihomo)
    if core is None:
        print("Mihomo binary not found. Profiles passed; client traffic not tested.")
        print("Use --mihomo with the path to an existing executable, or import the private profile into your client.")
        return 2
    print("========== ISOLATED MIHOMO ACCEPTANCE ==========",flush=True)
    ok=test_core(work,profile,core)
    print("Temporary client stopped; existing Clash Verge profile and system proxy unchanged.")
    print("PASS: all eight nodes and Shadowsocks UDP relay" if ok else "Client acceptance incomplete; review private logs.")
    return 0 if ok else 1

if __name__=="__main__":
    try:
        sys.exit(main())
    except (Exception,KeyboardInterrupt) as exc:
        # Exception text from network, parser or subprocess libraries may contain secrets.
        print(str(exc) if isinstance(exc,CheckError) else f"STOP: {type(exc).__name__}. Review private results.",file=sys.stderr)
        sys.exit(1)
