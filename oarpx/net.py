from .common import *  # noqa: F401,F403



def valid_ipv4(ip: str) -> bool:
    try:
        ipaddress.IPv4Address(ip.strip())
        return True
    except Exception:
        return False



def valid_network(cidr: str) -> bool:
    try:
        ipaddress.IPv4Network(cidr.strip(), strict=False)
        return True
    except Exception:
        return False



def list_interfaces() -> List[str]:
    names: List[str] = []
    if SCAPY_OK:
        try:
            names = list(scapy.get_if_list())
        except Exception:
            names = []
    if not names:
        try:
            names = [n for n in os.listdir("/sys/class/net") if n]
        except Exception:
            names = ["eth0"]
    return names



def default_iface() -> str:
    for n in list_interfaces():
        if n == "lo":
            continue
        try:
            with open(f"/sys/class/net/{n}/operstate") as f:
                if f.read().strip() == "up":
                    return n
        except Exception:
            pass
    ifaces = [n for n in list_interfaces() if n != "lo"]
    return ifaces[0] if ifaces else "eth0"



def detect_gateway(iface: str) -> Optional[str]:
    try:
        with open("/proc/net/route") as f:
            next(f)
            for line in f:
                parts = line.strip().split()
                if len(parts) < 3:
                    continue
                if parts[0] != iface:
                    continue
                if parts[1] != "00000000":
                    continue
                gw_hex = parts[2]
                b = bytes.fromhex(gw_hex)
                ip = ".".join(str(x) for x in reversed(b))
                if valid_ipv4(ip) and ip != "0.0.0.0":
                    return ip
    except Exception:
        pass
    try:
        import subprocess
        out = subprocess.check_output(
            ["ip", "route", "show", "default", "dev", iface],
            stderr=subprocess.DEVNULL, text=True, timeout=3)
        m = re.search(r"via\s+(\d+\.\d+\.\d+\.\d+)", out)
        if m and valid_ipv4(m.group(1)):
            return m.group(1)
    except Exception:
        pass
    return None
