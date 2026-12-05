from .common import *  # noqa: F401,F403
from .ui import c




def _ttl_to_os(ttl: int, window: int = 0) -> str:
    exact = None
    wildcard = None
    for (tmin, tmax), win, label in _OS_SIGS:
        if tmin <= ttl <= tmax:
            if win == window and win != 0:
                exact = label
                break
            if win == 0 and wildcard is None:
                wildcard = label
    if exact:
        return exact
    if wildcard:
        return wildcard
    return f"Unknown (TTL={ttl})"




def fingerprint_os_icmp(ip: str, iface: Optional[str] = None,
                        timeout: int = 3
                        ) -> Tuple[Optional[str], Optional[int], Optional[int]]:
    try:
        kw: Dict[str, Any] = {}
        if iface:
            kw["iface"] = iface
        pkt = scapy.IP(dst=ip, ttl=128) / scapy.ICMP()
        ans = scapy.sr1(pkt, timeout=timeout, verbose=False, **kw)
        if ans and ans.haslayer(IP):
            ttl = int(ans[IP].ttl)
            return _ttl_to_os(ttl), ttl, 0
    except Exception:
        pass
    return None, None, None




def fingerprint_os_tcp(ip: str, port: int = 80, iface: Optional[str] = None,
                       timeout: int = 3
                       ) -> Tuple[Optional[str], Optional[int], Optional[int]]:
    try:
        kw: Dict[str, Any] = {}
        if iface:
            kw["iface"] = iface
        syn = (scapy.IP(dst=ip) /
               scapy.TCP(dport=port, flags="S",
                         seq=random.randint(1000, 65000),
                         options=[("MSS", 1460), ("SAckOK", b""),
                                  ("Timestamp", (0, 0)),
                                  ("NOP", None), ("WScale", 7)]))
        ans = scapy.sr1(syn, timeout=timeout, verbose=False, **kw)
        if ans and ans.haslayer(TCP) and ans.haslayer(IP):
            ttl = int(ans[IP].ttl)
            win = int(ans[TCP].window)
            guess = _ttl_to_os(ttl, win)
            try:
                scapy.send(
                    scapy.IP(dst=ip) / scapy.TCP(dport=port, flags="R",
                                                  seq=ans[TCP].ack),
                    verbose=False, **kw)
            except Exception:
                pass
            return guess, ttl, win
    except Exception:
        pass
    return None, None, None




def fingerprint_host(ip: str, iface: Optional[str] = None) -> str:
    for port in (80, 443, 22, 445):
        guess, ttl, win = fingerprint_os_tcp(ip, port=port, iface=iface)
        if guess:
            return f"{guess}  {c(DM, f'[TTL={ttl} WIN={win} port={port}]')}"
    guess, ttl, _ = fingerprint_os_icmp(ip, iface=iface)
    if guess:
        return f"{guess}  {c(DM, f'[TTL={ttl} ICMP]')}"
    return c(DM, "N/A")




def score_host_risk(vendor: str, open_ports: Optional[List[int]] = None,
                    os_guess: str = "") -> Tuple[int, str, str]:
    score = 10
    reasons: List[str] = []
    vlow = (vendor or "").lower()
    oslow = (os_guess or "").lower()
    if any(x in vlow for x in _VM_VENDORS):
        score += 5
        reasons.append("virtual NIC")
    if any(x in vlow for x in _IOT_VENDORS):
        score += 15
        reasons.append("IoT-class vendor")
    if "cisco" in vlow or "network" in oslow:
        score += 10
        reasons.append("infra device")
    if "windows xp" in oslow or "windows vista" in oslow:
        score += 25
        reasons.append("EOL OS signature")
    ports = open_ports or []
    for p in ports:
        if p in _HIGH_RISK_PORTS:
            score += 12
            reasons.append(f"high-risk port {p}")
        elif p in _MED_RISK_PORTS:
            score += 4
            reasons.append(f"exposed {p}")
    if len(ports) >= 8:
        score += 10
        reasons.append("wide attack surface")
    score = max(0, min(100, score))
    if score >= 70:
        level = "CRITICAL"
    elif score >= 45:
        level = "HIGH"
    elif score >= 25:
        level = "MEDIUM"
    else:
        level = "LOW"
    return score, level, (", ".join(reasons[:5]) if reasons else "baseline")




def _color_risk(level: str) -> str:
    return {
        "CRITICAL": RD + BD,
        "HIGH": OR,
        "MEDIUM": YL,
        "LOW": GR,
    }.get(level, WH)
