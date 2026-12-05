from .common import *  # noqa: F401,F403
from .engine import engine
from .fingerprint import _color_risk, score_host_risk
from .net import default_iface, list_interfaces, valid_ipv4
from .ui import c, log_dim, log_err, log_info, log_sec, log_warn, prompt, prompt_int




def _tcp_connect_scan(ip: str, port: int, timeout: float = 1.0) -> bool:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            return s.connect_ex((ip, port)) == 0
    except Exception:
        return False




def _syn_scan_port(ip: str, port: int, iface: Optional[str] = None,
                   timeout: float = 1.5) -> bool:
    try:
        kw: Dict[str, Any] = {"iface": iface} if iface else {}
        syn = (scapy.IP(dst=ip) /
               scapy.TCP(dport=port, flags="S",
                         seq=random.randint(1000, 65000)))
        ans = scapy.sr1(syn, timeout=timeout, verbose=False, **kw)
        if ans and ans.haslayer(TCP):
            flags = int(ans[TCP].flags)
            if flags & 0x12:
                try:
                    scapy.send(
                        scapy.IP(dst=ip) / scapy.TCP(dport=port, flags="R",
                                                      seq=ans[TCP].ack),
                        verbose=False, **kw)
                except Exception:
                    pass
                return True
        return False
    except Exception:
        return False




def run_port_scan_on(ip: str, ports: List[int], iface: str,
                     use_syn: bool, threads: int = 100,
                     timeout: float = 1.0,
                     stop_event: Optional[threading.Event] = None
                     ) -> List[Tuple[int, str]]:
    open_ports: List[Tuple[int, str]] = []
    lock = threading.Lock()
    stop_event = stop_event or threading.Event()

    def scan_one(p):
        if stop_event.is_set():
            return
        if use_syn:
            is_open = _syn_scan_port(ip, p, iface=iface, timeout=timeout)
        else:
            is_open = _tcp_connect_scan(ip, p, timeout=timeout)
        if is_open:
            svc = SERVICE_MAP.get(p, "?")
            with lock:
                open_ports.append((p, svc))

    workers = max(1, min(threads, len(ports) or 1))
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futures = {ex.submit(scan_one, p): p for p in ports}
        total = len(futures)
        done = 0
        for fut in as_completed(futures):
            done += 1
            try:
                fut.result()
            except Exception:
                pass
            sys.stdout.write(
                f"\r  {YL}[>>]{R} Scanning …  {c(GR, str(done))}/{total}  "
                f"open: {c(RD, str(len(open_ports)))}   ")
            sys.stdout.flush()
            if stop_event.is_set():
                break
    print()
    return sorted(open_ports)




def _parse_port_expr(expr: str) -> List[int]:
    ports: List[int] = []
    for part in expr.replace(" ", "").split(","):
        if not part:
            continue
        if "-" in part:
            a, _, b = part.partition("-")
            try:
                lo, hi = int(a), int(b)
                if lo > hi:
                    lo, hi = hi, lo
                ports.extend(range(lo, hi + 1))
            except ValueError:
                pass
        else:
            try:
                ports.append(int(part))
            except ValueError:
                pass
    return sorted({p for p in ports if 1 <= p <= 65535})




def run_port_scan():
    log_sec("PORT SCAN  —  TCP Port Scanner")
    print(SEP)
    ifaces = list_interfaces()
    log_dim("Interfaces: " + ", ".join(ifaces[:12]))
    iface = prompt("Interface", engine.iface or default_iface())
    engine.iface = iface
    ip = prompt("Target IP")
    if not ip or not valid_ipv4(ip):
        log_err("Valid IPv4 address is required.")
        return
    print(f"""
  {c(YL, 'Scan profile:')}
    {c(WH, '[1]')}  Top-20   (fast)
    {c(WH, '[2]')}  Top-100  (recommended)
    {c(WH, '[3]')}  Full     (1-65535, slow)
    {c(WH, '[4]')}  Custom   (enter port list)
""")
    profile = prompt("Profile", "2")
    if profile == "1":
        ports = list(TOP_20_PORTS)
        label = "Top-20"
    elif profile == "3":
        ports = list(range(1, 65536))
        label = "Full (1-65535)"
    elif profile == "4":
        raw = prompt("Ports  (comma-separated or range e.g. 20-1024)")
        ports = _parse_port_expr(raw)
        if not ports:
            log_err("No valid ports.")
            return
        label = f"Custom ({len(ports)} ports)"
    else:
        ports = sorted(set(TOP_100_PORTS))
        label = "Top-100"
    use_syn = (os.geteuid() == 0 and SCAPY_OK)
    method = "SYN stealth" if use_syn else "TCP connect"
    threads = prompt_int("Threads", 150 if profile == "3" else 100, 1, 500)
    print(SEP)
    log_info(f"Target   :  {c(CY, ip)}")
    log_info(f"Profile  :  {c(YL, label)}  ({len(ports)} ports)")
    log_info(f"Method   :  {c(MG, method)}")
    log_dim("Starting scan …")
    print()
    t0 = time.time()
    results = run_port_scan_on(ip, ports, iface, use_syn, threads)
    elapsed = time.time() - t0
    print(SEP)
    if results:
        print(f"  {c(YL + BD, 'PORT'):<20}  {c(YL + BD, 'STATE'):<16}  {c(YL + BD, 'SERVICE')}")
        print("  " + "─" * 52)
        for port, svc in results:
            print(f"  {c(CY, str(port) + '/tcp'):<28}  {c(GR, 'open'):<24}  {c(WH, svc)}")
        print(SEP)
        score, level, why = score_host_risk("Unknown", [p for p, _ in results])
        log_info(f"Found  {c(GR, str(len(results)))}  open port(s)  in  {elapsed:.1f}s")
        log_info(f"Risk    :  {c(_color_risk(level), f'{level} ({score})')}  — {why}")
    else:
        log_warn(f"No open ports found on  {ip}  in  {elapsed:.1f}s")
