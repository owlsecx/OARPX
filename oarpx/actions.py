from .common import *  # noqa: F401,F403
from .engine import _resolve_session, engine
from .fingerprint import _color_risk, fingerprint_host, score_host_risk
from .net import default_iface, list_interfaces, valid_ipv4, valid_network
from .portscan import run_port_scan_on
from .ui import c, log_dim, log_err, log_info, log_sec, log_warn, prompt, prompt_int
from .vendor import lookup_vendor




def run_arp_spoof():
    log_sec("ARP SPOOF  —  Bidirectional ARP Poisoning")
    print(SEP)
    if not _resolve_session():
        return
    print(SEP)
    engine.run_spoof(dns_enabled=False)




def run_arp_dns():
    log_sec("ARP + DNS  —  ARP Poison + DNS Spoof")
    print(SEP)
    if not _resolve_session():
        return
    if not engine.dns_rules:
        log_warn("No DNS spoof rules configured.")
        add = prompt("Add a rule now? [y/N]", "n").lower()
        if add == "y":
            _add_dns_rule()
        else:
            log_warn("Continuing without DNS spoof rules.")
    print(SEP)
    engine.run_spoof(dns_enabled=True)




def run_mac_lookup():
    log_sec("MAC LOOKUP  —  Resolve MAC from IP via ARP")
    print(SEP)
    ifaces = list_interfaces()
    log_dim("Interfaces: " + ", ".join(ifaces[:12]))
    iface = prompt("Interface", engine.iface or default_iface())
    engine.iface = iface
    ip = prompt("Target IP")
    if not ip or not valid_ipv4(ip):
        log_err("Valid IPv4 is required.")
        return
    log_dim(f"Sending ARP request to  {ip}  …")
    mac = engine.get_mac(ip)
    print(SEP)
    if mac:
        vendor = lookup_vendor(mac)
        log_info(f"IP      :  {c(CY, ip)}")
        log_info(f"MAC     :  {c(GR, mac)}")
        log_info(f"Vendor  :  {c(OR, vendor)}")
        log_dim("Running OS fingerprint …")
        os_guess = fingerprint_host(ip, iface=iface)
        log_info(f"OS      :  {os_guess}")
        score, level, why = score_host_risk(vendor, os_guess=os_guess)
        log_info(f"Risk    :  {c(_color_risk(level), f'{level} ({score})')}  — {why}")
    else:
        log_err(f"No ARP reply from  {ip}")




def run_arp_scan():
    log_sec("ARP SCAN  —  Discover Hosts on Subnet")
    print(SEP)
    ifaces = list_interfaces()
    log_dim("Interfaces: " + ", ".join(ifaces[:12]))
    iface = prompt("Interface", engine.iface or default_iface())
    engine.iface = iface
    subnet_default = ""
    try:
        my = scapy.get_if_addr(iface)
        if my and my != "0.0.0.0":
            subnet_default = str(ipaddress.IPv4Network(my + "/24", strict=False))
    except Exception:
        pass
    subnet = prompt("Subnet  (e.g. 192.168.1.0/24)", subnet_default)
    if not subnet or not valid_network(subnet):
        log_err("Valid IPv4 CIDR subnet is required.")
        return
    do_os = prompt("Run OS fingerprint on each host? [y/N]", "n").lower() == "y"
    do_risk_ports = prompt("Quick top-20 port probe for risk score? [y/N]", "n").lower() == "y"
    log_dim(f"Scanning  {subnet}  …")
    try:
        req = scapy.Ether(dst="ff:ff:ff:ff:ff:ff") / scapy.ARP(pdst=subnet)
        ans, _ = scapy.srp(req, timeout=3, iface=iface, verbose=False)
    except Exception as e:
        log_err(f"Scan failed: {e}")
        return
    print(SEP)
    hosts = []
    for _, rcv in ans:
        hosts.append((rcv.psrc, rcv.hwsrc))
    if not hosts:
        log_warn("No hosts found.")
        engine.last_scan = []
        return
    print(f"  {c(YL + BD, 'IP'):<22}  {c(YL + BD, 'MAC'):<22}  "
          f"{c(YL + BD, 'VENDOR'):<18}  {c(YL + BD, 'RISK'):<12}  "
          f"{c(YL + BD, 'OS / NOTES')}")
    print("  " + "─" * 96)
    scan_rows: List[Dict[str, Any]] = []
    use_syn = (os.geteuid() == 0)
    for ip, mac in sorted(hosts, key=lambda x: tuple(int(p) for p in x[0].split("."))):
        vendor = lookup_vendor(mac)
        open_ports: List[int] = []
        if do_risk_ports:
            found = run_port_scan_on(ip, TOP_20_PORTS, iface, use_syn,
                                     threads=40, timeout=0.6)
            open_ports = [p for p, _ in found]
        if do_os:
            os_guess = fingerprint_host(ip, iface=iface)
            os_plain = re.sub(r"\x1b\[[0-9;]*m", "", os_guess)
        else:
            os_guess = c(DM, "(skipped)")
            os_plain = ""
        score, level, why = score_host_risk(vendor, open_ports, os_plain)
        risk_s = c(_color_risk(level), f"{level}:{score}")
        notes = os_guess
        if open_ports:
            notes = f"{os_guess}  ports={open_ports}"
        print(f"  {c(CY, ip):<30}  {c(GR, mac):<30}  "
              f"{c(OR, vendor[:16]):<26}  {risk_s:<20}  {notes}")
        scan_rows.append({
            "ip": ip, "mac": mac, "vendor": vendor,
            "os": os_plain, "risk_score": score, "risk_level": level,
            "risk_reasons": why, "open_ports": open_ports,
            "iface": iface, "subnet": subnet,
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S"),
        })
    print(SEP)
    log_info(f"Found  {c(GR, str(len(hosts)))}  hosts.")
    engine.last_scan = scan_rows
    try:
        with open(LAST_SCAN_PATH, "w", encoding="utf-8") as f:
            json.dump(scan_rows, f, indent=2)
        log_dim(f"Scan cached → {LAST_SCAN_PATH}")
    except Exception:
        pass




def run_live_monitor():
    log_sec("LIVE MONITOR  —  Device Join / Leave Watch")
    print(SEP)
    ifaces = list_interfaces()
    log_dim("Interfaces: " + ", ".join(ifaces[:12]))
    iface = prompt("Interface", engine.iface or default_iface())
    engine.iface = iface
    subnet_default = ""
    try:
        my = scapy.get_if_addr(iface)
        if my and my != "0.0.0.0":
            subnet_default = str(ipaddress.IPv4Network(my + "/24", strict=False))
    except Exception:
        pass
    subnet = prompt("Subnet  (e.g. 192.168.1.0/24)", subnet_default)
    if not subnet or not valid_network(subnet):
        log_err("Valid IPv4 CIDR subnet is required.")
        return
    interval = prompt_int("Poll interval seconds", 8, 3, 120)
    log_info(f"Monitoring  {c(CY, subnet)}  on  {c(MG, iface)}")
    log_warn("Press Ctrl+C to stop.")
    print(SEP)
    known: Dict[str, str] = {}

    def _poll() -> Dict[str, str]:
        found: Dict[str, str] = {}
        try:
            req = scapy.Ether(dst="ff:ff:ff:ff:ff:ff") / scapy.ARP(pdst=subnet)
            ans, _ = scapy.srp(req, timeout=2.5, iface=iface, verbose=False)
            for _, rcv in ans:
                found[rcv.psrc] = rcv.hwsrc
        except Exception as e:
            log_warn(f"Poll error: {e}")
        return found

    try:
        known = _poll()
        log_info(f"Baseline: {len(known)} host(s)")
        for ip, mac in sorted(known.items(),
                              key=lambda x: tuple(int(p) for p in x[0].split("."))):
            print(f"  {c(DM, '·')} {c(CY, ip):<28} {c(GR, mac)}  "
                  f"{c(OR, lookup_vendor(mac))}")
        print(SEP)
        while True:
            time.sleep(interval)
            now = _poll()
            ts = time.strftime("%H:%M:%S")
            for ip, mac in now.items():
                if ip not in known:
                    vendor = lookup_vendor(mac)
                    print(f"  {c(GR, '[JOIN]')}  {ts}  {c(CY, ip)}  "
                          f"{c(GR, mac)}  {c(OR, vendor)}")
                elif known[ip].lower() != mac.lower():
                    print(f"  {c(YL, '[MAC!]')}  {ts}  {c(CY, ip)}  "
                          f"{known[ip]} → {mac}  "
                          f"({c(OR, lookup_vendor(mac))})")
            for ip, mac in known.items():
                if ip not in now:
                    print(f"  {c(RD, '[LEAVE]')} {ts}  {c(CY, ip)}  "
                          f"{c(DM, mac)}  {c(OR, lookup_vendor(mac))}")
            known = now
            sys.stdout.write(
                f"\r  {DM}[{ts}] watching — {len(known)} active host(s){R}   ")
            sys.stdout.flush()
    except KeyboardInterrupt:
        print()
        log_info("Live monitor stopped.")




def run_view_log():
    log_sec("VIEW LOG  —  Captured Payload Log")
    print(SEP)
    path = prompt("Log file", engine.log_path)
    lines = prompt_int("Last N lines", 50, 1, 100000)
    if not os.path.exists(path):
        log_err(f"Log file not found:  {path}")
        return
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            content = f.readlines()
    except Exception as e:
        log_err(f"Cannot read log: {e}")
        return
    tail = content[-lines:] if len(content) > lines else content
    print(SEP)
    for line in tail:
        line = line.rstrip()
        if line.startswith("["):
            print(f"  {c(CY, line)}")
        elif line.startswith("Payload:"):
            print(f"  {c(DM, line)}")
        else:
            print(f"  {WH}{line}{R}")
    print(SEP)
    log_info(f"Showing last  {len(tail)}  of  {len(content)}  lines.")




def _add_dns_rule():
    domain = prompt("Domain to spoof  (e.g. example.com)").strip().lower()
    fake_ip = prompt("Redirect to IP").strip()
    if not domain or "." not in domain or " " in domain:
        log_err("Valid domain is required.")
        return
    if not fake_ip or not valid_ipv4(fake_ip):
        log_err("Valid redirect IPv4 is required.")
        return
    engine.dns_rules[domain] = fake_ip
    engine.save_dns_rules()
    log_info(f"Rule added:  {c(YL, domain)}  →  {c(RD, fake_ip)}")




def run_dns_rules():
    log_sec("DNS RULES  —  Manage DNS Spoof Rules")
    print(SEP)
    log_dim(f"Persisted at {DNS_RULES_PATH}")
    while True:
        if engine.dns_rules:
            print(f"\n  {c(YL, 'Current rules:')}")
            for i, (dom, ip) in enumerate(engine.dns_rules.items(), 1):
                print(f"  {c(DM, str(i) + '.')}  {c(CY, dom):<40}  {c(RD, ip)}")
        else:
            print(f"  {c(DM, '  (no rules defined)')}")
        print()
        print(f"  {c(YL, '[A]')} Add rule   "
              f"{c(YL, '[D]')} Delete rule   "
              f"{c(YL, '[C]')} Clear all   "
              f"{c(YL, '[0]')} Back")
        choice = prompt("Choice").upper()
        if choice == "A":
            _add_dns_rule()
        elif choice == "D":
            if not engine.dns_rules:
                log_warn("No rules to delete.")
                continue
            key = prompt("Domain to remove").strip().lower()
            if key.isdigit():
                idx = int(key) - 1
                keys = list(engine.dns_rules.keys())
                if 0 <= idx < len(keys):
                    key = keys[idx]
            if key in engine.dns_rules:
                del engine.dns_rules[key]
                engine.save_dns_rules()
                log_info(f"Removed rule for  {key}")
            else:
                log_err(f"Rule not found:  {key}")
        elif choice == "C":
            engine.dns_rules.clear()
            engine.save_dns_rules()
            log_info("All DNS rules cleared.")
        elif choice == "0":
            break
        else:
            log_err("Unknown option.")




def run_export_scan():
    log_sec("EXPORT SCAN  —  Last ARP Scan Results")
    print(SEP)
    rows = engine.last_scan
    if not rows and os.path.exists(LAST_SCAN_PATH):
        try:
            with open(LAST_SCAN_PATH, "r", encoding="utf-8") as f:
                rows = json.load(f)
        except Exception:
            rows = []
    if not rows:
        log_err("No scan data. Run ARP Scan [4] first.")
        return
    fmt = prompt("Format  [json/csv]", "json").lower()
    default_out = os.path.expanduser(
        f"~/oarpx_scan_{time.strftime('%Y%m%d_%H%M%S')}.{('csv' if fmt == 'csv' else 'json')}")
    out = prompt("Output path", default_out)
    try:
        if fmt == "csv":
            fields = ["ip", "mac", "vendor", "os", "risk_score", "risk_level",
                      "risk_reasons", "open_ports", "iface", "subnet", "ts"]
            with open(out, "w", encoding="utf-8", newline="") as f:
                w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
                w.writeheader()
                for r in rows:
                    row = dict(r)
                    if isinstance(row.get("open_ports"), list):
                        row["open_ports"] = ";".join(str(p) for p in row["open_ports"])
                    w.writerow(row)
        else:
            with open(out, "w", encoding="utf-8") as f:
                json.dump(rows, f, indent=2)
        log_info(f"Exported {len(rows)} host(s) → {c(CY, out)}")
    except Exception as e:
        log_err(f"Export failed: {e}")
