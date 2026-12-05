from .common import *  # noqa: F401,F403
from .actions import run_arp_dns, run_arp_scan, run_arp_spoof, run_dns_rules, run_export_scan, run_live_monitor, run_mac_lookup, run_view_log
from .engine import engine
from .portscan import run_port_scan
from .ui import BANNER, log_err, log_info, log_warn, prompt




def require_root():
    if os.geteuid() != 0:
        log_err("Root privileges required for raw socket operations.")
        log_warn(f"Run:  sudo {sys.argv[0]}")
        sys.exit(1)




def _sig_handler(sig, frame):
    print()
    engine._stop_event.set()
    try:
        engine.restore()
    except Exception:
        pass
    try:
        engine.restore_ip_forward()
    except Exception:
        pass
    sys.exit(0)




MODULE_MAP = {
    "1": ("ARP Spoof",    run_arp_spoof),
    "2": ("ARP + DNS",    run_arp_dns),
    "3": ("MAC Lookup",   run_mac_lookup),
    "4": ("ARP Scan",     run_arp_scan),
    "5": ("View Log",     run_view_log),
    "6": ("DNS Rules",    run_dns_rules),
    "7": ("Port Scan",    run_port_scan),
    "8": ("Live Monitor", run_live_monitor),
    "9": ("Export Scan",  run_export_scan),
}




def _print_detailed_help():
    print(f"""
{CY}╔════════════════════════════════════════════════════════════════╗
║  {YL}{BD}HELP  —  Detailed Usage Guide{R}{CY}                                 ║
╠════════════════════════════════════════════════════════════════╣
║                                                                ║
║  {CY}┌─ ATTACK MODULES{R}{CY}                                             ║
║  {WH}  [1]  ARP Spoof{R}{CY}   Poison ARP between target & gateway       ║
║  {WH}  [2]  ARP + DNS{R}{CY}   ARP poison + redirect DNS queries         ║
║                                                                ║
║  {CY}┌─ RECON MODULES{R}{CY}                                              ║
║  {WH}  [3]  MAC Lookup{R}{CY}  Resolve MAC / vendor / OS / risk          ║
║  {WH}  [4]  ARP Scan{R}{CY}    Discover hosts, Vendor, OS, risk score    ║
║  {WH}  [7]  Port Scan{R}{CY}   Scan top20 / top100 / custom / full       ║
║  {WH}  [8]  Live Monitor{R}{CY} Watch join / leave / MAC changes         ║
║                                                                ║
║  {CY}┌─ UTILITY MODULES{R}{CY}                                            ║
║  {WH}  [5]  View Log{R}{CY}    Tail captured payload log                 ║
║  {WH}  [6]  DNS Rules{R}{CY}   Add / delete / list DNS spoof rules       ║
║  {WH}  [9]  Export Scan{R}{CY} Export last ARP scan as JSON or CSV       ║
║                                                                ║
║  {YL}  NOTE: Requires root + scapy. IP forwarding toggled for MiTM.{R}{CY}║
║  {DM}  CLI:  OARPX --version | --help{R}{CY}                              ║
║                                                                ║
║  {YL}  [0] Exit{R}{CY}                                                    ║
╚════════════════════════════════════════════════════════════════╝{R}
""")




def parse_args(argv=None):
    p = argparse.ArgumentParser(
        prog=TOOL_NAME,
        description="OARPX — ARP Spoof / MiTM + DNS Spoof Suite (OWL)",
        add_help=True,
    )
    p.add_argument("--version", "-V", action="version",
                   version=f"{TOOL_NAME} v{VERSION}")
    p.add_argument("--no-root-check", action="store_true",
                   help=argparse.SUPPRESS)
    return p.parse_args(argv)




def main(argv=None):
    args = parse_args(argv)
    signal.signal(signal.SIGINT, _sig_handler)
    signal.signal(signal.SIGTERM, _sig_handler)
    if not SCAPY_OK:
        print(f"  {RD}[X]{R} Scapy is required.  Run:  pip install scapy")
        sys.exit(1)
    if not getattr(args, "no_root_check", False):
        require_root()
    while True:
        os.system("clear" if sys.stdout.isatty() else "true")
        print(BANNER)
        print(HELP_BOX)
        choice = prompt("Select module").upper()
        if choice == "0":
            log_info("Goodbye.")
            sys.exit(0)
        elif choice == "H":
            os.system("clear" if sys.stdout.isatty() else "true")
            print(BANNER)
            _print_detailed_help()
            try:
                input(f"\n  {DM}Press Enter to continue ...{R}")
            except EOFError:
                pass
        elif choice in MODULE_MAP:
            os.system("clear" if sys.stdout.isatty() else "true")
            print(BANNER)
            try:
                _, fn = MODULE_MAP[choice]
                fn()
            except KeyboardInterrupt:
                log_warn("Interrupted.")
                engine._stop_event.set()
                engine.restore()
                engine.restore_ip_forward()
            except Exception as e:
                log_err(f"Error: {e}")
            try:
                input(f"\n  {DM}Press Enter to return to menu ...{R}")
            except EOFError:
                pass
        else:
            log_err(f"Unknown option: {choice}")
            time.sleep(1)
