from .common import *  # noqa: F401,F403



def c(col, txt):
    return f"{col}{txt}{R}"



BANNER = f"""
{CY}
   ██████╗  █████╗ ██████╗ ██████╗ ██╗  ██╗
  ██╔═══██╗██╔══██╗██╔══██╗██╔══██╗╚██╗██╔╝
  ██║   ██║███████║██████╔╝██████╔╝ ╚███╔╝
  ██║   ██║██╔══██║██╔══██╗██╔═══╝  ██╔██╗
  ╚██████╔╝██║  ██║██║  ██║██║     ██╔╝ ██╗
   ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝     ╚═╝  ╚═╝
{R}
  {c(MG, BD + TOOL_NAME + R + MG + '  —  ARP Spoof / MiTM + DNS Spoof Suite' + R)}
  {c(DM, f'{DEV}  ·  {SITE}  ·  {YEAR}  ·  v{VERSION}')}
"""



def log_info(msg):  print(f"  {GR}[+]{R} {msg}")


def log_warn(msg):  print(f"  {YL}[!]{R} {msg}")


def log_err(msg):   print(f"  {RD}[X]{R} {msg}")


def log_dim(msg):   print(f"  {DM}[*] {msg}{R}")


def log_sec(title): print(f"\n  {YL}{BD}{title}{R}")



def prompt(msg, default="") -> str:
    dflt = f" [{default}]" if default else ""
    try:
        val = input(f"  {YL}[>>]{R} {msg}{dflt}: ").strip()
    except EOFError:
        print()
        return default
    return val if val else default



def prompt_int(msg, default: int, min_v: int = 1, max_v: int = 10_000) -> int:
    raw = prompt(msg, str(default))
    try:
        v = int(raw)
    except ValueError:
        log_warn(f"Invalid integer; using {default}.")
        return default
    if v < min_v or v > max_v:
        log_warn(f"Out of range [{min_v}..{max_v}]; using {default}.")
        return default
    return v
