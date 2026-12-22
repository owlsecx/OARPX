<h1 align="center">🦉 OARPX</h1>

<p align="center"><b>ARP Spoof / MiTM + DNS Spoof Suite</b><br/>
with recon, OS fingerprinting, port scanning and a live LAN monitor.</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-ONet-0a0a0a?style=flat-square&labelColor=b30000" alt="Category ONet"/>
  <img src="https://img.shields.io/badge/License-GPL--2.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-2.0-only"/>
  <img src="https://img.shields.io/badge/Python%203-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3"/>
  <img src="https://img.shields.io/badge/Deps-scapy%20requests-0a0a0a?style=flat-square&labelColor=b30000" alt="Deps scapy requests"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Release-1.0.1-0a0a0a?style=flat-square&labelColor=b30000" alt="Release 1.0.1"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OARPX/releases/tag/v1.0.1"><b>⬇️ Download v1.0.1</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — OARPX actively intercepts traffic. Run only on networks you own or have explicit written authorisation to test. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OARPX is fully open source.** The complete source code is published in this
> repository under the GNU GPL-2.0. Nothing is hidden: read it, build it, audit it.

OARPX is a Layer-2 interception toolkit built on scapy. It poisons ARP caches to sit in the middle, optionally spoofs DNS answers for chosen domains, and — because you usually want to know what's on the wire first — it also does the recon: ARP sweeps with vendor lookup, passive/active OS fingerprinting, a quick port scanner, and a live monitor that tells you when a device joins or leaves the LAN.

---

## ✨ Features

1. **ARP Spoof** — bidirectional poisoning with IP-forwarding guard (restored on exit)
2. **ARP + DNS** — poison plus selective DNS spoofing from your rule list
3. **MAC Lookup** — OUI vendor resolution (built-in table + IEEE lookup, cached)
4. **ARP Scan** — sweep a subnet, resolve vendors, score host risk
5. **View Log** — revisit the last scan
6. **DNS Rules** — manage persistent domain→IP spoof rules
7. **Port Scan** — TCP connect or SYN scan, top-ports or custom ranges
8. **Live Monitor** — watch join/leave events in real time
9. **Export Scan** — write the last scan to JSON / CSV

---

## ⚙️ Requirements

- **Linux**
- Python 3.8+ — requires `scapy, requests`

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OARPX` from the
[v1.0.1 release](https://github.com/owlsecx/OARPX/releases/tag/v1.0.1):

```bash
chmod +x OARPX
./OARPX
```

**From source:**

```bash
git clone https://github.com/owlsecx/OARPX.git
cd OARPX
pip install scapy requests
python3 OARPX --help
```

---

## 🚀 Usage

```bash
sudo python3 OARPX        # interactive suite (the main interface)
python3 OARPX --version
python3 OARPX --help
```

Run `./OARPX` with no arguments for the interactive menu where available. `--help` lists every option.

---

## 🗂️ Project layout

```
LICENSE
README.md
pyproject.toml
.gitignore
OARPX
oarpx/
oarpx/__init__.py
oarpx/__main__.py
oarpx/actions.py
oarpx/cli.py
oarpx/common.py
oarpx/engine.py
oarpx/fingerprint.py
oarpx/net.py
oarpx/portscan.py
oarpx/state.py
oarpx/ui.py
oarpx/vendor.py
```

---

## 🔍 Transparency

OARPX is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** Verify it
yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OARPX/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v2.0 only](LICENSE) (SPDX: `GPL-2.0-only`).

This tool uses Scapy (GPL-2.0), so the tool as a whole is distributed
under GPL-2.0.
