# 🦉 OARPX

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0c10?style=flat-square"/>
  <img src="https://img.shields.io/badge/Category-OAttack%20/%20Offensive-blue?style=flat-square"/>
  <img src="https://img.shields.io/badge/License-GPL--2.0-blue?style=flat-square"/>
  <img src="https://img.shields.io/badge/Part%20of-OwlSec%20Toolkit-7b5ea7?style=flat-square"/>
  <img src="https://img.shields.io/badge/Version-1.1-cyan?style=flat-square"/>
</p>

> **OARPX** — ARP Spoof / MiTM + DNS Spoof Suite

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

---

## 📌 Overview

OARPX is a Layer-2 interception and defensive auditing suite for ARP poisoning / man-in-the-middle and DNS spoofing on networks you are authorised to test. It combines ARP sweep reconnaissance, OS and vendor fingerprinting, host risk scoring and a live device monitor that watches hosts join and leave the LAN. An IP-forwarding guard enables forwarding for controlled MiTM and restores the original state on exit so the host is left clean.

---

## ✨ Features

- ARP poisoning / MiTM engine with optional integrated DNS spoofing
- LAN ARP scan with gateway auto-detection, interface listing and OUI vendor lookup
- Host risk scoring from open ports and vendor heuristics
- Live device monitor that tracks hosts joining and leaving the network
- IP-forwarding guard that enables forwarding for MiTM and restores it on exit
- Persistent DNS spoofing rules plus scan export to JSON / CSV

---

## ⚙️ Requirements

- **Linux**
- **No Python installation needed** — runs as a standalone executable

---

## 🚀 Usage

```bash
./OARPX
./OARPX --version
./OARPX --help
```

---

## 📦 Part of OwlSec Toolkit

This tool is part of the **OwlSec** suite — a collection of 275+ security and privacy tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

**GNU General Public License v2.0** — © 2026 Owlsec LLC

This tool links against [Scapy](https://scapy.net/) (GPL-2.0), so the tool as a whole is distributed under GPL-2.0. Its full source code is published in this repository (`OARPX.py`).

> Other OwlSec tools are separate, independent programs and remain proprietary. This license applies only to this repository.

---

## 🔍 Verification & Transparency

This tool is closed-source. These files let you see exactly what is inside it,
without the source:

- [`SBOM.cdx.json`](SBOM.cdx.json) — CycloneDX inventory: SHA-256 of this
  binary, bundled CPython version, and every bundled library with its exact
  version and license. Feed it to Grype, Trivy or Dependency-Track to audit
  our dependencies for CVEs yourself.
- [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md) — the full license text
  of every third-party component, extracted from this binary.

**No telemetry, no analytics, no licence check-in.** This tool does not phone
home. Verify that claim yourself:

```bash
sudo strace -f -e trace=network ./OARPX --help   # watch every network call
firejail --net=none ./OARPX --help               # deny the network entirely
```

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)
