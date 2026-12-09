<div align="center">

# NADSEC LABS

**Cybersecurity Engineering · Embedded Research · Defensive Automation**

`SOC / DFIR` · `Firmware RE` · `Linux / ARM64` · `AI / SecOps`

[Research](#research--projects) · [Technical stack](#technical-stack) · [Lab](#research-lab) · [Methodology](#research-methodology)

![Security](https://img.shields.io/badge/FOCUS-CYBERSECURITY-0d1117?style=for-the-badge&logo=linux&logoColor=58a6ff)
![Embedded](https://img.shields.io/badge/RESEARCH-EMBEDDED_SYSTEMS-0d1117?style=for-the-badge&logo=arm&logoColor=58a6ff)

</div>

---

## About

Cybersecurity engineering with a focus on security operations, threat hunting, reverse engineering and embedded Linux. I explore the intersection of hardware, firmware and defensive engineering, with an emphasis on reproducible evidence, practical tooling and low-cost research platforms.

## Research & projects

### Embedded security & malware analysis

| Research track | Scope | Status |
|---|---|---|
| Android firmware research | Static and dynamic analysis, system libraries, persistence and software supply-chain integrity | Research |
| ADB IOC scanner | Read-only checks for public indicators associated with BADBOX, Vo1d and related campaigns | Prototype; device validation pending |
| Network forensics | Device-scoped DNS, socket and traffic evidence in isolated environments | Research |
| Detection engineering | Threat intelligence correlation, detection rules and evidence review | Research |

### Hardware hacking & embedded Linux

| Research track | Scope | Status |
|---|---|---|
| Allwinner H6 | Repurposing Android TV boxes as affordable ARM64 Linux nodes | Active research |
| Board support | Linux-sunxi, U-Boot, SPL, Device Tree and kernel compatibility | Qualification |
| Hardware reverse engineering | GPIO, UART, PMIC, DRAM, peripheral buses and front-panel displays | Qualification |
| Multimedia & performance | Mali GPU, VPU decoding, thermal behavior and DVFS | Qualification |

### Security operations & automation

- Threat hunting, incident investigation and detection engineering.
- Security telemetry, correlation and repeatable collection workflows.
- Automation of operational tasks using Python and PowerShell.
- Defensive research into endpoint, mobile and network security.

### Microsoft Defender detection research

I am working on YARA rules for suspicious files associated with endpoint security exploitation and tampering. The initial research targets recent Microsoft Defender vulnerabilities:

- [CVE-2026-135332](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-135332) — December 2026 remote code execution.
- [CVE-2026-122194](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-122194) — November 2026 remote code execution.

The work separates vulnerable engine inventory from exploit artifact detection. Rules will be based on documented indicators and tested against benign files and authorized laboratory samples before publication. No CVE-specific YARA signature has been validated yet.

### AI & local infrastructure

- Local LLM experimentation and resource-aware inference.
- Agentic workflows, MCP integration and retrieval-augmented generation.
- Reproducible development environments and security-aware automation.

## Research lab

A conceptual view of the research environment. Implementation and qualification vary by project.

```mermaid
flowchart TD
    A[Isolated research environment] --> B[Embedded hardware]
    A --> C[Linux and virtualization]
    A --> D[Local AI and automation]
    B --> E[Firmware analysis]
    B --> F[Board qualification]
    C --> G[Traffic and telemetry analysis]
    D --> H[Research tooling]
    E --> I[Reproducible evidence]
    F --> I
    G --> I
    H --> I
```

## Technical stack

**Programming & automation**

![Python](https://img.shields.io/badge/Python-0d1117?style=flat-square&logo=python&logoColor=58a6ff)
![PowerShell](https://img.shields.io/badge/PowerShell-0d1117?style=flat-square&logo=powershell&logoColor=58a6ff)
![Bash](https://img.shields.io/badge/Bash-0d1117?style=flat-square&logo=gnubash&logoColor=58a6ff)
![Git](https://img.shields.io/badge/Git-0d1117?style=flat-square&logo=git&logoColor=58a6ff)

**Security & reverse engineering**

`Ghidra` · `JADX` · `YARA` · `Wireshark` · `ADB` · `Threat Intelligence` · `DFIR`

**Infrastructure & embedded systems**

![Linux](https://img.shields.io/badge/Linux-0d1117?style=flat-square&logo=linux&logoColor=58a6ff)
![Proxmox](https://img.shields.io/badge/Proxmox-0d1117?style=flat-square&logo=proxmox&logoColor=58a6ff)
![Docker](https://img.shields.io/badge/Docker-0d1117?style=flat-square&logo=docker&logoColor=58a6ff)

`ARM64` · `Linux-sunxi` · `U-Boot` · `Device Tree` · `OPNsense` · `VLAN`

## Research methodology

```text
01  Understand the target and establish the baseline.
02  Collect evidence within an authorized environment.
03  Correlate observations with upstream sources and public intelligence.
04  Validate hypotheses through controlled, reproducible tests.
05  Document results, limitations and failed experiments.
06  Share sanitized research and respect upstream attribution.
```

Research is performed on authorized systems. Sensitive artifacts, private infrastructure details and proprietary firmware are not published. Research notes and prototypes are distinguished from validated findings.

---

<div align="center">

**Understand the silicon. Trace the behavior. Preserve the evidence.**

</div>
