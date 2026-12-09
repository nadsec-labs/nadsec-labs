# SOC YARA Rules

A small defensive collection for SOC triage, Android firmware investigations and local mobile-threat telemetry correlation. Reviewed 2026-12-09. Experimental: no malware samples, credentials, private telemetry or operational data are included.

## Coverage

- Lindnor: 3 public sha256 fingerprint(s), malware.
- Anubis: 1 public sha256 fingerprint(s), malware.
- Anubis_EDR_tools: 5 public sha256 fingerprint(s), campaign_tool.
- Anubis_vulnerable_drivers: 5 public sha256 fingerprint(s), dual_use.
- Lunex: 3 public sha256 fingerprint(s), malware.
- Lunex_BYOVD_driver: 1 public sha256 fingerprint(s), dual_use.
- TZRat: 2 public sha1 fingerprint(s), malware.
- Keenadu: 21 public md5 fingerprint(s), malware.
- GreedyRat: 1 public md5 fingerprint(s), malware.
- GreedyRat: 1 public sha256 fingerprint(s), malware.
- BADBOX_variant: 1 public md5 fingerprint(s), malware.
- Additional candidate string rules: TZRat, Keenadu, BADBOX 3.0, Vo1d, Defender tampering and driver-control utilities.

Exact fingerprints cover known files only. MD5/SHA-1 are legacy IOC identifiers, not trusted integrity proofs. A vulnerable signed driver is not inherently malicious. Network infrastructure may be shared, retired or sinkholed; especially GreedyRat. No active connection to indicators is made. Do not equate matches with compromise.

## Usage

Python 3.10+ and Android SDK platform-tools for ADB. Install YARA for file scans and tests:

```sh
cd soc-yara-rules
mkdir reports
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
python scripts/triage.py --out reports/file.json file authorized-sample.apk --apk
adb devices
python scripts/triage.py --out reports/adb.json adb --serial YOUR_AUTHORIZED_SERIAL --package com.example.app
python scripts/triage.py --out reports/mtd.json csv authorized-export.csv --column domain=URL --column sha256=SHA256
```

Reports must be kept outside Git. Existing report files are never overwritten. Exit 1 = match, 2 = error/incomplete checks, 0 = no match with no reported errors (still limited scope). ADB does not root, install, change settings, collect messages, account data or device IDs, or enable debugging. It hashes selected system libraries, known paths and explicitly selected APKs. Missing/protected files are not proof of absence. A compromised OS may misrepresent results. An unlocked bootloader, debug setting or accessibility service alone is not malware. APK file scan inspects bounded DEX/native members locally, not arbitrary nested archives; it does not execute content.

## MTD integration

Export authorized telemetry to CSV, keep it local and map exact columns using --column TYPE=HEADER. Supported fields: domain (hostname or URL), sha256, sha1, md5, path. Repeat --column for multiple fields. Use --delimiter ";" when needed. CSV matching returns source row numbers and public indicators, never original rows. Correlate with approved application inventory, signing certificates, device integrity, accessibility/ADB settings, and MTD event history. This does not deploy YARA into an MTD product or assume any particular vendor API. Do not enable ADB on managed devices outside an approved investigation.

## SOC handling

1. Confirm source, timestamp, file scope and confidence.
2. For hash hits, preserve evidence and compare stronger hashes where available. For dual-use drivers, correlate driver loading, process lineage and security events.
3. For heuristic hits, validate with disassembly, telemetry and known-good baselines.
4. Escalate through the authorized incident response process; no automatic blocking from candidate rules.
5. For CVEs, use version/inventory checks separately from exploit-artifact detection.

## Validation

Tests include synthetic DEX-like byte strings, benign negatives, domain boundaries, hash formatting, local CSV and ZIP member scanning. These fixtures are not malicious samples. Rule compilation, real-device testing and representative benign-corpus evaluation remain acceptance gates. Do not enable blocking until qualified. Hash-module support and YARA dialect compatibility must be verified for the target scanner.

## References

- [tzrat](https://www.eset.com/blog/en/research/silent-takeover-new-android-malware-secretly-streams-screens/)
- [greedyrat](https://blog.xlab.qianxin.com/greedyrat-turns-android-tv-boxes-into-a-money-printing-cloud-phone-farm-proxyjacking-empire/)
- [lindnor](https://www.security.com/threat-intelligence/lindnor-new-backdoor-anubis-ransomware)
- [lunex](https://www.ontinue.com/resource/lunex-unmasked-a-new-information-stealer-deployed-through-byovd)
- [keenadu](https://securelist.com/keenadu-android-backdoor/118913/)
- [badbox](https://www.humansecurity.com/learn/blog/satori-threat-intelligence-disruption-badbox-3-0-hides-the-largest-ad-fraud-operation-ever-disclosed-inside-infected-tv-boxes/)
- [vo1d](https://news.drweb.com/show/?i=14900)
- [MITRE ATT&CK](https://attack.mitre.org/)
- [YARA documentation](https://yara.readthedocs.io/)
- [Mobile Verification Toolkit](https://github.com/mvt-project/mvt)
