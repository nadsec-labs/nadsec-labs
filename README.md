![NadSec Labs: Diagnostiquer. Sécuriser. Automatiser. SOC incident analysis, Linux and reverse engineering, automation and local AI.](assets/nadsec-labs-banner.png)

# NadSec Labs

I use low-cost hardware to study embedded Linux and build defensive tooling. The public work here is split between an Allwinner TV-box lab and a small set of detection and triage tools.

## Projects

| Project | Start here | Status |
| --- | --- | --- |
| [X96 Allwinner](https://github.com/nadsec-labs/x96-allwinner) | [Hardware baseline](https://github.com/nadsec-labs/x96-allwinner/blob/main/BASELINE.md) · [Linux inventory script](https://github.com/nadsec-labs/x96-allwinner/blob/main/scripts/collect-linux.sh) | Armbian installed. The Tanix TX6 configuration is a reference, not a confirmed PCB match. No board measurements published yet. |
| [NadSec BlueOps](https://github.com/nadsec-labs/NADSEC-BLUEOPS) | [YARA catalog](https://github.com/nadsec-labs/NADSEC-BLUEOPS/blob/main/rules/README.md) · [Local triage code](https://github.com/nadsec-labs/NADSEC-BLUEOPS/blob/main/scripts/triage.py) · [Synthetic tests](https://github.com/nadsec-labs/NADSEC-BLUEOPS/tree/main/tests) | Lab use. Rules and heuristics still need testing on representative benign files and the intended scanner. |

The Allwinner project also has a [read-only Android IOC scanner](https://github.com/nadsec-labs/x96-allwinner/tree/cyber-research). It's a prototype based on published indicators; physical-device validation is pending.

I keep upstream references, local observations and validated results separate. Public indicators are attributed to their sources. I don't publish proprietary firmware, private telemetry or raw device captures.
