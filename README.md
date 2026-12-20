![NadSec Labs: Diagnostiquer. Sécuriser. Automatiser. Defensive triage, embedded Linux and build validation.](assets/nadsec-labs-banner.svg)

# NadSec Labs

I work in security operations. In my lab I build small tools for defensive triage, test what second-hand hardware can do under Linux, and write down what my build checks actually prove.

## Start here: a match isn't a verdict

[NadSec BlueOps](https://github.com/nadsec-labs/NADSEC-BLUEOPS) is a local triage lab. The [worked example](https://github.com/nadsec-labs/NADSEC-BLUEOPS/blob/main/docs/triage-example.md) gives you two things to interpret: a synthetic record that matches a published fingerprint, and an inert file that triggers a YARA heuristic. Neither is evidence of a compromised device. The [validation notes](https://github.com/nadsec-labs/NADSEC-BLUEOPS#validation) separate synthetic tests from benign-corpus qualification.

## Two other investigations

- **Can a used TV box run a daily dashboard?** [X96 Allwinner](https://github.com/nadsec-labs/x96-allwinner) has Armbian installed on a T95 MAX. The [first use-case test](https://github.com/nadsec-labs/x96-allwinner/blob/main/docs/guides/dashboard-trial.md) is defined; the results are not published yet.
- **A green CI run does not mean the board boots.** [The patch-whitespace case](docs/ci-patch-whitespace.md) shows why a valid patch was rejected, how a narrow exception fixes it, and how to prove that genuine whitespace errors still fail.

## Operational experience: CTI

I help operate an existing cyber threat intelligence (CTI) platform. The platform is already deployed; my role is day-to-day operations, not developing or deploying it. That work is separate from BlueOps, which uses attributed public indicators. No operational data or platform details are published here.
