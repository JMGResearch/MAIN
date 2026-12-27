# MAIN

Security scripts by JMGResearch. Each one has its own repository, with its own instructions and tests.

| Repository | What it does | Runs on |
|---|---|---|
| [thor-triage](https://github.com/JMGResearch/thor-triage) | Looks for signs of a break-in on Windows and Linux PCs | Linux, Windows |
| [mobile-forensics](https://github.com/JMGResearch/mobile-forensics) | Collects evidence from Android phones and iPhones and ranks what looks like spyware or a backdoor | Linux |
| [sophos-xgs-forensics](https://github.com/JMGResearch/sophos-xgs-forensics) | Collects evidence from Sophos XGS firewalls and ranks what looks like a backdoor or a rootkit | Linux |
| [wipedeploy](https://github.com/JMGResearch/wipedeploy) | Looks at, images, scans and wipes drives (NIST 800-88, with a certificate), then installs Windows | Any 64-bit PC, from a USB stick made on Linux |

## Disclaimer

**Authorized & Defensive Use Only**
The scripts, Indicators of Compromise (IOCs), threat models, and research materials in this repository are provided strictly for **educational, research, defensive security, and authorized incident response/testing purposes**. Do not run these scripts or apply these materials against any system, network, or data without explicit prior authorization from the owner.

**IOCs & Threat Intelligence Accuracy**
IOCs (such as IP addresses, domains, URLs, and file hashes) and threat intelligence are provided for informational and defensive tracking purposes only. Because threat infrastructure changes rapidly, legitimate services may be compromised or reassigned over time. **Always verify and validate IOCs in your own environment** before using them for automated blocking, alerting, or incident response to avoid false positives or service disruptions.

**No Warranty & Limitation of Liability**
All content and code are provided **"as-is"** without any express or implied warranties. The author makes no guarantees regarding the accuracy, completeness, or safety of the materials and assumes no liability for any damages, service outages, data loss, false positives, or unlawful actions resulting from the use or misuse of this repository. You are solely responsible for complying with all applicable local, state, federal, and international laws.

## License

Original scripts and documentation in this repository are licensed under the [MIT License](LICENSE) — © 2026 JMGResearch.
