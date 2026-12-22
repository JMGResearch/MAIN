# Notice: third-party data

The MIT license in the repository root covers the original code and documentation only
(`build_extra_iocs.py`, the notes in `manual_sources.json`, `SOURCES.md` and the READMEs).

The indicator values in the `.stix2` files, `manual_sources.json` and `reference_only.txt` come from
third-party publications. The license in the repository root does not extend to them.
Their terms were not reviewed, except where stated below.

| Source | Terms |
|---|---|
| Zimperium/IOC (GitHub) | The repository contains no license file, and its README states no terms. |
| Lookout, BITTER hack-for-hire report | Not reviewed. |
| NCSC advisory, BADBAZAAR and MOONSHINE | Not reviewed. |
| DomainTools BTMOB set, via ThreatCluster | Not reviewed. |
| Recorded Future Insikt report CTA-2025-1203 (Intellexa), Appendix A | Not reviewed. The appendix states no reuse terms. |
| Google Threat Intelligence Group, Intellexa zero-day exploits blog post | Not reviewed. |

Check each source's terms before redistributing the data beyond defensive use.
Every malware object in the STIX2 files names its source, and Zimperium sets name the repository commit; see `SOURCES.md`.
