# Sources, provenance and gaps

Built 2026-12-13 by `build_extra_iocs.py`. The Recorded Future and Google entries were added on 2026-12-14 with the same fixed build timestamp, so the diff shows only the added indicators. Everything fetched was treated as untrusted text: parsed, never executed.

Amended 2026-12-18 (no new indicators):

- `manual_sources.json` used the key `url` twice in the Lookout and NCSC BADBAZAAR entries. JSON keeps the last value, so the report address was replaced by the indicator URLs and the two malware objects in `nation_state_spyware.stix2` cited a list of malicious URLs as their source. The indicator lists are now under `urls`, the builder rejects duplicate keys and malformed entries, and the two `external_references`/`description` fields point to the reports again. The indicators themselves are unchanged.
- `api.telegram.org` was removed as a bare domain from `banking_fraud_phishing.stix2` (7,075 to 7,074). It is the public Telegram Bot API host, so it matched every phone with a Telegram bot client or a legitimate bot integration. The specific bot-file URLs from the same source are kept, and the builder's shared-host list now includes it and other shared Telegram, Discord and IP-lookup hosts.

## What is in each file

| File | Contents | Indicators |
|---|---|---|
| `nation_state_spyware.stix2` | Zimperium DoNot, Lazarus, Coruna/DarkSword folders; Lookout ProSpy; NCSC MOONSHINE and BADBAZAAR; Recorded Future Intellexa Iraq (4 domains, 4 IPs); Google GTIG Intellexa (2 SHA-256 hashes, 1 file path) | 448 |
| `rat_trojan_stealer.stix2` | Zimperium RAT, spyware and stealer folders; DomainTools BTMOB lure via ThreatCluster | 7,416 |
| `banking_fraud_phishing.stix2` | Zimperium banking, fraud, phishing, adware folders | 7,074 |
| `optional/watchlist_package_names.stix2` | NCSC Appendix B package names (many are also real apps) | 73 |
| `optional/bulk_otp_stealer.stix2` | Zimperium OTP-Stealer sample hashes (SHA-256 only); not committed (about 49 MiB), rebuild with the script | 106,025 |

The grouping into three files is mine, by folder name. It is not Zimperium's or anyone else's classification.
Attribution wording comes from each source and was not independently verified.

## Sources

| Source | Version read | How it was read |
|---|---|---|
| Zimperium/IOC (GitHub) | commit 1a6d751a5f66e7251a0b9b34d1bfa8f70c231771, committed 2026-11-30 | `git clone`, parsed CSV/TXT files |
| Lookout, BITTER hack-for-hire (ProSpy) | page dated 2026-04-08 | web fetch, two independent extractions, plus a third check of four strings |
| NCSC advisory, BADBAZAAR and MOONSHINE | PDF linked from the advisory page | web fetch, two independent extractions; indicator lists compared by code and identical |
| Recorded Future Insikt report CTA-2025-1203, Appendix A (Intellexa) | published 2025-12-03, update noted 2026-02-20 | web fetch, two extractions that agreed including per-value character counts; the web-fetch tool summarizes the PDF, so the values were not read from the raw PDF by a person and should be checked against Appendix A |
| Google Threat Intelligence Group, Intellexa zero-day exploits blog post | displayed 2025-12-03; stored copy retrieved 2026-10-23 | web fetch, two extractions that agreed (hash groups compared); the web-fetch tool summarizes the page, so the values were not read from the raw page by a person and should be checked against the report |
| ThreatCluster cluster ae25b431 (DomainTools BTMOB) | 2026-12-11 | ThreatCluster API, validated indicators |
| MVT indicator index (20 files) | fetched 2026-12-13 | used only to skip values MVT already has |

URLs: github.com/Zimperium/IOC, security.lookout.com/threat-intelligence/article/bitter-hack-for-hire,
www.ncsc.gov.uk/news/advisory-badbazaar-moonshine-technical-analysis-mitigations,
dti.domaintools.com/securitysnacks/securitysnack-btmob-android-rat-targeting-spanish-speakers,
assets.recordedfuture.com/insikt-report-pdfs/2025/cta-2025-1203.pdf,
cloud.google.com/blog/topics/threat-intelligence/intellexa-zero-day-exploits-continue.

## Checks that were run

- MVT 2026.11.30 parser loaded all five files; indicator counts match the files exactly.
- Adding the Recorded Future source: rebuilding with the unchanged sources reproduced all three default files byte for byte. After adding it, only `nation_state_spyware.stix2` changed (437 to 445: 4 domains, 4 IPs). MVT's parser loaded the new file and `badinigroup.com` matched through MVT's own domain check. None of the 8 values is in MVT's index (20 files) or in the other extra files.
- Adding the Google GTIG source: the builder gained `file_path` support (STIX `file:path`; values with `=`, quotes, whitespace or printf placeholders are rejected, and paths are kept case-sensitive). Only `nation_state_spyware.stix2` changed (445 to 448: 2 SHA-256 hashes, 1 file path). MVT's code matched `/tmp/helper.sock` and the first hash and did not match `/private/var/tmp/helper.sock` or `/tmp/other.sock`. None of the three values is in MVT's index or the other extra files. The report's other paths (`etherium.txt`, `kusama.txt`, `/private/var/tmp/helper.sock`) are already in MVT's Predator file. Whether MVT matches a `/tmp` path against an iOS backup is not confirmed.
- All files parse as STIX 2.1 with the `stix2` library (bulk file: first 2,000 objects).
- 25 match tests against MVT's real matching code. 15 must match: domains (plain, `www.`, subdomain), exact URLs, IP with and without port, SHA-1 (any case), SHA-256, app ids. 10 must not match: google.com, a GitHub repo, another YouTube channel, a Dropbox page, workers.dev, the WhatsApp and Signal ids, a Cloudflare IP, a private IP, a random hash. All 25 passed.
- The script's new MD5/SHA-1 matching code was run on a test case: a SHA-1 row and an MD5 row hit; a clean row and a row with the hash only in the package-name column did not.
- ThreatCluster lookup of 25 values (the 11 Lookout hashes, the 8 Lookout C2 domains, botim-app.pro, 5 DoNot domains): none seen. That means ThreatCluster tracks no report naming them. It neither confirms nor contradicts them.
- Load time on the sandbox: each default file up to 1.3 s; the bulk file 44.5 s, and it loads as a single "Default collection" (no per-campaign names). I left out the per-indicator relationship objects there because MVT's loader scans all relationships once per indicator; I did not time that variant.

## What was left out, and why

- Private addresses: `10.104.41.250` and `10.154.232.250` in Zimperium's ArticRAT list.
- Cloudflare address `172.67.208.167` from the NCSC list (shared by unrelated sites).
- Three Dropbox download URLs (ClayRat v3). They contain `=`, which MVT's pattern parser cannot load, and the host is shared.
- Zimperium Konfety `mimicked-packages.csv`: these are the real apps that Konfety copies.
- Zimperium CorunaDarkSword `native_module_inventory.csv` (no indicators), and `cert_subject` / `uri_path` rows of `network_indicators.csv`.
- Zimperium `.md` and `.json` files (descriptions and code markers, not matchable by MVT).
- 26 mainstream app ids from NCSC Appendix B (for example WhatsApp, Signal, Truecaller, Adobe Reader).
- NCSC C2 TLS certificate fingerprints: see `reference_only.txt`. The six WHOIS registrant e-mail addresses the advisory lists are not reproduced here.
- Shared hosts (GitHub, Dropbox, workers.dev and similar) are never added as a bare domain indicator.
- Values that were already in MVT's index (76 BTMOB values) were skipped.

## Gaps, stated plainly

- The Citizen Lab report on the Paragon infection of a Thai opposition leader (December 2026) is not covered. The page I could open was an older 2022 Pegasus report. ThreatCluster holds no indicators for that cluster.
- The NCSC PDF's narrative sections (pages 8-19) name more domains and IPs, including Trend Micro's Dark Nimbus C2s. I did not extract them.
- The Lookout page's "Spearphishing and Malware Delivery Infrastructure" table did not load, so it is not covered.
- ThreatCluster's free key searches only the last 7 days. Searches for BADBAZAAR, MOONSHINE, ProSpy and BITTER returned nothing for that window.
- Zimperium attribution (DoNot, Lazarus) is theirs. I did not verify it.
- Hash types: Lookout's hashes are SHA-1. MVT's package check uses SHA-256 only, so SHA-1 and MD5 values match through `files.json` (androidqf) and through the script's own APK hash table, not through MVT's package check.
