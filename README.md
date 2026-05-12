# VirusTotal Domain Report

Scans a domain against 90+ threat intelligence engines via the VirusTotal API and returns a structured verdict, registrar info, DNS records, and a list of flagging engines — built for threat investigation and vendor/domain risk workflows.

---

## What It Does

- Prompts for a domain at runtime (or uses a known-bad default for testing)
- Queries the VirusTotal `/domains/{domain}` endpoint
- Aggregates detection results across all engines into a single verdict: **MALICIOUS**, **SUSPICIOUS**, or **CLEAN**
- Displays registrar, creation date, last modified date, and reputation score
- Lists up to 8 DNS records (A, MX, NS, TXT, etc.)
- Lists up to 10 flagging engines with overflow count

---

## Sample Output

```
=======================================================
  VIRUSTOTAL DOMAIN REPORT
=======================================================
  Domain     : drliz.org
  Verdict    : 🔴 MALICIOUS
  Detections : 12 malicious, 2 suspicious out of 94 engines
-------------------------------------------------------
  Registrar  : NameCheap, Inc.
  Created    : 2019-04-03 00:00 UTC
  Updated    : 2023-11-15 18:42 UTC
  Reputation : -75 (negative = bad)
  Categories : malware, phishing
-------------------------------------------------------
  DNS Records:
    [A] 198.54.117.197
    [MX] mail.drliz.org
    [NS] dns1.registrar-servers.com
-------------------------------------------------------
  Flagged by (14):
    ⚠  Malwarebytes
    ⚠  Fortinet
    ⚠  ESET
    ⚠  Avira
    ⚠  BitDefender
    ... and 9 more
=======================================================
```

---

## Usage

```bash
pip install -r requirements.txt
python virustotal_domain.py
```

You will be prompted:

```
Enter domain to scan (press Enter for default test domain):
```

Press **Enter** to run against the built-in test domain, or type any domain (e.g. `example.com`).

---

## Test Domains

| Domain | Type | Notes |
|---|---|---|
| `drliz.org` | Known malicious (default) | Do not browse — for scan testing only |
| `WICAR.org` | Safe malware test site | Browse-safe, designed for AV/detection testing |
| `test-ransomware.testpanw.com` | Palo Alto test domain | Triggers ransomware detections safely |

---

## Setup

**1. Get a VirusTotal API key**

Sign up at [virustotal.com](https://www.virustotal.com) — free tier supports 500 lookups/day and 4 requests/minute.

**2. Create a `.env` file in the project root:**

```
VT_API_KEY=your_api_key_here
```

**3. Install dependencies:**

```bash
pip install -r requirements.txt
```

---

## Requirements

```
requests
python-dotenv
```

---

## GRC Use Cases

| Scenario | How This Tool Helps |
|---|---|
| Vendor risk assessment | Quickly check if a vendor's domain has threat intelligence flags before onboarding |
| Phishing investigation | Triage a suspicious domain from an employee report |
| Third-party domain monitoring | Spot-check domains in a vendor portfolio during periodic review |
| Incident response | Gather registrar/DNS context on a domain seen in logs or alerts |

---

## NIST CSF Alignment

| Function | Category | Notes |
|---|---|---|
| **ID** | ID.RA (Risk Assessment) | Domain reputation informs third-party and supply chain risk |
| **DE** | DE.CM (Security Continuous Monitoring) | Supports detection of suspicious domains in the environment |
| **RS** | RS.AN (Analysis) | Aids incident analysis by surfacing DNS, registrar, and engine verdicts |

---

## Notes

- Free API tier: 500 lookups/day, 4 requests/minute — sufficient for ad-hoc GRC workflows
- DNS records capped at 8 and flagging engines capped at 10 for readability; raw data available via the VirusTotal web UI
- Reputation score is VirusTotal's composite scoring: negative values indicate a bad reputation, positive values indicate trusted status
- Hardcode your own test domain in the script's default fallback if you use a different known-bad domain for testing

---

## Skills Demonstrated

- REST API integration (VirusTotal API v3)
- API key management via `.env` and `python-dotenv`
- JSON response parsing and multi-field aggregation
- Epoch timestamp conversion to human-readable UTC
- Verdict logic with configurable thresholds (malicious count ≥ 5 = MALICIOUS)
- CLI output formatting with visual verdict indicators
- Graceful error handling for API errors (rate limits, invalid keys, not-found domains)
- GRC-framed tool design: use cases mapped to NIST CSF and third-party risk workflows

---

## License

MIT — see [LICENSE](LICENSE) for details.

---

## Author

**Aaron Dutton**
GRC & Information Security Professional
[GitHub](https://github.com/aarondutton-grc)
