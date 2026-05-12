"""
VirusTotal - Domain Report
---------------
Scan a domain for a verdict on if it is malicious, suspicious or clean.
Scans with multiple engines.
Returns basic Registrar information, Reputation score, DNS records.

Author: Aaron Dutton
License: MIT

usage:
run the file
Enter domain to scan (press Enter for default test domain):

test domains:
  default : drliz.org              (known malicious - do not browse)
  safe    : WICAR.org              (malware test site, browse-safe)
  safe    : test-ransomware.testpanw.com  (Palo Alto test domain)

Config:
set VT_API_KEY in .env file

requirements:
pip install requests python-dotenv
requirements.txt

"""
import requests
import os
import json
from dotenv import load_dotenv
from datetime import datetime, timezone

load_dotenv()

API_KEY = os.environ.get("VT_API_KEY")

# Prompt for domain
user_input = input("Enter domain to scan (press Enter for default test domain): ").strip()
#target_domain = user_input if user_input else ("WICAR.org")
#target_domain = user_input if user_input else ("test-ransomware.testpanw.com")
target_domain = user_input if user_input else "drliz.org" #known bad domain do not browse

url = f"https://www.virustotal.com/api/v3/domains/{target_domain}"

headers = {
    "accept": "application/json",
    "X-Apikey": API_KEY
}

response = requests.get(url, headers=headers)
data = response.json()

# Handle API errors gracefully
if "error" in data:
    print(f"\n[ERROR] {data['error']['code']}: {data['error']['message']}")
    exit()

attrs = data.get("data", {}).get("attributes", {})

# --- Helper ---
def format_epoch(epoch):
    if not epoch:
        return "N/A"
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

# --- Stats ---
stats = attrs.get("last_analysis_stats", {})
malicious    = stats.get("malicious", 0)
suspicious   = stats.get("suspicious", 0)
harmless     = stats.get("harmless", 0)
undetected   = stats.get("undetected", 0)
total        = sum(stats.values())

# --- Verdict label ---
if malicious >= 5:
    verdict = "🔴 MALICIOUS"
elif malicious > 0 or suspicious > 0:
    verdict = "🟡 SUSPICIOUS"
else:
    verdict = "🟢 CLEAN"

# --- Flagging engines ---
flagged_engines = [
    engine for engine, result in attrs.get("last_analysis_results", {}).items()
    if result.get("category") in ("malicious", "suspicious")
]

# --- Print report ---
print("\n" + "=" * 55)
print(f"  VIRUSTOTAL DOMAIN REPORT")
print("=" * 55)
print(f"  Domain     : {target_domain}")
print(f"  Verdict    : {verdict}")
print(f"  Detections : {malicious} malicious, {suspicious} suspicious out of {total} engines")
print("-" * 55)
print(f"  Registrar  : {attrs.get('registrar', 'N/A')}")
print(f"  Created    : {format_epoch(attrs.get('creation_date'))}")
print(f"  Updated    : {format_epoch(attrs.get('last_modification_date'))}")
print(f"  Reputation : {attrs.get('reputation', 'N/A')} (negative = bad)")
print(f"  Categories : {', '.join(attrs.get('categories', {}).values()) or 'N/A'}")
print("-" * 55)

# --- DNS Records ---
dns_records = attrs.get("last_dns_records", [])
if dns_records:
    print("  DNS Records:")
    for record in dns_records[:8]:  # cap at 8 for readability
        rtype  = record.get("type", "?")
        rvalue = record.get("value", "?")
        print(f"    [{rtype}] {rvalue}")
else:
    print("  DNS Records: N/A")

print("-" * 55)

# --- Flagging engines ---
if flagged_engines:
    print(f"  Flagged by ({len(flagged_engines)}):")
    for engine in flagged_engines[:10]:  # cap at 10
        print(f"    ⚠  {engine}")
    if len(flagged_engines) > 10:
        print(f"    ... and {len(flagged_engines) - 10} more")
else:
    print("  Flagged by : None")

print("=" * 55 + "\n")