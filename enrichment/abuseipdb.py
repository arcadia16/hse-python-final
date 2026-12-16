# enrichment/abuseipdb.py
import time

import requests
from requests.models import Response

BASE = "https://api.abuseipdb.com/api/v2/check"
HEADERS: dict[str, str] = {"Accept": "application/json"}


def lookup_ip(
    ip: str, api_key: str, max_age_days: int = 90, timeout: int = 15
) -> dict | None:
    r: Response = requests.get(
        BASE,
        params={"ipAddress": ip, "maxAgeInDays": max_age_days},
        headers={**HEADERS, "Key": api_key},
        timeout=timeout,
    )
    print(f"[*] AbuseIPDB: response for {ip}: {r.status_code}")
    if r.status_code == 429:  # daily quota exceeded
        print("[-] AbuseIPDB: rate limit reached, skipping remaining lookups")
        return None
    if r.status_code != 200:
        return None

    d = r.json()["data"]
    score = d.get("abuseConfidenceScore", 0)
    return {
        "abuse_confidence_score": score,
        "total_reports": d.get("totalReports", 0),
        "num_distinct_users": d.get("numDistinctUsers", 0),
        "country_code": d.get("countryCode"),
        "usage_type": d.get("usageType"),
        "isp": d.get("isp"),
        "is_tor": d.get("isTor", False),
        "last_reported_at": d.get("lastReportedAt"),
        "verdict": "BLOCK" if score >= 75 else "REVIEW" if score >= 25 else "CLEAN",
    }


def enrich(ips: list[str], api_key: str | None, delay: float = 5) -> dict:
    if not api_key:
        print("[-] AbuseIPDB: API KEY NOT FOUND")
        return {}
    out: dict = {}
    for ip in ips:
        out[ip] = lookup_ip(ip, api_key)
        time.sleep(delay)
    return out
