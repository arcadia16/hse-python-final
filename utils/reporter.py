import json

import pandas as pd


def trim_cves(cves: list[dict] | None, limit: int = 10) -> list[dict]:
    return sorted(
        cves or [], key=lambda c: (-c["score"], not c.get("has_exploit", False))
    )[:limit]


def respond(verdicts: dict, abuse: dict) -> list[str]:
    blocked = []
    for ip, verdict in verdicts.items():
        if verdict == "BLOCK":
            blocked.append(ip)
            print(
                f"Results: BLOCK: {ip} dropped (abuse score "
                f"{(abuse.get(ip) or {}).get('abuse_confidence_score', '?')})"
            )
        elif verdict == "REVIEW":
            print(f"Results: REVIEW: {ip} — suspicious, flagged for monitoring")
    # notify_mail(blocked)
    return blocked


def build_report(df, top5, verdicts, abuse, blocked, vulns) -> None:
    if vulns:
        vuln_section: list = [
            {
                "product": p,
                "version": v,
                "cves": trim_cves(entry["cves"], limit=10),
                "fixed_version": entry.get("fixed_version"),
                "advisories": [
                    {"id": a["id"], "title": a["title"], "href": a["href"]}
                    for a in entry.get("advisories", [])
                ],
            }
            for (p, v), entry in vulns.items()
            if entry and entry.get("cves")
        ]
    else:
        vuln_section = []

    report = {
        "total_events": len(df),
        "by_source": df.groupby("source").size().to_dict(),
        "blocked_ips": blocked,
        "vulnerabilities": vuln_section,
        "top_ips": [
            {
                "src_ip": ip,
                "event_count": int(cnt),
                "abuse": abuse.get(ip),
                "verdict": verdicts[ip],
            }
            for ip, cnt in top5.items()
        ],
    }
    with open("report.json", "w") as f:
        json.dump(report, f, indent=2)
    pd.DataFrame(
        [
            {"src_ip": ip, "event_count": int(cnt), "verdict": verdicts[ip]}
            for ip, cnt in top5.items()
        ]
    ).to_csv("report.csv", index=False)
