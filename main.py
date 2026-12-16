import json, os, config
import pandas as pd

from ipaddress import ip_address
from dotenv import load_dotenv

import enrichment.abuseipdb as AbuseIPDB
import enrichment.vulners as Vulners

from utils import checker, plotting
from processors.auth import AuthLogWrapper
from processors.models import Event
from processors.pcap import ScapyPCAPWrapper

SUSPICIOUS_KINDS = ["ssh_syn", "ssh_invalid_user", "ssh_mult", "alert"]
load_dotenv()


def analyze(df: pd.DataFrame) -> tuple[pd.Series, pd.Series]:
    suspicious: pd.DataFrame = df[df.kind.isin(SUSPICIOUS_KINDS)]
    top = suspicious.groupby("src_ip").size().sort_values(ascending=False)
    usernames = (
        df[df.kind == "ssh_invalid_user"]
        .groupby("raw")
        .size()
        .sort_values(ascending=False)
    )
    return top, usernames


def public_ips(ips) -> list[str]:
    out = []
    for ip in ips:
        try:
            if ip_address(ip).is_global:
                out.append(ip)
        except ValueError:
            continue
    return out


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
    vuln_section: list = [
        {
            "product": p,
            "version": v,
            "cves": Vulners.trim_cves(entry["cves"], limit=10),
            "fixed_version": entry.get("fixed_version"),
            "advisories": [
                {"id": a["id"], "title": a["title"], "href": a["href"]}
                for a in entry.get("advisories", [])
            ],
        }
        for (p, v), entry in vulns.items()
        if entry and entry.get("cves")
    ]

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


def main():
    if not checker.preflight(
        filepaths=[config.PCAP_FILEPATH, config.AUTH_LOG_FILEPATH],
        apikeys=[os.getenv(config.ABUSEIP_API_KEYNAME), os.getenv(config.VULNERS_API_KEYNAME)]): 
        return
    pcap = ScapyPCAPWrapper(config.PCAP_FILEPATH, store_packets=True, verbose=False, ssh_ports=config.SSH_PORT)
    res: bool = pcap.process()
    auth = AuthLogWrapper(config.AUTH_LOG_FILEPATH)
    auth.process()
    sources = [pcap, auth]
    events: list[Event] = [e for src in sources for e in src.collect()]

    services: list[tuple[str, str]] = sorted(
        {
            (e.product, e.version)
            for e in events
            if e.kind == "banner" and e.product and e.version
        }
    )
    print(f"[+] Services detected: {services or 'none'}")
    vulns: dict = Vulners.enrich(services, os.getenv("VULNERS_KEY")) if services else {}

    if vulns:
        print("[+] Vulners: OK")
    else:
        raise SystemExit("[-] Vulners: Request failed, check.")

    df = pd.DataFrame([e.__dict__ for e in events])
    if df.empty:
        raise SystemExit("[-] No events collected — check data/ paths in config.py")
    df: pd.DataFrame = df.dropna(subset=["src_ip"])

    top, usernames = analyze(df)
    if top.empty:
        raise SystemExit("[-] No suspicious events after filtering")

    top5: pd.Series = top.head(5)
    candidates: list[str] = public_ips(top5.index.tolist())
    abuse: dict = AbuseIPDB.enrich(candidates, os.getenv("ABUSEIPDB_KEY"))
    verdicts: dict = {
        ip: (abuse.get(ip) or {}).get("verdict", "UNKNOWN") for ip in top5.index
    }

    if verdicts:
        print("[+] AbuseIPDB: OK")
    else:
        raise SystemExit("[-] AbuseIPDB: No verdicts collected, check requests.")

    blocked: list[str] = respond(verdicts, abuse)
    plotting.plot_top_ips(top5, verdicts, abuse)
    plotting.plot_usernames(usernames)
    plotting.plot_cvss_distribution(vulns)
    print(
        "Report saved: report.json, report.csv, top_ips.png, top_usernames.png, vuln_dist.png"
    )
    build_report(df, top5, verdicts, abuse, blocked, vulns)


if __name__ == "__main__":
    main()
