import os

import pandas as pd
from dotenv import load_dotenv

import config
import enrichment.abuseipdb as AbuseIPDB
import enrichment.vulners as Vulners
from data_processors.auth import AuthLogWrapper
from data_processors.models import Event
from data_processors.pcap import ScapyPCAPWrapper
from utils import checker, plotter, processor, reporter, yamail

load_dotenv()


def extract_services(events: list[Event]) -> list[tuple[str, str]]:
    return sorted(
        {
            (e.product, e.version)
            for e in events
            if e.kind == "banner" and e.product and e.version
        }
    )


def extract_artifacts(events: list[Event]):
    df = pd.DataFrame([e.__dict__ for e in events])
    if df.empty:
        raise SystemExit("[-] No events collected — check data/ paths in config.py")
    df: pd.DataFrame = df.dropna(subset=["src_ip"])
    top, usernames = processor.analyze_events_dataframe(df)
    if top.empty:
        raise SystemExit("[-] No suspicious events after filtering")
    top5: pd.Series = top.head(5)
    candidates: list[str] = processor.public_ips(top5.index.tolist())
    return (df, usernames, top5, candidates)


def main():
    if not checker.preflight(
        filepaths=[config.PCAP_FILEPATH, config.AUTH_LOG_FILEPATH],
        apikeys=[
            os.getenv(config.ABUSEIP_API_KEYNAME),
            os.getenv(config.VULNERS_API_KEYNAME),
        ],
    ):
        return
    pcap = ScapyPCAPWrapper(
        config.PCAP_FILEPATH,
        store_packets=True,
        store_banners=True,
        verbose=False,
        ssh_ports=config.SSH_PORTS,
    )
    pcap.process()
    auth = AuthLogWrapper(config.AUTH_LOG_FILEPATH)
    auth.process()
    sources = [pcap, auth]
    events: list[Event] = [e for src in sources for e in src.collect()]
    services: list[tuple[str, str]] = extract_services(events)
    df, usernames, top5, candidates = extract_artifacts(events)
    plotter.plot_usernames(usernames)

    # Vulners section
    if len(services) != 0:
        print(f"[+] Services detected: {services}")
        vulns: dict = (
            Vulners.enrich(services, os.getenv("VULNERS_KEY")) if services else {}
        )
        if vulns:
            print("[+] Vulners: OK")
        else:
            raise SystemExit("[-] Vulners: Request failed, check.")
        plotter.plot_cvss_distribution(vulns)
    else:
        print("[-] No services found")

    # AbuseIPDB section
    abuse: dict = AbuseIPDB.enrich(candidates, os.getenv("ABUSEIPDB_KEY"))
    verdicts: dict = {
        ip: (abuse.get(ip) or {}).get("verdict", "UNKNOWN") for ip in top5.index
    }
    if verdicts:
        print("[+] AbuseIPDB: OK")
    else:
        raise SystemExit("[-] AbuseIPDB: No verdicts collected, check requests.")

    # Reporting & graphs
    blocked: list[str] = reporter.respond(verdicts, abuse)
    
    # Notification
    yamail.send_notification("HSE-Final", str(blocked), config.EMAIL_SEND_TO)

    plotter.plot_top_ips(top5, verdicts, abuse)
    print(
        "Report saved: report.json, report.csv, top_ips.png, top_usernames.png, vuln_dist.png"
    )
    reporter.build_report(df, top5, verdicts, abuse, blocked, vulns)


if __name__ == "__main__":
    main()
