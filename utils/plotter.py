import matplotlib.pyplot as plt
import pandas as pd


def plot_top_ips(top5: pd.Series, verdicts: dict, abuse: dict) -> None:
    labels, colors = [], []
    for ip in top5.keys():
        info = abuse.get(ip) or {}
        score = info.get("abuse_confidence_score")
        verdict = verdicts.get(ip, "UNKNOWN")
        labels.append(f"{ip}  [{verdict} {score if score is not None else '?'}]")
        colors.append({"BLOCK": "#c0392b", "REVIEW": "#e67e22"}.get(verdict, "#27ae60"))

    fig, ax = plt.subplots(figsize=(8, 4.5))
    ax.barh(range(len(labels)), list(top5.values), color=colors)
    ax.set_yticks(range(len(labels)), labels)
    ax.invert_yaxis()
    ax.set_xlabel("Suspicious events")
    ax.set_title("Top-5 attacking IPs (AbuseIPDB-enriched)")
    fig.tight_layout()
    fig.savefig("top_ips.png", dpi=150)
    plt.close(fig)


def plot_usernames(usernames: pd.Series) -> None:
    top_names: pd.Series = usernames.head(10)
    fig, ax = plt.subplots(figsize=(7, 4.5))
    ax.barh(list(top_names.index), top_names.values, color="#2c3e50")
    ax.invert_yaxis()
    ax.set_xlabel("Failed login attempts (invalid users)")
    ax.set_title("Most attempted SSH usernames")
    fig.tight_layout()
    fig.savefig("top_usernames.png", dpi=150)
    plt.close(fig)


def plot_cvss_distribution(vulns: dict) -> None:
    scores = [
        c["score"]
        for entry in vulns.values()
        if entry
        for c in entry.get("cves", [])
        if c.get("score") is not None
    ]
    if not scores:
        return
    fig, ax = plt.subplots(figsize=(7, 4))
    ax.hist(
        scores,
        bins=[6, 6.5, 7, 7.5, 8, 8.5, 9, 9.5, 10],
        color="#8e44ad",
        edgecolor="white",
    )
    ax.set_xlabel("Vulners AI score")
    ax.set_ylabel("Vulnerability count")
    ax.set_title("Vulnerability scores (score >= 7)")
    fig.tight_layout()
    fig.savefig("vuln_dist.png", dpi=150)
    plt.close(fig)
