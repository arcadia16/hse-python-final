from ipaddress import ip_address

import pandas as pd

SUSPICIOUS_KINDS: list[str] = ["ssh_syn", "ssh_invalid_user", "ssh_mult", "alert"]


def analyze_events_dataframe(df: pd.DataFrame) -> tuple[pd.Series, pd.Series]:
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
