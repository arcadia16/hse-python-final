from vulners import Vulners


def trim_cves(cves: list[dict] | None, limit: int = 10) -> list[dict]:
    return sorted(
        cves or [], key=lambda c: (-c["score"], not c.get("has_exploit", False))
    )[:limit]


def _get(vuln: dict, *keys, default=None):
    cur: dict = vuln
    for k in keys:
        if not isinstance(cur, dict):
            return default
        cur = cur.get(k)
        if cur is None:
            return default
    return cur


def enrich(
    services: list[tuple[str, str]], api_key: str | None, min_score: float = 7.0
) -> dict:
    out: dict = {}
    if not api_key:
        print("WARN: ключ Vulners не задан — vulnerability lookup пропущен")
        return {(p, v): None for p, v in services}

    with Vulners(api_key=api_key) as v:
        for product, version in services:
            resp = v.audit.software([{"product": product.lower(), "version": version}])
            if isinstance(resp, list):
                resp: dict = resp[0] if resp else {}

            cves, bonus = [], []
            for vuln in resp.get("vulnerabilities") or []:
                entry: dict = {
                    "id": vuln.get("id"),
                    "type": vuln.get("type", "cve"),
                    "score": (vuln.get("ai_score") or {}).get("value"),
                    "title": vuln.get("title"),
                    "description": vuln.get("short_description"),
                    "published": (vuln.get("published") or "")[:10] or None,
                    "href": vuln.get("href"),
                }
                if entry["id"] is None:
                    continue
                (cves if entry["type"] == "cve" else bonus).append(entry)

            cves: list = [
                c for c in cves if c["score"] is not None and c["score"] >= min_score
            ]
            cves.sort(key=lambda c: -c["score"])
            bonus_ids: set = {b["id"].split(":", 1)[-1] for b in bonus}
            for c in cves:
                c["has_exploit"] = c["id"] in bonus_ids
            out[(product, version)] = {
                "cves": cves,
                "advisories": bonus,
                "fixed_version": resp.get("fixed_version"),
            }
    return out
