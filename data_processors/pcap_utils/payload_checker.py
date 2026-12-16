from enum import IntEnum


class TokenWeight(IntEnum):
    CERTAIN = 50
    PROBABLY = 25
    MAYBE = 15
    INDIRECT = 8


def is_ssh_payload(payload: bytes, threshold: float = 5.0) -> bool:
    ttw: dict[bytes, float] = {
        b"SSH-2.0": TokenWeight.CERTAIN,
        b"ssh": TokenWeight.PROBABLY,
        b"ssh-rsa": TokenWeight.PROBABLY,
        b"rsa-sha2-256": TokenWeight.PROBABLY,
        b"openssh": TokenWeight.MAYBE,
        b"\x14": TokenWeight.INDIRECT,
        b"\x1e": TokenWeight.INDIRECT,
        b"\x1e\x00\x00\x00\x20": TokenWeight.MAYBE,
    }
    score = 0
    if len(payload) < 100 and b"\x00\x00\x00\x0c\x0a\x15" in payload:
        score += TokenWeight.CERTAIN
    if len(payload) == 48 and b"\x06\x1e\x00\x00\x00" in payload:
        score += TokenWeight.CERTAIN
    for token, weight in ttw.items():
        if token in payload:
            score += weight
    score /= 10
    return score >= threshold
