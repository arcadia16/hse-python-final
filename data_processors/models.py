from enum import IntEnum


class EventSeverity(IntEnum):
    INFORMATION = 1
    NOTIFICATION = 2
    WARNING = 3
    ALERT = 4
    CRITICAL = 5


class Event:
    def __init__(
        self,
        source,
        kind,
        ts=None,
        src_ip=None,
        dst_ip=None,
        dst_port=None,
        signature=None,
        product=None,
        version=None,
        severity=None,
        raw=None,
    ):
        self.source = source
        self.ts = ts
        self.kind = kind
        self.src_ip: str = src_ip
        self.dst_ip: str = dst_ip
        self.dst_port: int = dst_port
        self.signature = signature
        self.severity: int = severity
        self.product: str = product
        self.version: str = version
        self.raw = raw or None

    def __str__(self):
        return f"Event::{self.source}::{self.kind}::{self.src_ip}::{self.severity}"


class Source:
    name: str

    def collect(self) -> list[Event]:
        raise NotImplementedError


def bprint(text: str, do: bool):
    if do:
        print(text)
