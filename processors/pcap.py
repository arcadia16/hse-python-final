import re

from collections import defaultdict
from enum import Enum, IntEnum
from scapy.all import Raw, sniff
from scapy.layers import dns, inet, l2
from .models import Event, EventSeverity, Source, bprint

BANNER_RE: re.Pattern[bytes] = re.compile(rb"SSH-\d\.\d+-([^\s\r\n]+)")


class HandshakeState(Enum):
    NONE = 0
    SYN = 1
    SYN_ACK = 2
    ESTABLISHED = 3
    BROKEN = 4


class PcktIsType(Enum):
    YES = 1
    NO = 0
    MAYBE = 2


class TokenWeight(IntEnum):
    CERTAIN = 5.0
    PROBABLY = 2.5
    MAYBE = 1.5
    INDIRECT = 0.8


class Session:
    def __init__(self):
        self.from_ip: str | None = None
        self.to_ip: str | None = None
        self.in_proc: bool = True
        self.next_seq = [None, None]
        self.isn = [None, None]
        self.state: HandshakeState = HandshakeState.NONE

    def flow_key(self):
        return (self.from_ip, self.to_ip)


class ScapyPCAPWrapper(Source):
    def __init__(
        self,
        filepath: str | None = None,
        *,
        store_packets: bool = False,
        ssh_ports: list[int] = [22],
        verbose: bool = True,
    ):
        self.name = "pcap"
        self.ssh_ports = ssh_ports
        self.verbose = verbose
        self.blacklist: list[str] = []
        self.pcap_filepath = filepath
        self.store_packets = store_packets
        self.store_banners = True
        self.packets: list[l2.Ether] = []
        self.events: list[Event] = []
        self.session: Session | None = None
        self.tracker: dict[str, int] = {}
        self._flows: dict[tuple, list] = defaultdict(lambda: [None, None])

    def collect(self) -> list[Event]:
        for banner in self._extract_banners():
            service: tuple[str, str] | None = self.banner_to_service(banner)
            if not service:
                continue
            if service:
                self.events.append(
                    Event(
                        source="pcap",
                        kind="banner",
                        src_ip=None,
                        product=service[0],
                        version=service[1],
                    )
                )
        blacklisted: list[Event] = [
            Event(
                self.name,
                kind="ssh_mult",
                src_ip=ipv4,
                severity=EventSeverity.NOTIFICATION,
            )
            for ipv4 in set(self.blacklist)
        ]
        return self.events + blacklisted

    def report(self):
        for ev in self.collect():
            print(ev)

    def process(self):
        sniff(
            offline=self.pcap_filepath,
            prn=self._on_packet,
            store=False,
        )

    def _on_packet(self, pkt: l2.Ether):
        if self.store_packets:
            self.packets.append(pkt)
        result = self.is_ssh_packet(pkt)
        if result is PcktIsType.YES:
            self.track(pkt[inet.IP], threshold=4)

    def track(self, ipv4: inet.IP, threshold: int):
        bprint(f"TRC:: Tracking {ipv4}", self.verbose)
        string_rep = str(ipv4.src)
        if self.tracker.get(string_rep) == None:
            bprint(f"TRC:: {string_rep} - first entry", self.verbose)
            self.tracker[string_rep] = 0
        else:
            if self.tracker[string_rep] < threshold:
                self.tracker[string_rep] += 1
                bprint(
                    f"TRC:: {string_rep} - hit, total {self.tracker[string_rep]}",
                    self.verbose,
                )
            else:
                bprint(f"TRC:: Marking {string_rep}...", self.verbose)
                self.blacklist.append(string_rep)

    def process_handshake(self, tcp: inet.TCP, ip: inet.IP):
        if tcp.flags & 0x02 and not (tcp.flags & 0x10):
            self.session = Session()
            self.session.from_ip = ip.src
            self.session.to_ip = ip.dst
            self.session.isn[0] = tcp.seq
            self.session.next_seq[0] = (tcp.seq + 1) & 0xFFFFFFFF
            self.session.state = HandshakeState.SYN
            bprint(f"S: {ip.src} -> {ip.dst} seq={tcp.seq}", self.verbose)
            self.events.append(
                Event(
                    source=self.name,
                    kind="ssh_syn",
                    src_ip=str(ip.src),
                    dst_ip=str(ip.dst),
                    severity=EventSeverity.INFORMATION,
                )
            )
            return

        if self.session is None or not self.session.in_proc:
            return

        if tcp.flags & 0x12 == 0x12 and self.session.state == HandshakeState.SYN:
            if ((tcp.ack - (self.session.isn[0] + 1)) & 0xFFFFFFFF) == 0:
                self.session.isn[1] = tcp.seq
                self.session.next_seq[1] = (tcp.seq + 1) & 0xFFFFFFFF
                self.session.state = HandshakeState.SYN_ACK
                bprint(f"SA: seq={tcp.seq} ack={tcp.ack} OK", self.verbose)
            else:
                self.session.state = HandshakeState.BROKEN
                bprint(
                    f"SA: bad ack {tcp.ack}, expected {self.session.isn[0] + 1}",
                    self.verbose,
                )
            return

        if (
            tcp.flags & 0x10
            and not (tcp.flags & 0x02)
            and self.session.state == HandshakeState.SYN_ACK
        ):
            if ((tcp.seq - self.session.next_seq[0]) & 0xFFFFFFFF) == 0 and (
                (tcp.ack - self.session.next_seq[1]) & 0xFFFFFFFF
            ) == 0:
                self.session.state = HandshakeState.ESTABLISHED
                self.session.in_proc = False
                bprint("A: HANDSHAKE FINISHED", self.verbose)
            return

    @staticmethod
    def is_dns_packet(pkt: l2.Ether) -> bool:
        return pkt.haslayer(dns.DNS)

    @staticmethod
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
        score = 0.0
        if len(payload) < 100 and b"\x00\x00\x00\x0c\x0a\x15" in payload:
            score += TokenWeight.CERTAIN
        if len(payload) == 48 and b"\x06\x1e\x00\x00\x00" in payload:
            score += TokenWeight.CERTAIN
        for token, weight in ttw.items():
            if token in payload:
                score += weight
        return score >= threshold

    def is_ssh_packet(self, pkt: l2.Ether) -> PcktIsType:
        if not pkt.haslayer(inet.TCP):
            return PcktIsType.NO

        tcp: inet.TCP = pkt[inet.TCP]
        ip: inet.IP = pkt[inet.IP]

        self.process_handshake(tcp, ip)

        # TODO: Move from bound 22 port
        if tcp.sport in self.ssh_ports or tcp.dport in self.ssh_ports:
            if pkt.haslayer(Raw):
                payload = pkt[Raw].load
                if self.is_ssh_payload(payload):
                    return PcktIsType.YES
            else:
                return PcktIsType.MAYBE
        return PcktIsType.NO

    def get_packets(self) -> list[l2.Ether]:
        return self.packets

    def get_packet(self, pck_id: int) -> l2.Ether:
        return self.packets[pck_id]

    def _extract_banners(self) -> set[str]:
        banners: set[str] = set()
        if not self.store_packets:
            return banners
        for pkt in self.packets:
            if inet.TCP in pkt and pkt[inet.TCP].sport == 22 and Raw in pkt:
                m: re.Match[bytes] | None = BANNER_RE.search(
                    bytes(pkt[inet.TCP].payload)
                )
                if m:
                    banners.add(m.group(1).decode(errors="ignore"))
        return banners

    @staticmethod
    def banner_to_service(banner: str) -> tuple[str, str] | None:
        name, _, version = banner.partition("_")
        # 'OpenSSH_9.3p1' -> 'OpenSSH', '9.3p1'
        if not name or not version:
            return None
        return name.replace("-", " "), version
