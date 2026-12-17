import socket

from .models import Event, EventSeverity, Source


def valid_ip(address) -> bool:
    print("Valid IP check: ", address)
    try:
        socket.inet_aton(address)
        return True
    except BaseException as e:
        print("Not an IP: ", e)
        return False


def match_ip(box: list[str]) -> str:
    for ip in box:
        if valid_ip(ip):
            return ip
    raise ValueError(f"None IP in record, probably a bug: {box}")


class AuthLogWrapper(Source):
    def __init__(self, filepath: str):
        self.name = "auth"
        self.filepath: str = filepath
        self.events: list[Event] = []
        self.usernames: list[str] = []
        self.candidates: list[str] = []
        self.sshd_sessions: list[str] = []
        self.unix_sessions: list[str] = []
        self.failed_sshd: list[str] = []

    def invalid_user(self, box: list[str]):
        timestamp: str = box[0]
        container: list[str] = box[3:]
        if container[0] == "Invalid":
            ipv4: str = match_ip(container[3:])
            username: str = container[2]
            self.events.append(
                Event(
                    ts=timestamp,
                    source=self.name,
                    kind="ssh_invalid_user",
                    src_ip=ipv4,
                    severity=EventSeverity.NOTIFICATION,
                    raw=f"{username}",
                )
            )

    def process(self):
        with open(self.filepath, encoding="UTF-8") as reader:
            for line in reader:
                container: list[str] = line.split()
                if "sshd" in container[2]:
                    self.invalid_user(container)
                if "CRON" in container[2]:
                    continue
                if "logind" in container[2]:
                    self.unix_sessions.append(line)

    def collect(self) -> list[Event]:
        return self.events

    def report(self):
        for ev in self.collect():
            print(ev)
