from enum import Enum


class HandshakeState(Enum):
    NONE = 0
    SYN = 1
    SYN_ACK = 2
    ESTABLISHED = 3
    BROKEN = 4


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
