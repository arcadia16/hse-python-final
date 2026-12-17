import pytest
from data_processors.pcap_utils import session

def test_class_session():
    obj = session.Session()
    assert (
        all([
            obj.from_ip == None,
            obj.to_ip == None,
            obj.in_proc == True,
            obj.next_seq == [None, None],
            obj.isn == [None, None],
            obj.state == session.HandshakeState.NONE
        ])
    )

def test_flow_key():
    obj = session.Session()
    obj.from_ip = "1.2.3.4"
    obj.to_ip = "2.3.4.5"
    assert obj.flow_key() == ("1.2.3.4", "2.3.4.5")