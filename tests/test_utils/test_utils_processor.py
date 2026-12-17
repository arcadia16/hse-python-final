from utils.processor import analyze_events_dataframe
from utils import processor
from pytest import raises


def test_public_ips():
    ok: list[str] = ["80.1.2.3"]
    assert processor.public_ips(ok) == ok


def test_public_ips_notok():
    notok: list[str] = ["192.168.1.1"]
    assert processor.public_ips(notok) == []
