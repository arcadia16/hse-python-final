from utils.processor import analyze_events_dataframe
from utils import processor
import pytest


@pytest.mark.parametrize(
    "ips, expected",
    [(["80.1.2.3"], ["80.1.2.3"]), (["192.168.1.1"], []), (["hkajwhd"], [])],
)
def test_public_ips(ips: list[str], expected: list[str]):
    assert processor.public_ips(ips) == expected
