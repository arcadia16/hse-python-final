import pytest
from data_processors import auth

def test_class():
    assert auth.AuthLogWrapper("mock")

@pytest.mark.parametrize("address, expected", [("192.168.1.1", True),("gibberish", False)])
def test_valid_ip(address, expected):
    assert auth.valid_ip(address) == expected

def test_match_ip():
    box: list[str] = ["192.168.1.1", "hawkdh"]
    assert auth.match_ip(box) == "192.168.1.1"
    with pytest.raises(ValueError):
        auth.match_ip([])

def test_auth_basic():
    object = auth.AuthLogWrapper(filepath="nonexistent.log")
    with pytest.raises(OSError):
        object.process()
