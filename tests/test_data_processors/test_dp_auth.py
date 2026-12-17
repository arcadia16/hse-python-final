import pytest

from data_processors import auth, models


def test_class():
    assert auth.AuthLogWrapper("mock")


@pytest.mark.parametrize(
    "address, expected", [("192.168.1.1", True), ("gibberish", False)]
)
def test_valid_ip(address, expected):
    assert auth.valid_ip(address) == expected


def test_match_ip():
    box: list[str] = ["192.168.1.1", "hawkdh"]
    assert auth.match_ip(box) == "192.168.1.1"
    with pytest.raises(ValueError):
        auth.match_ip([])


def test_auth_missing_file():
    object = auth.AuthLogWrapper(filepath="nonexistent.log")
    with pytest.raises(OSError):
        object.process()


def test_invalid_user():
    box = ["timestamp", "localhost", "sshd", "Invalid", "user", "test", "from", "192.179.1.1"]
    object = auth.AuthLogWrapper(filepath="nonexistent.log")
    object.invalid_user(box)
    assert len(object.events) > 0
    assert (
        type(object.events[0] == models.Event)
        and object.events[0].ts == "timestamp"
        and object.events[0].kind == "ssh_invalid_user"
        and object.events[0].raw == "test"
    )


def test_process_file():
    object = auth.AuthLogWrapper(filepath="tests/mock_data/auth.log")  # sshd
    object.process()
    assert len(object.events) > 0 and len(object.unix_sessions) > 0


def test_collect():
    obj = auth.AuthLogWrapper(filepath="")
    assert obj.collect() == []


def test_report(capsys):
    obj = auth.AuthLogWrapper(filepath="")
    event = models.Event(source="pytest", kind="test")
    obj.events.append(event)
    obj.report()
    captured = capsys.readouterr()
    assert captured.out == "Event::pytest::test::None::None\n"


def test_invalid_user_ignores_other_lines():
    box = ["Dec17", "localhost", "sshd", "Failed", "password", "for", "root", "from", "1.2.3.4"]
    obj = auth.AuthLogWrapper(filepath="")
    obj.invalid_user(box)
    assert obj.events == []
