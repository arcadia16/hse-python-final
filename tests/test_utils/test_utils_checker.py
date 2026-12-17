from utils import checker


def test_check_sources_ok():
    data_ok = ["data/auth.log", "data/capture.pcap"]
    assert checker.check_sources(data_ok) == True


def test_check_sources_notok():
    data_notok = ["auth.log", "capture.pcap", "malformed.file"]
    assert checker.check_sources(data_notok) == False


def test_check_apikeys_ok():
    data_ok = ["key1", "key2"]
    assert checker.check_apikeys(data_ok) == True


def test_check_apikeys_notok():
    data_ok = ["", "key2"]
    assert checker.check_apikeys(data_ok) == False


def test_preflight():
    files_ok = ["data/auth.log", "data/capture.pcap"]
    keys_ok = ["key1", "key2"]
    assert checker.preflight(files_ok, keys_ok)
