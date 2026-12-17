import pytest
from data_processors import models
from data_processors import auth
from data_processors import pcap


def test_source_misinherit():
    with pytest.raises(NotImplementedError):

        class NewWrapper(models.Source):
            pass

        object = NewWrapper()
        object.collect()


@pytest.mark.parametrize(
    "text, do_print, expected", [("Printme", True, "Printme\n"), ("Printme", False, "")]
)
def test_bprint(text: str, do_print: bool, expected: str, capsys):
    models.bprint(text, do_print)
    captured = capsys.readouterr()
    assert captured.out == expected


def test_str():
    obj: models.Event = models.Event(source="test", ts="test", kind="test")
    assert obj.__str__() == "Event::test::test::None::None"
