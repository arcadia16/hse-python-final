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
