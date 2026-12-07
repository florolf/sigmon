import pytest

from sigmon import cli
from fake_log import FakeSigsumLog

@pytest.fixture
def fake_log(monkeypatch) -> FakeSigsumLog:
    log = FakeSigsumLog('fake')

    def _make_api(url, vkey, **kwargs):
        del kwargs
        assert url == log.endpoint
        assert vkey == log.pubkey
        return log

    monkeypatch.setattr(cli, 'SigsumLogAPI', _make_api)

    return log


@pytest.fixture
def state_dir(tmp_path, fake_log):
    policy = (
        f'{fake_log.policy_line()}\n'
        f'quorum none\n'
    )
    (tmp_path / 'policy').write_text(policy)
    (tmp_path / 'watchlist').write_text('')

    return tmp_path
