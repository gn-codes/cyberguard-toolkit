"""What the collector reads: exactly the documented places, read-only, and no secret values."""
import pytest

from cyberguard.collectors import security_config_collector as c
from cyberguard.core.jobs import CancelToken, JobCancelled
from tests.fakes_config import FakeCommands, good_values, make_collector


def test_reads_only_the_documented_values():
    coll, reg, cmd = make_collector()
    coll.collect(CancelToken())
    singles = {(h, p, n) for h, p, n in reg.reads if n != "*"}
    assert singles == set(good_values())  # nothing more, nothing less
    assert cmd.calls == ["defender", "guest"]


def test_winlogon_only_the_autologon_flag_is_read_never_any_other_value():
    coll, reg, _ = make_collector()
    coll.collect(CancelToken())
    winlogon = [(h, p, n) for h, p, n in reg.reads if p == c._WINLOGON]
    assert winlogon == [("HKLM", c._WINLOGON, "AutoAdminLogon")]


def test_firewall_profiles_use_the_expected_keys():
    coll, reg, _ = make_collector()
    s = coll.collect(CancelToken())
    assert set(s.firewall) == {"Domain", "Private", "Public"}
    assert any(p.endswith("StandardProfile") for _h, p, _n in reg.reads) and any(p.endswith("PublicProfile") for _h, p, _n in reg.reads)


def test_windows_is_asked_about_smb1_only_when_the_registry_has_no_setting():
    values = good_values()
    del values[("HKLM", c._SMB_SERVER, "SMB1")]
    coll, _, cmd = make_collector(values=values)
    sample = coll.collect(CancelToken())
    assert cmd.calls == ["defender", "guest", "smb1"] and sample.smb1_query is not None
    coll2, _, cmd2 = make_collector()
    assert coll2.collect(CancelToken()).smb1_query is None and "smb1" not in cmd2.calls


def test_progress_messages_are_sent():
    coll, _, _ = make_collector()
    seen = []
    coll.collect(CancelToken(), seen.append)
    assert len(seen) >= 4 and all(isinstance(t, str) and t for t in seen)


def test_cancel_before_start_and_between_steps():
    coll, _, cmd = make_collector()
    token = CancelToken()
    token.cancel()
    with pytest.raises(JobCancelled):
        coll.collect(token)
    assert cmd.calls == []

    token2 = CancelToken()

    class CancellingCommands(FakeCommands):
        def run(self, key):
            token2.cancel()
            return super().run(key)

    coll2, _, cmd2 = make_collector(commands=CancellingCommands())
    with pytest.raises(JobCancelled):
        coll2.collect(token2)
    assert cmd2.calls == ["defender"]  # stopped before asking Windows about the Guest account
