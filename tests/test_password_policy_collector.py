import pytest

from cyberguard.collectors import password_policy_collector as pc
from cyberguard.collectors import windows_commands as wc
from cyberguard.core.jobs import CancelToken, JobCancelled
from tests.fakes_audit import NET_ACCOUNTS_DEFAULT, NET_ACCOUNTS_GERMAN, NET_ACCOUNTS_STRONG, FakeNetRunner


def test_default_windows_output_is_read_by_line_position():
    v = pc.parse_net_accounts(NET_ACCOUNTS_DEFAULT)
    assert (v.min_length, v.min_age_days, v.max_age_days, v.history_count, v.lockout_threshold, v.lockout_minutes) == (0, 0, 42, 0, 0, 10)
    assert v.complexity is None and v.mfa is None and v.blocklist is None  # never invented


def test_words_for_no_limit_mean_zero_in_any_language():
    strong = pc.parse_net_accounts(NET_ACCOUNTS_STRONG)
    assert (strong.max_age_days, strong.min_length, strong.history_count, strong.lockout_threshold, strong.lockout_minutes) == (0, 15, 24, 5, 30)
    german = pc.parse_net_accounts(NET_ACCOUNTS_GERMAN)
    assert (german.max_age_days, german.min_length, german.history_count, german.lockout_threshold) == (0, 12, 0, 0)


@pytest.mark.parametrize("text", [
    "", "   ", "The command completed successfully.", "garbage without colons\nmore garbage",
    "a: 1\nb: 2\nc: 3",  # too few lines
    NET_ACCOUNTS_DEFAULT.replace("Minimum password length:                              0", "Minimum password length:                              many"),
    NET_ACCOUNTS_DEFAULT.replace("Minimum password age (days):                          0", "Minimum password age (days):                          Never"),
    NET_ACCOUNTS_DEFAULT.replace("Maximum password age (days):                          42", "Maximum password age (days):                          5000"),
    NET_ACCOUNTS_DEFAULT.replace("Minimum password length:                              0", "Minimum password length:                              999"),
    NET_ACCOUNTS_DEFAULT.replace("Lockout threshold:                                    Never", "Lockout threshold:                                    "),
])
def test_output_that_does_not_look_right_is_not_guessed(text):
    assert pc.parse_net_accounts(text) is None


def test_extra_lines_and_windows_line_endings_are_fine():
    assert pc.parse_net_accounts("\r\n".join(NET_ACCOUNTS_STRONG.splitlines())).min_length == 15


def collect(runner):
    return pc.PasswordPolicyCollector(runner).collect(CancelToken())


def test_collect_ok_and_unavailable_states():
    r = collect(FakeNetRunner())
    assert r.state == "ok" and r.values.min_length == 0 and r.captured_at.endswith("Z")
    bad = collect(FakeNetRunner(text="nonsense: 1"))
    assert bad.state == "unavailable" and bad.values.known_count() == 0 and "nothing is assumed" in bad.message
    for state in (wc.UNAVAILABLE, wc.TIMEOUT, wc.DENIED):
        res = collect(FakeNetRunner(result=wc.CommandResult(state, None, "m")))
        assert res.state == state and res.values.known_count() == 0 and res.message == "m"


def test_collect_can_be_cancelled_before_asking_windows():
    runner = FakeNetRunner()
    token = CancelToken()
    token.cancel()
    with pytest.raises(JobCancelled):
        pc.PasswordPolicyCollector(runner).collect(token)
    assert runner.calls == 0


def test_known_count():
    assert pc.PolicyValues().known_count() == 0 and pc.PolicyValues(min_length=0, mfa=False).known_count() == 2
