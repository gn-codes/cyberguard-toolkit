import pytest

from cyberguard.analyzers.log_parser import MAX_LINE_CHARS, iter_entries, normalize_level, parse_plain, parse_time, to_naive_utc


@pytest.mark.parametrize("text,expected", [
    ("2026-03-10T09:00:05+08:00 x", "2026-03-10T01:00:05Z"),
    ("2026-03-10 09:00:05,336 INFO x", "2026-03-10T09:00:05"),
    ("2026-03-10T09:00:05.123Z x", "2026-03-10T09:00:05Z"),
    ("2026-03-10 09:00:05 -0500 x", "2026-03-10T14:00:05Z"),
    ("2026/03/10 09:00:05 x", "2026-03-10T09:00:05"),
    ('1.2.3.4 - - [10/Mar/2026:10:00:03 +0800] "GET / HTTP/1.1" 200 1', "2026-03-10T02:00:03Z"),
    ("2026-13-45 99:99:99 impossible", None),
    ("Mar 10 09:00:05 host sshd[1]: no year here", None),
    ("no time at all", None),
    ("", None),
])
def test_time_parsing_never_guesses(text, expected):
    assert parse_time(text) == expected


def test_to_naive_utc_for_comparisons():
    assert to_naive_utc("2026-03-10T01:00:05Z").hour == 1 and to_naive_utc(None) is None and to_naive_utc("garbage") is None


@pytest.mark.parametrize("word,level", [("ERROR", "Error"), ("warn", "Warning"), ("Information", "Info"), ("FATAL", "Critical"), ("verbose", "Debug"),
                                        ("Audit Failure", "Warning"), ("Audit Success", "Info"), ("banana", "Unknown"), ("", "Unknown")])
def test_level_names(word, level):
    assert normalize_level(word) == level


def test_plain_line_fields():
    e = parse_plain("2026-03-10 09:00:05,336 ERROR [db] Event ID: 4625 something failed", 7)
    assert (e.line_no, e.event_time, e.level, e.source, e.event_code) == (7, "2026-03-10T09:00:05", "Error", "db", "4625")
    e = parse_plain("2026-03-10T09:00:05Z host sshd[811]: Accepted password", 1)
    assert e.source == "sshd" and e.level == "Unknown" and e.event_code == ""


def test_common_log_lines_get_a_source_status_and_level():
    ok = parse_plain('192.0.2.1 - - [10/Mar/2026:10:00:03 +0800] "GET /a HTTP/1.1" 200 5', 1)
    bad = parse_plain('192.0.2.1 - - [10/Mar/2026:10:00:03 +0800] "GET /a HTTP/1.1" 404 5', 2)
    err = parse_plain('192.0.2.1 - - [10/Mar/2026:10:00:03 +0800] "POST /a HTTP/1.1" 503 5', 3)
    assert (ok.source, ok.level, ok.event_code) == ("web-access", "Info", "200") and bad.level == "Warning" and err.level == "Error"


def test_blank_lines_are_skipped_and_line_numbers_are_kept():
    notes = []
    entries = list(iter_entries("first\n\n   \nfourth\r\nfifth\rsixth", ".log", notes))
    assert [(e.line_no, e.text) for e in entries] == [(1, "first"), (4, "fourth"), (5, "fifth"), (6, "sixth")]


def test_very_long_lines_are_cut_and_reported():
    notes = []
    entries = list(iter_entries("a" * (MAX_LINE_CHARS * 3) + "\nshort\n", ".txt", notes))
    assert len(entries[0].text) == MAX_LINE_CHARS and entries[1].text == "short" and any("cut" in n for n in notes)


CSV = ('Level,Date and Time,Source,Event ID,Message\n'
       'Information,2026-03-10 11:00:01,Security,4624,"logon, ok"\n'
       'Audit Failure,2026-03-10 11:00:02,Security,4625,failed\n\n'
       'Error,not a time,Disk,7,"multi\nline"\n')


def test_csv_with_known_columns_is_read_by_column():
    notes = []
    e = list(iter_entries(CSV, ".csv", notes))
    assert len(e) == 3 and notes == []
    assert (e[0].level, e[0].source, e[0].event_code, e[0].event_time) == ("Info", "Security", "4624", "2026-03-10T11:00:01")
    assert e[1].level == "Warning" and e[1].event_code == "4625"
    assert e[2].event_time is None and e[2].level == "Error" and "multi line" in e[2].text.replace("\n", " ")


def test_csv_without_recognisable_columns_is_read_as_text_with_a_note():
    notes = []
    e = list(iter_entries("foo,bar,baz\n1,2,3\n", ".csv", notes))
    assert len(e) == 2 and any("no recognisable column" in n for n in notes) and e[0].text == "foo,bar,baz"


def test_damaged_csv_falls_back_to_plain_text_for_the_rest():
    notes = []
    huge = "x" * 40000
    e = list(iter_entries(f"Level,Time,Source\nInfo,2026-03-10 10:00:00,a\nError,2026-03-10 10:00:01,{huge}\nafter damage ERROR here\n", ".csv", notes))
    assert any("damaged" in n for n in notes)
    assert e[0].source == "a" and e[-1].text == "after damage ERROR here" and e[-1].level == "Error"


def test_malformed_content_never_raises():
    for blob in ["\x00\x01\x02", "}{][;;;'''\"\"\"", "%" * 5000, "\u202e\u0000weird", "a,b\n" + '"' * 100]:
        for ext in (".log", ".txt", ".csv"):
            list(iter_entries(blob, ext, []))
