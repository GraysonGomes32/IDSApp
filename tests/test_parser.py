from datetime import datetime

import pytest

import ids
from conftest import HEADER


def test_parses_valid_rows(write_csv):
    path = write_csv(
        HEADER + "\n"
        "2026-01-01 12:00:00,10.0.0.1,10.0.0.5,22,tcp,login_failure,alice,\n"
        "2026-01-01T12:00:05Z,10.0.0.2,10.0.0.5,443,TCP,connection,,1200\n"
    )
    result = ids.parse_log_file(path)
    assert result.valid_rows == 2
    assert result.error_count == 0
    first, second = result.events
    assert first.timestamp == datetime(2026, 1, 1, 12, 0, 0)
    assert first.username == "alice"
    assert first.protocol == "TCP"
    assert second.bytes == 1200
    assert second.username is None


@pytest.mark.parametrize(
    "value, expected",
    [
        ("2026-03-04 05:06:07", datetime(2026, 3, 4, 5, 6, 7)),
        ("2026-03-04T05:06:07", datetime(2026, 3, 4, 5, 6, 7)),
        ("2026-03-04T05:06:07.250", datetime(2026, 3, 4, 5, 6, 7, 250000)),
        ("2026-03-04T05:06:07+02:00", datetime(2026, 3, 4, 3, 6, 7)),
        ("2026/03/04 05:06:07", datetime(2026, 3, 4, 5, 6, 7)),
        ("03/04/2026 05:06:07", datetime(2026, 3, 4, 5, 6, 7)),
        ("1767268800", datetime(2026, 1, 1, 12, 0, 0)),
    ],
)
def test_timestamp_formats(value, expected):
    assert ids.parse_timestamp(value) == expected


@pytest.mark.parametrize("value", ["", "yesterday", "2026-13-01 00:00:00", "2026-01-01 25:00:00"])
def test_bad_timestamps(value):
    with pytest.raises(ValueError):
        ids.parse_timestamp(value)


@pytest.mark.parametrize(
    "row, message",
    [
        ("nope,10.0.0.1,10.0.0.5,22,TCP,connection,,", "timestamp 'nope'"),
        ("2026-01-01 12:00:00,300.1.1.1,10.0.0.5,22,TCP,connection,,", "src_ip '300.1.1.1'"),
        ("2026-01-01 12:00:00,10.0.0.1,,22,TCP,connection,,", "dst_ip is empty"),
        ("2026-01-01 12:00:00,10.0.0.1,10.0.0.5,65536,TCP,connection,,", "outside the valid range"),
        ("2026-01-01 12:00:00,10.0.0.1,10.0.0.5,-1,TCP,connection,,", "outside the valid range"),
        ("2026-01-01 12:00:00,10.0.0.1,10.0.0.5,http,TCP,connection,,", "not a whole number"),
        ("2026-01-01 12:00:00,10.0.0.1,10.0.0.5,22,TCP,hack,,", "event_type 'hack' is not supported"),
        ("2026-01-01 12:00:00,10.0.0.1,10.0.0.5,22,TCP,connection,,lots", "bytes 'lots'"),
        ("2026-01-01 12:00:00,10.0.0.1,10.0.0.5", "expected 8 fields but found 3"),
    ],
)
def test_invalid_rows_are_reported_with_line_numbers(write_csv, row, message):
    good = "2026-01-01 12:00:01,10.0.0.9,10.0.0.5,22,TCP,connection,,"
    path = write_csv(f"{HEADER}\n{good}\n{row}\n")
    result = ids.parse_log_file(path)
    assert result.valid_rows == 1
    assert result.error_count == 1
    issue = result.errors[0]
    assert issue.line_number == 3
    assert message in issue.message


def test_ipv6_and_aliases(write_csv):
    path = write_csv(
        "Time,Source IP,Destination IP,Port,Proto,Action\n"
        "2026-01-01 12:00:00,2001:db8::1,2001:db8::2,443,udp,DENY\n"
        "2026-01-01 12:00:01,10.0.0.1,10.0.0.2,22,TCP,failed_login\n"
    )
    result = ids.parse_log_file(path)
    assert [e.event_type for e in result.events] == ["connection_denied", "login_failure"]
    assert result.events[0].src_ip == "2001:db8::1"
    assert result.events[0].protocol == "UDP"


def test_unknown_protocol_becomes_other(write_csv):
    path = write_csv(HEADER + "\n2026-01-01 12:00:00,10.0.0.1,10.0.0.5,22,SCTP,connection,,\n")
    assert ids.parse_log_file(path).events[0].protocol == "OTHER"


def test_blank_and_comment_lines_are_ignored(write_csv):
    path = write_csv(
        HEADER + "\n\n# exported from firewall\n2026-01-01 12:00:00,10.0.0.1,10.0.0.5,22,TCP,connection,,\n,,,,,,,\n"
    )
    result = ids.parse_log_file(path)
    assert result.total_rows == 1
    assert result.error_count == 0


def test_events_are_sorted_by_time(write_csv):
    path = write_csv(
        HEADER + "\n"
        "2026-01-01 12:00:10,10.0.0.1,10.0.0.5,22,TCP,connection,,\n"
        "2026-01-01 12:00:00,10.0.0.2,10.0.0.5,22,TCP,connection,,\n"
    )
    events = ids.parse_log_file(path).events
    assert [e.src_ip for e in events] == ["10.0.0.2", "10.0.0.1"]


# ---- whole-file problems -------------------------------------------------- #


def test_missing_file():
    with pytest.raises(ids.LogFileError, match="File not found"):
        ids.parse_log_file("/definitely/not/here.csv")


def test_wrong_extension(write_csv):
    path = write_csv(HEADER + "\n", name="report.pdf")
    with pytest.raises(ids.LogFileError, match="does not look like a CSV"):
        ids.parse_log_file(path)


def test_directory(tmp_path):
    with pytest.raises(ids.LogFileError, match="folder"):
        ids.parse_log_file(tmp_path)


def test_empty_file(write_csv):
    with pytest.raises(ids.LogFileError, match="empty"):
        ids.parse_log_file(write_csv(""))


def test_binary_file(tmp_path):
    path = tmp_path / "image.csv"
    path.write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00")
    with pytest.raises(ids.LogFileError, match="binary"):
        ids.parse_log_file(path)


def test_missing_columns_lists_what_is_needed(write_csv):
    path = write_csv("when,who,what\n1,2,3\n")
    with pytest.raises(ids.LogFileError) as info:
        ids.parse_log_file(path)
    message = str(info.value)
    assert "src_ip" in message and "dst_port" in message
    assert "Columns found: when, who, what" in message


def test_header_only(write_csv):
    with pytest.raises(ids.LogFileError, match="no log entries"):
        ids.parse_log_file(write_csv(HEADER + "\n"))


def test_all_rows_invalid(write_csv):
    path = write_csv(HEADER + "\nbad,bad,bad,bad,bad,bad,,\n")
    with pytest.raises(ids.LogFileError, match="None of the 1 row"):
        ids.parse_log_file(path)


def test_latin1_file_is_readable(tmp_path):
    path = tmp_path / "latin.csv"
    path.write_bytes(
        (HEADER + "\n2026-01-01 12:00:00,10.0.0.1,10.0.0.5,22,TCP,login_failure,Jos\xe9,\n").encode("latin-1")
    )
    assert ids.parse_log_file(path).events[0].username == "Jos\xe9"


def test_error_list_is_capped(write_csv):
    bad = "\n".join("x,x,x,x,x,x,," for _ in range(ids.MAX_ERRORS_KEPT + 50))
    path = write_csv(HEADER + "\n2026-01-01 12:00:00,10.0.0.1,10.0.0.5,22,TCP,connection,,\n" + bad + "\n")
    result = ids.parse_log_file(path)
    assert len(result.errors) == ids.MAX_ERRORS_KEPT
    assert result.error_count == ids.MAX_ERRORS_KEPT + 50


def test_sample_invalid_file(sample):
    result = ids.parse_log_file(sample("sample_invalid_rows.csv"))
    assert result.valid_rows == 3
    assert result.error_count == 7
