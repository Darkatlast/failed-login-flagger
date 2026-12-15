from datetime import datetime, timedelta

import pytest

import failed_logins as fl

YEAR = 2026


def make_events(ip, count, step_seconds=10, kind="failed", user="root",
                start=datetime(2026, 12, 10, 10, 0, 0)):
    return [
        {"kind": kind, "time": start + timedelta(seconds=i * step_seconds), "user": user, "ip": ip}
        for i in range(count)
    ]


def test_parse_failed_password():
    line = "Dec 10 10:01:11 srv sshd[1001]: Failed password for root from 203.0.113.5 port 4022 ssh2"
    event = fl.parse_line(line, YEAR)
    assert event["kind"] == "failed"
    assert event["user"] == "root"
    assert event["ip"] == "203.0.113.5"
    assert event["time"] == datetime(2026, 12, 10, 10, 1, 11)


def test_parse_invalid_user_with_sshd_session_and_padded_day():
    line = "Dec  9 07:02:03 kali sshd-session[38735]: Failed password for invalid user admin from 198.51.100.7 port 5001 ssh2"
    event = fl.parse_line(line, YEAR)
    assert event["user"] == "admin"
    assert event["time"].day == 9


def test_parse_accepted():
    line = "Dec 10 10:01:41 srv sshd[1003]: Accepted publickey for kali from 192.168.1.10 port 4030 ssh2"
    assert fl.parse_line(line, YEAR)["kind"] == "accepted"


def test_parse_ignores_noise_and_bad_ips():
    assert fl.parse_line("Dec 10 12:06:00 srv CRON[99]: session opened", YEAR) is None
    assert fl.parse_line("", YEAR) is None
    bad = "Dec 10 10:01:11 srv sshd[1]: Failed password for root from 999.1.1.1 port 22 ssh2"
    assert fl.parse_line(bad, YEAR) is None


def test_max_in_window():
    t0 = datetime(2026, 12, 10, 10, 0, 0)
    times = [t0, t0 + timedelta(minutes=1), t0 + timedelta(minutes=30)]
    assert fl.max_in_window(times, timedelta(minutes=10)) == 2
    assert fl.max_in_window(times, timedelta(minutes=60)) == 3


def test_flags_ip_at_threshold():
    flagged = fl.analyse(make_events("203.0.113.5", 5), threshold=5, window_minutes=10)
    assert [item["ip"] for item in flagged] == ["203.0.113.5"]


def test_below_threshold_not_flagged():
    assert fl.analyse(make_events("203.0.113.5", 4), 5, 10) == []


def test_slow_attempts_outside_window_not_flagged():
    events = make_events("203.0.113.5", 5, step_seconds=3600)      # one per hour
    assert fl.analyse(events, 5, 10) == []


def test_ignore_list():
    assert fl.analyse(make_events("10.0.0.5", 10), 5, 10, ignore={"10.0.0.5"}) == []


def test_success_after_failures_is_marked():
    events = make_events("203.0.113.5", 5)
    events += make_events("203.0.113.5", 1, kind="accepted", start=datetime(2026, 12, 10, 10, 5, 0))
    assert fl.analyse(events, 5, 10)[0]["login_succeeded_after_failures"] is True


def test_cli_exit_codes(tmp_path, capsys):
    log = tmp_path / "auth.log"
    log.write_text("".join(
        f"Dec 10 10:00:{i:02d} srv sshd[1]: Failed password for root from 203.0.113.5 port {4000 + i} ssh2\n"
        for i in range(5)
    ))
    assert fl.main([str(log)]) == 3
    assert "203.0.113.5" in capsys.readouterr().out
    assert fl.main([str(log), "--threshold", "6"]) == 0


def test_cli_missing_file():
    with pytest.raises(SystemExit) as exc:
        fl.main(["does-not-exist.log"])
    assert exc.value.code != 0
