"""Tests for Log Sentinel."""

import pytest

from src.main import parse_log_file, parse_auth_line, detect_brute_force, detect_sudo_abuse, filter_by_severity
from pathlib import Path

class TestParseLogFile:
    # TODO: Test parsing a valid auth.log line extracts timestamp, source_ip, and event_type
    # TODO: Test parsing an nginx combined log line extracts IP, method, path, and status code
    # TODO: Test that an empty file returns an empty list
    # TODO: Test that malformed lines are skipped without crashing
    # TODO: Test that syslog format extracts hostname and process name

    def test_empty_file_returns_empty_list(self, tmp_path):
        log_file = tmp_path / "auth.log"
        log_file.write_text("")
        events = parse_log_file(str(log_file),"auth")
        assert events == []

    def test_sample_auth_log_returns_19_events(self):
        log_file = Path(__file__).parent.parent / "src/auth.log"
        events = parse_log_file(str(log_file),"auth")
        assert len(events) == 19


class TestParseAuthLine:
    def test_sshd_failed_event(self):
        auth_line = "Dec  8 10:00:01 web01 sshd[1201]: Failed password for root from 203.0.113.45 port 51122 ssh2"
        event_dict = parse_auth_line(auth_line)

        assert event_dict["event_type"] == "ssh_failed"
        assert event_dict["source_ip"] == "203.0.113.45"
        assert event_dict["user"] == "root"
        assert event_dict['command'] == None

    def test_sshd_invalid_user(self):
        auth_line = "Dec  8 10:00:07 web01 sshd[1205]: Failed password for invalid user admin from 203.0.113.45 port 51141 ssh2"
        event_dict = parse_auth_line(auth_line)

        assert event_dict["user"] == "admin"



class TestDetectBruteForce:
    # TODO: Test that 5 failed logins from one IP in 30s triggers an alert
    # TODO: Test that 4 failed logins from one IP in 30s does NOT trigger (below threshold)
    # TODO: Test that 5 failed logins from one IP spread over 10 minutes does NOT trigger (outside window)
    # TODO: Test that two different IPs with 3 failures each do not trigger (per-IP counting)
    pass


class TestDetectSudoAbuse:
    # TODO: Test that a failed sudo attempt generates an alert
    # TODO: Test that sudo by an unexpected user generates an alert
    # TODO: Test that sudo by a user in the expected list does NOT generate an alert
    pass


class TestFilterBySeverity:
    # TODO: Test filtering with min_severity="high" excludes low and medium alerts
    # TODO: Test filtering with min_severity="low" includes all alerts
    # TODO: Test filtering an empty alert list returns an empty list
    pass
