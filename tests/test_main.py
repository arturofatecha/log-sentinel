"""Tests for Log Sentinel."""

import pytest

from src.main import parse_log_file, parse_auth_line, detect_brute_force, detect_sudo_abuse, filter_by_severity, parse_nginx_line
from pathlib import Path
from datetime import datetime, timedelta

BASE_TIME = datetime(2026, 12, 15, 14, 0, 0)

def make_failed_event(ip, sec):
    
    return {
        "event_type": "ssh_failed",
        "source_ip": ip,
        "timestamp": BASE_TIME + timedelta(seconds=sec)
    }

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

    def test_sudo_command(self):
        auth_line = "Dec  8 10:20:33 web01 sudo:   intern : TTY=pts/1 ; PWD=/home/intern ; USER=root ; COMMAND=/bin/cat /etc/shadow"
        event_dict = parse_auth_line(auth_line)

        assert event_dict["event_type"] == "sudo_command"
        assert event_dict["user"] == "intern"
        assert event_dict["command"] == "/bin/cat /etc/shadow"

    def test_sudo_failed(self):
        auth_line = "Dec  8 10:21:05 web01 sudo: pam_unix(sudo:auth): authentication failure; logname=intern uid=1002 euid=0 tty=/dev/pts/1 ruser=intern rhost=  user=intern"
        event_dict = parse_auth_line(auth_line)

        assert event_dict["event_type"] == "sudo_failed"
        assert event_dict["user"] == "intern"
        assert event_dict["command"] == None

    def test_broken_line(self):
        auth_line = "esto es una linea rota"
        event_dict = parse_auth_line(auth_line)

        assert event_dict == None

class TestParseNginxLine:

    def test_nginx_login_failed(self):
        nginx_line = '192.0.2.99 - - [08/Dec/2026:10:06:00 -0300] "POST /login HTTP/1.1" 401 89 "https://web01.example.com/login" "Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/133.0"'

        event_dict = parse_nginx_line(nginx_line)

        assert event_dict["source_ip"] == "192.0.2.99"
        assert event_dict["event_type"] == "http_login_failed"

    def test_nginx_login_success(self):
        nginx_line = '192.0.2.99 - - [08/Dec/2026:10:06:14 -0300] "POST /login HTTP/1.1" 302 0 "https://web01.example.com/login" "Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/133.0"'

        event_dict = parse_nginx_line(nginx_line)

        assert event_dict["source_ip"] == "192.0.2.99"
        assert event_dict["event_type"] == "http_login_success"

    def test_nginx_login_failed_word_pattern(self):
        nginx_line = '203.0.113.66 - - [08/Dec/2026:10:20:01 -0300] "POST /wp-login.php HTTP/1.1" 403 210 "-" "Mozilla/5.0 (compatible; WPScan)"'

        event_dict = parse_nginx_line(nginx_line)

        assert event_dict["source_ip"] == "203.0.113.66"
        assert event_dict["event_type"] == "http_login_failed"

    def test_nginx_api_request(self):
        nginx_line = '10.0.0.16 - - [08/Dec/2026:10:13:05 -0300] "POST /api/v1/orders HTTP/1.1" 401 52 "-" "billing-service/2.4"'

        event_dict = parse_nginx_line(nginx_line)

        assert event_dict == None

    def test_nginx_not_post(self):
        nginx_line = '203.0.113.45 - - [08/Dec/2026:10:05:11 -0300] "GET /wp-login.php HTTP/1.1" 404 153 "-" "python-requests/2.31.0"'

        event_dict = parse_nginx_line(nginx_line)

        assert event_dict == None

    def test_nginx_broken(self):
        nginx_line = '203.0.113.200 - - [08/Dec/2026:10:25:41 -0300] "\x16\x03\x01\x00\xa0\x01\x00\x00" 400 157 "-" "-"'

        event_dict = parse_nginx_line(nginx_line)

        assert event_dict == None

    def test_sample_nginx_log_returns_14_events(self):
        log_file = Path(__file__).parent.parent / "src/nginx.log"
        events = parse_log_file(str(log_file), "nginx")

        assert len(events) == 14




class TestDetectBruteForce:

    # TODO: Test that 5 failed logins from one IP in 30s triggers an alert
    def test_five_failed_logins(self):
        events = [make_failed_event("203.0.113.10", s) for s in [0, 7, 14, 21, 28]]

        alerts = detect_brute_force(events)

        if len(alerts) >=1:
            alert = alerts[0]

        assert len(alerts) == 1
        assert alert["source_ip"] == "203.0.113.10"
        assert alert["severity"] == "high"
        assert alert["event_count"] == 5

    # TODO: Test that 4 failed logins from one IP in 30s does NOT trigger (below threshold)
    def test_four_failed_logins(self):
        events = [make_failed_event("203.0.113.10", s) for s in [0, 7, 14, 21]]
        alerts = detect_brute_force(events)
        assert len(alerts) == 0

    # TODO: Test that 5 failed logins from one IP spread over 10 minutes does NOT trigger (outside window)
    def test_outside_window(self):
        events = [make_failed_event("203.0.113.10", s) for s in [0, 150, 300, 450, 600]]
        alerts = detect_brute_force(events)
        assert len(alerts) == 0

    # TODO: Test that two different IPs with 3 failures each do not trigger (per-IP counting)
    def test_two_ips_three_failures_each_not_trigger(self):
        events= [make_failed_event("10.10.0.1", s) for s in [0, 7, 14]] + [make_failed_event("10.10.0.2", s) for s in [1, 8, 15]]

        alerts = detect_brute_force(events)
        assert len(alerts) == 0

    def test_burst_across_minute_boundary_is_one_attack(self):
        # 5 failures at 10:04:58 and 5 at 10:05:02 (BASE_TIME = 10:00:00)
        events = (
            [make_failed_event("203.0.113.10", 298) for _ in range(5)]
            + [make_failed_event("203.0.113.10", 302) for _ in range(5)]
        )
        alerts = detect_brute_force(events)

        assert len(alerts) == 1
        alert = alerts[0]
        assert alert["event_count"] == 10
        assert alert["severity"] == "critical"


class TestFilterBySeverity:
    # TODO: Test filtering with min_severity="high" excludes low and medium alerts
    def test_filter_high(self):
        alerts = [
            {"severity": "low"},
            {"severity": "medium"},
            {"severity": "high"},
            {"severity": "critical"},
        ]
        filtered = filter_by_severity(alerts, "high")
        assert len(filtered) == 2

    # TODO: Test filtering with min_severity="low" includes all alerts
    def test_filter_low(self):
        alerts = [
            {"severity": "low"},
            {"severity": "medium"},
            {"severity": "high"},
            {"severity": "critical"},
        ]
        filtered = filter_by_severity(alerts, "low")
        assert len(filtered) == 4

    def test_filter_emptylist(self):
        alert_list = filter_by_severity([],"high")
        assert len(alert_list) == 0
