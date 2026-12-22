"""Log Sentinel — Log analysis and alerting for security operations.

Suggested modules to build:
- parsers: Format-specific log parsers (auth, syslog, nginx)
- detectors: Pattern detection engines (brute_force, sudo_abuse, anomaly)
- threshold: Sliding window threshold engine (count events in time window)
- alerts: Alert model and JSON output formatter
- filters: Severity filtering and alert deduplication
"""

from pathlib import Path
from datetime import datetime
import argparse
import sys
import json

NGINX_SENSITIVE_PATHS = {"login", "signin", "auth"}


def parse_args():
    parser = argparse.ArgumentParser(
        description="Parse security logs and detect suspicious patterns."
    )
    parser.add_argument(
        "--file",
        required=True,
        help="Path to log file to analyse",
    )
    parser.add_argument(
        "--format",
        choices=["auth", "syslog", "nginx"],
        required=True,
        help="Log format to parse",
    )
    parser.add_argument(
        "--severity",
        choices=["low", "medium", "high", "critical"],
        default="low",
        help="Minimum severity level to report (default: low)",
    )
    return parser.parse_args()

def parse_auth_line(auth_line:str) -> list[dict]:

    event_dict = {
        "timestamp": None,    # datetime: cuándo pasó
        "event_type": None,   # str: "ssh_failed", "sudo_command", "sudo_failed", "ssh_success"
        "source_ip": None,    # str o None: IP de origen (solo eventos SSH)
        "user": None,         # str: usuario involucrado
        "command": None,      # str o None: comando ejecutado (solo sudo_command)
        "message": None,      # str: línea original completa
    }

    event_dict["message"] = auth_line
    auth_line_list = auth_line.split()
    
    #Filter 1: check if line is not empty
    if len(auth_line_list) < 5:
        return None
    
    #Filter 2: get timestamp and check.
    year = datetime.now().year
    authlog_timestamp = " ".join(auth_line_list[0:3])
    authlog_timestamp = f"{year} {authlog_timestamp}"

    try:    
        event_dict["timestamp"] = datetime.strptime(authlog_timestamp, "%Y %b %d %H:%M:%S")
    except ValueError:
        return None
    
    #Filter 3: check process, and evaluate if it is "sudo", "sshd", discard otherwise.
    process = auth_line_list[4].removesuffix(':').split('[')[0]

    if process not in ("sshd", "sudo"):
        return None

    msg = " ".join(auth_line_list[5:])

    #Filter 4: check message pattern
    if process == "sshd":
        if msg.startswith("Failed password for"):
            event_dict["event_type"] = "ssh_failed"
        elif msg.startswith("Accepted"):
            event_dict["event_type"] = "ssh_success"
        else:
            return None
        from_pos = auth_line_list.index("from")
        event_dict["source_ip"] = auth_line_list[from_pos+1]
        event_dict["user"] = auth_line_list[from_pos-1]
    else:
        if "incorrect password attempts" in msg:
            event_dict["event_type"] = "sudo_failed"
            event_dict["user"] = auth_line_list[5]
            event_dict["command"] = msg.split("COMMAND=")[-1]
        elif "authentication failure" in msg:
            event_dict["event_type"] = "sudo_failed"
            event_dict["user"] = auth_line_list[-1].split("user=")[-1]
        elif "COMMAND=" in msg:
            event_dict["event_type"] = "sudo_command"
            event_dict["user"] = auth_line_list[5]
            event_dict["command"] = msg.split("COMMAND=")[-1]
        else:
            return None
    return event_dict

def parse_nginx_line(nginx_line:str) -> list[dict]:

    event_dict = {
        "timestamp": None,    
        "event_type": None,   
        "source_ip": None,    
        "user": None,         
        "command": None,      
        "message": None,      
    }

    event_dict["message"] = nginx_line
    nginx_line_list = nginx_line.split('"')

    if len(nginx_line_list) < 3:
        return None
    
    http_request = nginx_line_list[1]
    http_request_parts = http_request.split()

    if len(http_request_parts) != 3:
        return None

    if http_request_parts[0] != "POST":
        return None
    
    nginx_log_header = nginx_line_list[0].split()
    event_dict["source_ip"] = nginx_log_header[0]

    nginx_log_timestamp = nginx_log_header[3].removeprefix("[")

    try:    
        event_dict["timestamp"] = datetime.strptime(nginx_log_timestamp, "%d/%b/%Y:%H:%M:%S")
        
    except ValueError:
        return None

    http_request_path = http_request_parts[1].lower()

    http_request_status = nginx_line_list[2].split()[0]

    is_sensitive = False

    for word in NGINX_SENSITIVE_PATHS:
        if word in http_request_path:
            is_sensitive = True
            break 

    if not is_sensitive:
        return None
    
    if http_request_status in ("401", "403"):
        event_dict["event_type"] = "http_login_failed"
        return event_dict
    elif http_request_status == "302" or http_request_status == "200":
        event_dict["event_type"] = "http_login_success"
        return event_dict

    return None


def parse_log_file(filepath: str, log_format: str) -> list[dict]:
    """Parse a log file into structured event dicts.

    Each event dict should contain at minimum:
    - timestamp (datetime)
    - source_ip (str, if applicable)
    - message (str)
    - event_type (str)
    """

    event_dict_list = []

    # TODO: Implement format-specific parsers
    # - auth format: parse /var/log/auth.log lines (sshd, sudo, etc.)
    # - syslog format: parse standard syslog lines (timestamp, host, process, message)
    # - nginx format: parse combined access log (ip, timestamp, method, path, status, ua)

    log_parsers = {
        "auth": parse_auth_line,
        "nginx": parse_nginx_line
    }

    if log_format not in ("auth", "nginx"):
        raise NotImplementedError(f"Parser for '{log_format}' format not implemented")

    parser = log_parsers[log_format]
    with open(filepath, encoding="utf8") as file:
        lines = file.readlines()
        for line in lines:
            line = line.rstrip()
            event_dict = parser(line)
            if event_dict is not None: 
                event_dict_list.append(event_dict)
        
    return event_dict_list


def detect_brute_force(events: list[dict], threshold: int = 5, window_seconds: int = 60) -> list[dict]:
    """Detect brute-force login attempts.

    Look for N or more failed authentication events from the same source IP
    within a sliding time window of T seconds.
    """

    alert_dict_list = []

    events_by_ip = {}

    for event in events:
        if event["event_type"] in ("ssh_failed", "http_login_failed"):
            if event["source_ip"] not in events_by_ip:
                events_by_ip[event["source_ip"]] = []
            events_by_ip[event["source_ip"]].append(event["timestamp"]) 

    for ip, timestamps in events_by_ip.items():
        i = 0
        while i < len(timestamps):
            count = 0
            j = i

            #Walkthrough the windw_seconds window
            while j < len(timestamps):
                delta = (timestamps[j] - timestamps[i]).total_seconds()

                if delta <= window_seconds:
                    count+=1
                    j+=1
                else:
                    #At this point, we got outside the window
                    break
            
            if(count >= threshold):
                alert_dict = {}
                alert_dict["source_ip"] = ip
                alert_dict["event_count"] = count
                alert_dict["window_start"] = timestamps[i]
                alert_dict["window_end"] = timestamps[j-1]
                if count >= (2*threshold):
                    alert_dict["severity"] = "critical"
                else:
                    alert_dict["severity"] = "high"
                alert_dict_list.append(alert_dict)
                i = j
            else:
                i+=1

    return alert_dict_list


def detect_sudo_abuse(events: list[dict], expected_users: set[str] = {"arturo", "deploy"}) -> list[dict]:
    """Detect suspicious sudo usage.

    Flag sudo commands from users not in an expected-sudoers list,
    or sudo failures (authentication failure).
    """
    # TODO: Filter events for sudo-related messages
    alert_dict = {
        "user": None,
        "command": None,
        "timestamp": None,
        "severity": None
    }

    alert_dict_list = []

    for event in events:
        # TODO: Check for sudo usage by unexpected users
        alert_dict = {}
        if event["event_type"] == "sudo_command":
            if event["user"] not in expected_users:
                alert_dict["user"] = event["user"]
                alert_dict["command"] = event["command"]
                alert_dict["timestamp"] = event["timestamp"]
                alert_dict["severity"] = "high" 
                alert_dict_list.append(alert_dict)                

        # TODO: Check for failed sudo attempts
        elif event["event_type"] == "sudo_failed":
            alert_dict["user"] = event["user"]
            alert_dict["command"] = event["command"]
            alert_dict["timestamp"] = event["timestamp"]
            alert_dict["severity"] = "medium" #define severity and conditions later
            alert_dict_list.append(alert_dict)

    # TODO: Return alert dicts with: user, command, timestamp, severity
    return alert_dict_list

def filter_by_severity(alerts: list[dict], min_severity: str) -> list[dict]:
    """Filter alerts to only include those at or above min_severity."""
    severity_order = {"low": 0, "medium": 1, "high": 2, "critical": 3}
    filtered_alerts = []

    min_severity_value = severity_order[min_severity]

    for alert in alerts:
        if severity_order[alert["severity"]] >= min_severity_value:
            filtered_alerts.append(alert)

    return filtered_alerts




def format_alerts_json(alerts: list[dict]) -> str:
    """Format alerts as JSON output."""
    # TODO: Serialize alerts to JSON with proper datetime handling

    return json.dumps(alerts,indent=2,default=str)


def main():
    
    args = parse_args()

    # TODO: Validate that the log file exists and is readable
    if not Path(args.file).is_file():
        print(f"Error: file {args.file} does not exist", file=sys.stderr)
        sys.exit(1)
    # TODO: Parse the log file using the appropriate format parser
    try:
        events_list = parse_log_file(args.file, args.format)
    except NotImplementedError as e:
        print(e)
        sys.exit(1)

    # TODO: Run all detectors (brute_force, sudo_abuse) against parsed events
    brute_force_alerts_list = detect_brute_force(events_list)
    sudo_abuse_alerts_list = detect_sudo_abuse(events_list)

    # TODO: Filter alerts by minimum severity
    filtered_alert_list = filter_by_severity(brute_force_alerts_list+sudo_abuse_alerts_list,args.severity)

    # TODO: Output alerts as JSON to stdout
    print(format_alerts_json(filtered_alert_list))


if __name__ == "__main__":
    main()
