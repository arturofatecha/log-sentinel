from datetime import datetime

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
            print(msg)  # ssh_failed logic goes here
        elif msg.startswith("Accepted"):
            print(msg)  # ssh_success logic goes here
        else:
            return None
    else:
        if "incorrect password attempts" in msg:
            print(msg)  # sudo_failed (B) logic goes here
        elif "authentication failure" in msg:
            print(msg)  # sudo_failed (A) logic goes here
        elif "COMMAND=" in msg:
            print(msg)  # sudo_command logic goes here
        else:
            return None
    return event_dict

def parse_log_file(filepath: str, log_format: str) -> list[dict]:
    """Parse a log file into structured event dicts.

    Each event dict should contain at minimum:
    - timestamp (datetime)
    - source_ip (str, if applicable)
    - message (str)
    - event_type (str)
    """
    # TODO: Implement format-specific parsers
    # - auth format: parse /var/log/auth.log lines (sshd, sudo, etc.)
    # - syslog format: parse standard syslog lines (timestamp, host, process, message)
    # - nginx format: parse combined access log (ip, timestamp, method, path, status, ua)


def main() -> None:

    with open("auth.log", encoding="utf-8") as file:
        lines = file.readlines()

    none_count = 0
    for line in lines:
        if(parse_auth_line(line) == None):
            none_count +=1

    print(none_count)



if __name__ == "__main__":
    main()