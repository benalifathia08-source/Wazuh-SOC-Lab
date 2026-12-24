#!/usr/bin/env python3
"""Replay log lines through wazuh-logtest and compare the rules that fire with tests/sequences.json.

    sudo python3 tests/run_sequences.py [--fast]       on the Wazuh server; --fast skips the slow attacks (3 minutes)

Uses the real rule engine in a separate test session: no alert is stored and no response runs.
"""
import json
import socket
import struct
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

SOCKET = "/var/ossec/queue/sockets/logtest"
ATTACKER, OTHER = "203.0.113.77", "203.0.113.78"   # reserved for documentation
LINES = {
    "bad": f"sshd[4000]: Failed password for alice from {ATTACKER} port 50000 ssh2",
    "unknown": f"sshd[4000]: Failed password for invalid user test from {ATTACKER} port 50000 ssh2",
    "ok": f"sshd[4000]: Accepted password for alice from {ATTACKER} port 50000 ssh2",
    "ok_other": f"sshd[4000]: Accepted password for alice from {OTHER} port 50000 ssh2",
    "usermod_sudo": "usermod[812]: add 'bob' to group 'sudo'",
    "usermod_docker": "usermod[812]: add 'bob' to group 'docker'",
    "usermod_video": "usermod[812]: add 'bob' to group 'video'",
    "gpasswd_docker": "gpasswd[812]: user bob added by root to group docker",
    "gpasswd_sudo": "gpasswd[812]: user bob added by root to group sudo",
}


def call(command, parameters):
    body = json.dumps({"version": 1, "origin": {"name": "tests", "module": "tests"}, "command": command, "parameters": parameters}).encode()
    with socket.socket(socket.AF_UNIX) as s:
        s.connect(SOCKET)
        s.sendall(struct.pack("<I", len(body)) + body)
        size = struct.unpack("<I", s.recv(4, socket.MSG_WAITALL))[0]
        return json.loads(s.recv(size, socket.MSG_WAITALL))["data"]


def replay(test):
    token, fired = None, []
    for kind, count in test["events"]:
        for _ in range(count):
            if fired and test.get("pause"):
                time.sleep(test["pause"])
            event = {"event": time.strftime("%b %d %H:%M:%S ") + "server " + LINES[kind], "log_format": "syslog", "location": "/var/log/auth.log"}
            data = call("log_processing", event | ({"token": token} if token else {}))
            token = data["token"]
            fired.append(data["output"].get("rule", {}).get("id"))
    call("remove_session", {"token": token})
    ok = all(fired[int(n) - 1] == rule for n, rule in test.get("at", {}).items())
    ok &= "last" not in test or fired[-1] == test["last"]
    ok &= not set(test.get("never", [])) & set(fired)
    return ok, fired


def main():
    tests = json.loads((Path(__file__).parent / "sequences.json").read_text())
    if "--fast" in sys.argv:
        tests = [t for t in tests if not t.get("pause")]
    with ThreadPoolExecutor(4) as pool:
        results = list(pool.map(replay, tests))
    for test, (ok, fired) in zip(tests, results):
        print("PASS" if ok else "FAIL", test["name"], "\n     ", " ".join(str(f) for f in fired))
    print(f"\n{sum(ok for ok, _ in results)}/{len(results)} passed")
    return 0 if all(ok for ok, _ in results) else 1


if __name__ == "__main__":
    sys.exit(main())
