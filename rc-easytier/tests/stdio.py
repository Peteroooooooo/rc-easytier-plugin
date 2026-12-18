"""Black-box test for the released Windows binary. No public peer or room."""
import json
import socket
import subprocess
import sys

proc = subprocess.Popen([sys.argv[1], "--stdio"], stdin=subprocess.PIPE,
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
name = lambda n: "rc-" + f"{n:064x}"
config = dict(room_name="local-smoke", room_secret="private-test-sentinel",
              hostname=name(0), peers=[], host_udp_port=None, allow_relay=False)
def request(id, cmd, **kw):
    print(json.dumps(dict(id=id, cmd=cmd, **kw)), file=proc.stdin, flush=True)
    reply = json.loads(proc.stdout.readline())
    assert reply["id"] == id and reply["ok"], reply
    assert config["room_secret"] not in json.dumps(reply)
    return reply

try:
    request(1, "start", config=config)
    port = request(2, "ensure_forward", target_hostname=name(1))["port"]
    assert port == request(3, "ensure_forward", target_hostname=name(1))["port"]
    assert request(4, "status")["status"]["running"] is True
    request(5, "stop")
    assert request(6, "status")["status"]["running"] is False
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", port))
    request(7, "start", config=config)
    port = request(8, "ensure_forward", target_hostname=name(2))["port"]
    proc.stdin.close()
    assert proc.wait(timeout=20) == 0
    assert not proc.stdout.read()
    assert config["room_secret"] not in proc.stderr.read()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", port))
finally:
    if proc.poll() is None:
        proc.kill()
        proc.wait()
print("stdio: start/status/ensure_forward/stop/restart/EOF passed")
