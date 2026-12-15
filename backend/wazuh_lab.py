"""WSL-only lifecycle for an explicitly approved, isolated Docker Desktop lab."""
import argparse
import json
import os
import re
import secrets
import shutil
import subprocess
import time
from pathlib import Path

from app import store, wazuh

VERSION = "4.14.11"
PROJECT = "traceguard15"
ROOT = Path.home() / ".local/share/traceguard15"
NODE = ROOT / "single-node"
CONFIG = NODE / "config"
PLAN = ROOT / "private.json"
LAB = store.DATA.parent / "lab/wazuh"
DOCKER = ["docker", "--host", "unix:///var/run/docker.sock"]
STACK = [*DOCKER, "compose", "-p", PROJECT, "-f", str(PLAN)]
MANAGER = "wazuh.manager"
INDEXER = "wazuh.indexer"
DASHBOARD = "wazuh.dashboard"


def command(args, *, body=None, seconds=30):
    # Neither command output nor generated configuration goes to the terminal.
    result = subprocess.run(args, input=body, capture_output=True, timeout=seconds, check=True)
    return result.stdout


def bcrypt(password):
    # Ubuntu 24.04 system Python and libcrypt. Supply the secret on stdin only.
    script = ("import crypt,sys;print(crypt.crypt(sys.stdin.read(),"
              "crypt.mksalt(crypt.METHOD_BLOWFISH, rounds=4096)))")
    value = command(["/usr/bin/python3", "-c", script], body=password.encode()).decode().strip()
    if not re.fullmatch(r"\$2[aby]\$12\$[./a-zA-Z0-9]{53}", value):
        raise ValueError("bcrypt unavailable")
    return value


def restrict(plan, admin, dashboard, api):
    services = plan["services"]
    if set(services) != {MANAGER, INDEXER, DASHBOARD}:
        raise ValueError("Unexpected topology")
    for name, svc in services.items():
        if svc["image"] != "wazuh/" + name.replace(".", "-") + ":" + VERSION:
            raise ValueError("Unexpected image")
        svc.pop("ports", None)
        svc["restart"] = "no"
        svc["networks"] = {"default": None}
        if name in (MANAGER, DASHBOARD):
            svc["environment"].update(INDEXER_PASSWORD=admin, API_PASSWORD=api)
    services[DASHBOARD]["environment"]["DASHBOARD_PASSWORD"] = dashboard
    services[DASHBOARD]["ports"] = ["127.0.0.1:8443:5601"]
    services[MANAGER]["hostname"] = wazuh.LAB
    services[MANAGER]["volumes"].append({
        "type": "bind", "source": str(ROOT / "traceguard.xml"),
        "target": "/wazuh-config-mount/etc/rules/traceguard.xml", "read_only": True,
    })
    plan["networks"] = {"default": {"internal": True}}
    return plan


def prepare():
    ROOT.mkdir(mode=0o700, parents=True, exist_ok=False)
    print("Preparing pinned upstream files and private configuration", flush=True)
    command(["git", "clone", "--depth", "1", "--branch", "v"+VERSION,
             "https://github.com/wazuh/wazuh-docker.git", str(ROOT / "upstream")], seconds=180)
    shutil.copytree(ROOT / "upstream/single-node", NODE)
    admin, dashboard, api = ["Aa1!" + secrets.token_hex(20) for _ in range(3)]
    users = CONFIG / "wazuh_indexer/internal_users.yml"
    users.write_text("_meta:\n  type: internalusers\n  config_version: 2\n"
                     f'admin:\n  hash: "{bcrypt(admin)}"\n  reserved: true\n  backend_roles: ["admin"]\n'
                     f'kibanaserver:\n  hash: "{bcrypt(dashboard)}"\n  reserved: true\n')
    users.chmod(0o644)  # The parent directory is 0700. Container users must read bind mounts.
    ui = CONFIG / "wazuh_dashboard/wazuh.yml"
    replacement, count = re.subn(r"(?m)^(\s+password:).*", rf'\1 "{api}"', ui.read_text())
    if count != 1:
        raise ValueError("Unexpected dashboard API settings")
    ui.write_text(replacement)
    shutil.copyfile(LAB / "manager.xml", CONFIG / "wazuh_cluster/wazuh_manager.conf")
    shutil.copyfile(LAB / "rule.xml", ROOT / "traceguard.xml")
    (ROOT / "traceguard.xml").chmod(0o644)
    for path in CONFIG.rglob("*"):
        if path.is_file():
            path.chmod(0o644)
    compose = [*DOCKER, "compose", "-p", PROJECT, "-f"]
    plan = json.loads(command([*compose, str(NODE / "docker-compose.yml"), "config", "--format", "json"]))
    restrict(plan, admin, dashboard, api)
    cert = [*compose, str(NODE / "generate-indexer-certs.yml")]
    if command([*cert, "config", "--images"]).strip() != b"wazuh/wazuh-certs-generator:0.0.5":
        raise ValueError("Unexpected certificate tool")
    print("Generating local certificates", flush=True)
    command([*cert, "run", "--rm", "generator"], seconds=600)
    PLAN.write_text(json.dumps(plan))
    PLAN.chmod(0o600)


def inside(script, *args):
    return command([*STACK, "exec", "-T", MANAGER, "/var/ossec/framework/python/bin/python3",
                    "-", *args], body=script.encode(), seconds=25)


# The manager API uses its own self-signed certificate inside the isolated container.
HEALTH = """
import base64,json,os,ssl,urllib.request
def get(url, user, password, ctx, method="GET"):
    auth = base64.b64encode((user+":"+password).encode()).decode()
    req = urllib.request.Request(url,headers={"Authorization":"Basic "+auth}, method=method)
    return json.load(urllib.request.urlopen(req,context=ctx,timeout=4))
env = os.environ
local = ssl._create_unverified_context()
token = get("https://127.0.0.1:55000/security/user/authenticate",
            env["API_USERNAME"],env["API_PASSWORD"],local,"POST")
if not token["data"]["token"]:
    raise ValueError()
ca = ssl.create_default_context(cafile="/etc/ssl/root-ca.pem")
health = get("https://wazuh.indexer:9200/_cluster/health",env["INDEXER_USERNAME"],
             env["INDEXER_PASSWORD"],ca)
if health["status"] not in ("yellow","green") or health.get("timed_out"):
    raise ValueError()
print(health["status"])
"""

READ = """
import sys,json
with open('/var/ossec/logs/alerts/alerts.json','rb') as stream:
    for number, line in enumerate(stream,1):
        if number > 100000 or len(line)>4096 or sys.argv[1].encode() not in line:
            continue
        obj = json.loads(line)
        if obj.get('rule',{}).get('id')=='100150' and obj.get('data',{}).get('traceguard_run')==sys.argv[1]:
            print(number, flush=True)
            sys.stdout.buffer.write(line)
            break
"""


def health():
    for _ in range(45):
        try:
            status = inside(HEALTH).decode().strip()
            response = command([*STACK, "exec", "-T", DASHBOARD, "curl", "-kfsS",
                                "--max-time", "5", "https://127.0.0.1:5601/api/status"])
            overall = json.loads(response)["status"]["overall"]
            if overall.get("state") == "green" or overall.get("level") == "available":
                print("Manager API authenticated, indexer", status, "dashboard ready")
                return
        except (subprocess.SubprocessError, ValueError, KeyError):
            pass
        time.sleep(4)
    raise RuntimeError("Health not verified")


def probe():
    run = secrets.token_hex(16)
    inside("""import json,sys
with open('/var/ossec/logs/traceguard.json','a') as out:
    print(json.dumps(dict(traceguard_probe='heartbeat', traceguard_run=sys.argv[1])),file=out)
""", run)
    for _ in range(40):
        time.sleep(3)
        result = inside(READ, run)
        if result:
            number, raw = result.split(b"\n", 1)
            with store.connect() as db:
                db.execute("BEGIN IMMEDIATE")
                inserted = wazuh.capture(db, raw, int(number), run)
                if wazuh.capture(db, raw, int(number), run):
                    raise RuntimeError("Duplicate accepted")
            print("Verified synthetic import. New record:", inserted, "Replay skipped.")
            return
    raise RuntimeError("No matching alert")


def preflight():
    """Recheck shared memory and idle Docker before provisioning and before startup."""
    ps = "/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe"
    values = command([ps, "-NoProfile", "-NonInteractive", "-Command",
                      "(Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory; (Get-PSDrive C).Free"])
    free_kib, disk = map(int, values.split())
    memory, cores, running = map(int, command([*DOCKER, "info", "--format",
        "{{.MemTotal}} {{.NCPU}} {{.ContainersRunning}}"]).split())
    if (free_kib < 12*1024**2 or disk < 60*1024**3 or memory < 8*1024**3 or cores < 4 or running
            or int(Path("/proc/sys/vm/max_map_count").read_text()) < 262144):
        raise RuntimeError("Insufficient resources")


def verify_plan():
    config = json.loads(command([*STACK, "config", "--format", "json"]))
    services = config["services"]
    if set(services) != {MANAGER, INDEXER, DASHBOARD} or not config["networks"]["default"]["internal"]:
        raise ValueError("Unexpected topology")
    for name, service in services.items():
        ports = service.get("ports", [])
        if (service["image"] != "wazuh/" + name.replace(".", "-") + ":" + VERSION
                or service.get("privileged") or service.get("network_mode")
                or service.get("restart") != "no" or len(ports) != int(name == DASHBOARD)):
            raise ValueError("Unexpected service")
        for port in ports:
            if (port.get("host_ip"), str(port["published"]), port["target"]) != ("127.0.0.1", "8443", 5601):
                raise ValueError("Unexpected port")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["start", "stop"])
    parser.add_argument("--approved", action="store_true")
    args = parser.parse_args()
    os.umask(0o077)
    if command([*DOCKER, "info", "--format", "{{.Name}}"]).strip() != b"docker-desktop":
        raise RuntimeError("Unexpected Docker engine")
    if args.action == "stop":
        command([*STACK, "stop"], seconds=180)
        print("TraceGuard containers stopped. Volumes retained.")
        return
    if not args.approved:
        parser.error("Obtain approval and use scripts/start-wazuh.ps1")
    preflight()
    if not ROOT.exists():
        prepare()
    if ROOT.is_symlink() or ROOT.stat().st_mode & 0o077 or PLAN.is_symlink():
        raise RuntimeError("Private configuration unavailable")
    verify_plan()
    preflight()
    print("Checking pinned images", flush=True)
    command([*STACK, "pull", "--policy", "missing"], seconds=1200)
    preflight()
    print("Starting the isolated project", flush=True)
    try:
        command([*STACK, "up", "-d", "--pull", "never"], seconds=1200)
        health()
        probe()
    except (Exception, KeyboardInterrupt):
        command([*STACK, "stop"], seconds=180)
        raise


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError):
        raise SystemExit("Lab step failed. Check project state and private configuration.") from None
