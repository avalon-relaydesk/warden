"""Install or verify the two Warden systemd user services. Never requires root or pip."""
from __future__ import annotations

import argparse
import errno
from datetime import datetime
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import runpy
import socket
import stat
import subprocess
import sys
import tempfile
import time


ROOT = Path(__file__).resolve().parents[1]
WEB, WORKER = "warden-web.service", "warden-worker.service"
UNITS = WEB, WORKER
DEFAULT_PORT = 57831
EARLY_SERVICE_SHA256 = "e4896d4e1d8c00e4ccf56a4c66f1f8ddf43302a95cab6a835b9eba39e74da789"
PILOT_SERVICE_SHA256 = "750198ce01139384a0dfe69fa1526d4e0280b01bbef580eb7b08ae13236be8ac"
PYTHON = "/usr/bin/python3"
IMPORT = "import os,sys;sys.path.insert(0,os.getcwd());"
# Only the service bootstrap reads role-specific secrets, after clearing inherited environment.
# Keeping the two launchers in the installer avoids copying installer code or scripts from a checkout.
SERVICE = br"""import os
from pathlib import Path
import stat
import sys


def isolated_proxy_env(home):
    # Use the same loopback validator as the provider adapter. No proxy value goes in argv.
    names = ("HTTP_PROXY", "HTTPS_PROXY")
    requested = {name: os.environ[name] for name in names if name in os.environ}
    clean = dict(HOME=str(home), PATH="/usr/local/bin:/usr/bin:/bin:" + str(home / ".local/bin"),
                 LANG="C.UTF-8", WARDEN_USE_SYSTEM_PROXY="1")
    os.environ.clear()
    os.environ.update(clean, **requested)
    from warden.ops.agent_cli import _operator_proxy
    from warden.ops.isolation import RunnerError
    proxies = {}
    try:
        _operator_proxy(proxies)
    except RunnerError:
        # Leave the opt-in set with no proxy: provider invocations fail closed.
        print("Warden: local CLI proxy unavailable, agent calls blocked", file=sys.stderr)
        return clean
    return clean | proxies


def allowed(cfg, role):
    keys = set()
    if role == "web" and cfg.operations.get("avalon", {}).get("enabled"):
        keys.add("WARDEN_AVALON_TOKEN")
    for tid, project in cfg.operations["projects"].items():
        if not cfg.targets[tid].enabled:
            continue
        github = project.get("github", {})
        for key in ("token_env", "private_key_env"):
            if key in github:
                keys.add(github[key])
        if role == "worker" and project["mode"] != "observe":
            engine = project["engineering"]
            keys.update(engine[key] for key in ("api_key_env", "claude_api_key_env") if engine.get(key))
    return keys


def credentials(path, keys):
    from warden.ops.agent_cli import strict_json
    if not os.path.lexists(path):
        return {}
    parent = path.parent.stat()
    if path.parent.resolve() != path.parent or (os.name == "posix" and (
            parent.st_uid != os.getuid() or parent.st_mode & 0o077)):
        raise ValueError
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 131072
            or (os.name == "posix" and (info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600))):
        raise ValueError
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as f:
        if not os.path.samestat(info, os.fstat(f.fileno())):
            raise ValueError
        data = f.read(131073)
    if len(data) != info.st_size:
        raise ValueError
    values = strict_json(data.decode("utf-8"))
    if (not isinstance(values, dict) or values.keys() - keys
            or any(not isinstance(v, str) or not 1 <= len(v) <= 32768 or "\0" in v for v in values.values())):
        raise ValueError
    return values


def secure_config(home, name):
    import hashlib
    from warden.config import load_warden_config
    from warden.engine.secrets import iter_secret_matches
    from warden.ops.agent_cli import strict_json
    from warden.ops.registry import bindings
    registry = home / ".config/warden/warden.json"
    state = home / ".local/state/warden"
    root = home / ".local/share/warden"
    if Path(name) != registry:
        raise ValueError

    def inspect(path, *, directory=False):
        info = path.lstat()
        if path.resolve() != path or (os.name == "posix" and (
                info.st_uid != os.getuid() or info.st_mode & 0o077)):
            raise ValueError
        if directory:
            if not stat.S_ISDIR(info.st_mode):
                raise ValueError
        elif not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 4_000_000:
            raise ValueError
        return info

    for directory in (registry.parent, state, state / "logs", root, root / "bin"):
        inspect(directory, directory=True)
    settings = registry.with_name("install.json")
    inspect(settings)
    port = strict_json(settings.read_text("utf-8"))["port"]
    if type(port) is not int or not 1024 <= port <= 65535:
        raise ValueError
    info = inspect(registry)
    data = registry.read_bytes()
    raw = strict_json(data.decode("utf-8-sig"))
    cp = raw["control_plane"]
    if (cp.get("state_dir") != str(state) or cp.get("bind_host", "127.0.0.1") != "127.0.0.1"
            or cp.get("bind_port", port) != port or "pricing_file" in cp
            or any(m.name != "user_home_path" for m in iter_secret_matches(data.decode("utf-8-sig")))):
        raise ValueError
    for t in raw["targets"]:
        if t.get("local_path") is not None:
            path = Path(t["local_path"])
            if (not path.is_absolute() or str(path).startswith(("//", "\\\\"))
                    or any(path.resolve().is_relative_to(p) or p.is_relative_to(path.resolve())
                           for p in (root, registry.parent, state, home / ".config/systemd/user"))):
                raise ValueError
    cfg = load_warden_config(registry)
    if (cfg.config_path != registry or not os.path.samestat(info, inspect(registry))
            or cfg.config_digest != hashlib.sha256(data).hexdigest() or not bindings(cfg)
            or any(s["actions"] or s["runtime"] != "none"
                   for p in cfg.operations["projects"].values() for s in p["services"])):
        raise ValueError
    return cfg


if __name__ == "__main__":
    if Path.cwd().parent != Path(__file__).resolve().parents[1] / "releases":
        raise SystemExit("Warden: invalid service working directory")
    sys.path.insert(0, os.getcwd())
    if sys.argv[1] == "--system-proxy":
        env = isolated_proxy_env(Path(__file__).resolve().parents[4])
        python = "/usr/bin/python3"
        os.execve(python, [python, "-I", "-S", "-B", "-u", sys.argv[0], *sys.argv[2:]], env)
    from warden.cli import main
    try:
        home = Path(__file__).resolve().parents[4]
        cfg = secure_config(home, sys.argv[2])
        role = {"serve": "web", "worker": "worker"}[sys.argv[3]]
        values = credentials(home / ".config/warden" / (role + ".secrets.json"), allowed(cfg, role))
        if not cfg.unchanged():
            raise ValueError
        os.environ.update(values)
    except Exception:
        raise SystemExit("Warden: check the registry and private role credentials") from None
    if "config_override" in (main.__kwdefaults__ or {}):
        sys.exit(main(config_override=cfg))
    # The first, credential-free pilot can be rolled back. Older code must
    # never re-read configuration while holding credentials selected above.
    if values:
        raise SystemExit("Warden: old release does not support role credentials")
    sys.exit(main())
"""
LAUNCHER = b"""#!/usr/bin/env -S /usr/bin/python3 -I -S -B
import os
from pathlib import Path
import re
import sys

os.umask(0o077)
root = Path(__file__).resolve().parents[1]
home = root.parents[2]
target = (root / "current").readlink()
if target.parent != Path("releases") or not re.fullmatch("[a-f0-9]{64}", target.name):
    raise SystemExit("Invalid Warden release link")
release = root / target
if release.resolve(strict=True) != release:
    raise SystemExit("Linked Warden release directory")
os.environ["PATH"] = "/usr/local/bin:/usr/bin:/bin:" + str(home / ".local/bin")
sys.path.insert(0, str(release))
from warden.cli import main

args = sys.argv[1:]
if args and args[0] not in ("init", "--config") and not args[0].startswith("--config="):
    args[0:0] = ["--config", str(home / ".config/warden/warden.json")]
sys.exit(main(args))
"""
STATIC = {"warden/engine/model_pricing.json"}
REQUIRED = STATIC | {"warden/__main__.py", "warden/cli.py", "warden/ops/worker.py",
                     "warden/web/index.html", "warden/web/ops.js", "warden/web/ops.css"}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def regular(path, *, private=False):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and path.resolve() == path,
            f"Not a standalone regular file: {path}")
    if private and os.name == "posix":
        require(info.st_uid == os.getuid() and not info.st_mode & 0o077, f"Not private: {path}")
    return info


def read(path, *, private=False):
    require(regular(path, private=private).st_size <= 4_000_000, f"File too large: {path}")
    return path.read_bytes()


def create(path, data=b"", *, mode=0o600):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode), "wb") as f:
        f.write(data)


def runtime_file(name):
    return name in STATIC or re.fullmatch(
        r"warden/(?:(?:[a-z_]+/)?[a-z_][a-z0-9_]*\.py|web/[a-z0-9_-]+\.(?:html|css|js|svg))", name)


def checksums(files):
    return "".join(f"{hashlib.sha256(data).hexdigest()}  {name}\n"
                   for name, data in sorted(files.items())).encode()


def source():
    # Read just the release allowlist and runtime payload. Never scan the checkout or load its registry.
    builder = ROOT / "scripts/build_release.py"
    regular(builder)
    manifest = ROOT / "SHA256SUMS"
    entries = None
    if os.path.lexists(manifest):
        entries = read(manifest).splitlines()
        scripts = {name: read(ROOT / name) for name in ("scripts/build_release.py", "scripts/install_linux.py")}
        require(all(entries.count(line) == 1 for line in checksums(scripts).splitlines()),
                "Installer or release builder differs from SHA256SUMS")
    names = {name for name in runpy.run_path(str(builder))["FILES"] if name.startswith("warden/")}
    require(REQUIRED <= names and all(runtime_file(n) for n in names), "Invalid release allowlist")
    files = {name: read(ROOT / name) for name in names}
    if entries is not None:
        require(all(entries.count(line) == 1 for line in checksums(files).splitlines()),
                "Runtime files differ from SHA256SUMS")
    for name, data in files.items():
        if name.endswith(".py"):
            try:
                compile(data, name, "exec")
            except SyntaxError:
                raise ValueError(f"Invalid Python module: {name}") from None
    return files


def digest(files):
    return hashlib.sha256(checksums(files)).hexdigest()


def verify_release(path):
    require(path.is_dir() and path.resolve() == path and re.fullmatch("[a-f0-9]{64}", path.name),
            "Invalid release directory")
    files = {}
    for item in path.rglob("*"):
        require(not item.is_symlink() and not item.is_junction(), "Linked release entry")
        if item.is_dir():
            continue
        name = item.relative_to(path).as_posix()
        require(runtime_file(name), "Unexpected file in release")
        files[name] = read(item, private=True)
    require(REQUIRED <= files.keys() and digest(files) == path.name, "Installed release checksum mismatch")


def stage(releases, files):
    dest = releases / digest(files)
    if not os.path.lexists(dest):
        with tempfile.TemporaryDirectory(dir=releases) as tmp:
            candidate = Path(tmp) / dest.name
            for name, data in files.items():
                path = candidate / name
                path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                create(path, data)
            verify_release(candidate)
            candidate.rename(dest)
    verify_release(dest)
    return dest


def unit(name, port, proxy):
    require(type(port) is int and 1024 <= port <= 65535 and type(proxy) is bool, "Invalid port/proxy")
    worker = name == WORKER
    command = "worker" if worker else f"serve --ops --host 127.0.0.1 --port {port}"
    prefix = "/usr/bin/env -i HOME=%h PATH=/usr/local/bin:/usr/bin:/bin:%h/.local/bin LANG=C.UTF-8 "
    bootstrap = f"{PYTHON} -I -S -B -u %h/.local/share/warden/bin/warden-service"
    start = bootstrap + " --system-proxy" if worker and proxy else prefix + bootstrap
    label = "worker" if worker else "web"
    return f"""[Unit]
Description=Warden {label}

[Service]
Type=exec
WorkingDirectory=%h/.local/share/warden/current
UMask=0077
NoNewPrivileges=yes
LimitCORE=0
UnsetEnvironment=LD_PRELOAD LD_AUDIT LD_LIBRARY_PATH PYTHONPATH PYTHONHOME
ExecStart={start} --config %h/.config/warden/warden.json {command}
Restart=always
RestartSec=10
TimeoutStopSec=90
KillMode=control-group
StandardOutput=append:%h/.local/state/warden/logs/{label}.log
StandardError=inherit

[Install]
WantedBy=default.target
""".encode()


class Layout:
    def __init__(self, home):
        self.root = home / ".local/share/warden"
        self.config = home / ".config/warden/warden.json"
        self.settings = self.config.with_name("install.json")
        self.state = home / ".local/state/warden"
        self.units = home / ".config/systemd/user"
        self.releases = self.root / "releases"
        self.launcher = self.root / "bin/warden"
        self.service = self.root / "bin/warden-service"
        self.logs = self.state / "logs"
        self.dirs = self.root, self.config.parent, self.state, self.releases, self.launcher.parent, self.logs
        self.outputs = (*self.dirs, *(self.units / name for name in UNITS))

    def preflight(self, fresh):
        for path in self.outputs:
            require(path.resolve() == path, f"Linked installation path: {path}")
            if fresh:
                require(not os.path.lexists(path), f"Refusing to replace {path}")
        for name in UNITS:
            require(not os.path.lexists(self.units / (name + ".d")), "Unexpected unit override")
            if fresh and sys.platform == "linux":
                for directory in (self.root.parent / "systemd/user", Path("/etc/systemd/user"),
                                  Path("/usr/local/lib/systemd/user"), Path("/usr/lib/systemd/user"),
                                  Path("/run/systemd/user"), Path(f"/run/user/{os.getuid()}/systemd/user")):
                    require(not os.path.lexists(directory / name), f"Existing systemd user unit: {name}")
            enabled = self.units / "default.target.wants" / name
            if os.path.lexists(enabled):
                require(not fresh and enabled.is_symlink() and enabled.resolve() == self.units / name,
                        "Unexpected unit enablement link")
        if not fresh:
            for path in self.dirs:
                require(path.is_dir(), f"Missing directory: {path}")
                if os.name == "posix":
                    info = path.stat()
                    require(info.st_uid == os.getuid() and not info.st_mode & 0o077, f"Not private: {path}")
            for path in [self.logs / "web.log", self.logs / "worker.log"]:
                regular(path, private=True)
            for suffix in ("", "-wal", "-shm", "-journal"):
                path = self.state / ("warden.db" + suffix)
                try:
                    regular(path, private=True)
                except FileNotFoundError:
                    pass  # Journals can disappear while an active service commits.

    def initialize(self, config, settings):
        for path in self.dirs:
            path.mkdir(mode=0o700, parents=True)
        self.units.mkdir(mode=0o700, parents=True, exist_ok=True)
        create(self.config, config)
        create(self.settings, json.dumps(settings).encode())
        create(self.launcher, LAUNCHER, mode=0o700)
        create(self.service, SERVICE)
        for label in ("web", "worker"):
            create(self.logs / (label + ".log"))
        for name in UNITS:
            create(self.units / name, unit(name, **settings))

    def installed(self, *, upgrade=False):
        self.preflight(False)
        require(read(self.launcher, private=True) == LAUNCHER and os.access(self.launcher, os.X_OK),
                "Unexpected Warden CLI launcher")
        bootstrap = read(self.service, private=True)
        require(bootstrap == SERVICE or (upgrade and hashlib.sha256(bootstrap).hexdigest() in
                                         (EARLY_SERVICE_SHA256, PILOT_SERVICE_SHA256)),
                "Unexpected Warden service bootstrap")
        settings = json.loads(read(self.settings, private=True))
        require(isinstance(settings, dict) and set(settings) == {"port", "proxy"}, "Invalid install.json")
        for name in UNITS:
            require(read(self.units / name, private=True) == unit(name, **settings),
                    f"Installed unit differs from template: {name}")
        return settings

    def upgrade_bootstrap(self):
        old = read(self.service, private=True)
        if old == SERVICE:
            return
        old_sha = hashlib.sha256(old).hexdigest()
        require(old_sha in (EARLY_SERVICE_SHA256, PILOT_SERVICE_SHA256), "Unverified service bootstrap")
        backup = self.service.with_name("warden-service." + old_sha + ".bak")
        if not os.path.lexists(backup):
            create(backup, old)
        require(read(backup, private=True) == old, "Previous bootstrap backup does not match")
        with tempfile.TemporaryDirectory(dir=self.service.parent) as folder:
            new = Path(folder) / "warden-service"
            create(new, SERVICE)
            require(read(self.service, private=True) == old, "Concurrent service bootstrap change")
            new.replace(self.service)

    def linked_release(self, name):
        target = (self.root / name).readlink()
        require(target.parent == Path("releases") and re.fullmatch("[a-f0-9]{64}", target.name),
                f"Unexpected {name} link")
        path = self.root / target
        verify_release(path)
        return path

    def switch(self, candidate, current):
        if current == candidate:
            return
        with tempfile.TemporaryDirectory(dir=self.root) as tmp:
            for name, dest in (("previous", current), ("current", candidate)):
                if dest is None:
                    continue
                path = self.root / name
                if os.path.lexists(path):
                    require(path.is_symlink(), f"Refusing to replace {name}")
                link = Path(tmp) / name
                link.symlink_to(dest.relative_to(self.root), target_is_directory=True)
                link.replace(path)


def validate(layout, release, config, port):
    data = read(config, private=config == layout.config)
    try:
        registry = json.loads(data.decode("utf-8-sig"))
        cp = registry["control_plane"]
        require(cp["state_dir"] == str(layout.state), f"Set state_dir to {layout.state}")
        require(cp.get("bind_host", "127.0.0.1") == "127.0.0.1" and cp.get("bind_port", port) == port,
                "Expected 127.0.0.1 and the selected port")
        require("pricing_file" not in cp, "Omit pricing_file to use release pricing")
        for target in registry["targets"]:
            local = target.get("local_path")
            if local is not None:
                path = Path(local)
                require(path.is_absolute() and not str(path).startswith(("//", "\\\\")),
                        "Expected absolute local_path")
                path = path.resolve()
                require(not any(p.is_relative_to(path) or path.is_relative_to(p) for p in layout.outputs),
                        "Target overlaps installation")
    except (KeyError, TypeError, AttributeError, json.JSONDecodeError, UnicodeError):
        raise ValueError("Expected a complete UTF-8 JSON registry") from None
    # Exercise the selected release's real schema and parser without opening the database.
    check = IMPORT + """
from pathlib import Path
from warden.config import load_warden_config
from warden.cli import build_parser
from warden.engine.secrets import iter_secret_matches
from warden.ops.registry import bindings
cfg = load_warden_config(sys.argv[1])
if not bindings(cfg) or any(s['actions'] or s['runtime'] != 'none'
                            for p in cfg.operations['projects'].values() for s in p['services']):
    sys.exit(1)
if any(m.name != 'user_home_path' for m in iter_secret_matches(Path(sys.argv[1]).read_text('utf-8-sig'))):
    sys.exit(1)
build_parser().parse_args(['serve','--ops','--host','127.0.0.1','--port',sys.argv[2]])
build_parser().parse_args(['worker'])
"""
    env = {k: os.environ[k] for k in ("SYSTEMROOT", "WINDIR") if k in os.environ}
    child = subprocess.run([sys.executable, "-I", "-S", "-B", "-c", check, str(config), str(port)],
                           cwd=release, env=env, stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
    require(child.returncode == 0 and data == read(config),
            "Check registry, enabled operations, HTTP(S)-only services, no secrets/actions and CLI compatibility")
    return data


def systemctl(*args):
    result = subprocess.run(["/usr/bin/systemctl", "--user", *args], check=True, timeout=120,
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, text=True)
    return result.stdout.strip()


def wait_web(port, *, since=None):
    endpoint = "/api/health" if since is None else "/api/ops/agents?limit=1"
    for _ in range(30):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=1)
        try:
            conn.request("GET", endpoint)
            response = conn.getresponse()
            info = json.loads(response.read(65536))
            if response.status == 200:
                if since is None:
                    if info["service"] == "warden" and info["ok"] is True and info["restart_required"] is False:
                        return
                else:
                    roles = info["processes"]
                    if all(roles[r]["alive"] and datetime.fromisoformat(roles[r]["at"]).timestamp() >= since
                           for r in ("scheduler", "worker")):
                        return
        except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError):
            pass
        finally:
            conn.close()
        time.sleep(0.5)
    raise ValueError(f"Warden loopback health check failed: {endpoint}")


def check_port(port, *, exclusive=False):
    with socket.socket() as sock:
        if not exclusive:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", port))


def wait_for_release(port, *, exclusive=False):
    # Older Linux listeners did not set SO_REUSEADDR. The last HTTP request can
    # hold their port for 60s after an otherwise successful stop.
    for attempt in range(71):
        try:
            check_port(port, exclusive=exclusive)
            return
        except OSError as exc:
            if exc.errno != errno.EADDRINUSE or attempt == 70:
                raise
            time.sleep(1)


def activate(layout, port, *, rollback=False):
    systemctl("daemon-reload")
    for name in UNITS:
        require(systemctl("show", "--property=FragmentPath", "--value", name) == str(layout.units / name)
                and not systemctl("show", "--property=DropInPaths", "--value", name),
                f"Unexpected systemd source or drop-in for {name}")
    systemctl("stop", WORKER, WEB)
    # A rollback can target a version that needs an entirely free port too.
    wait_for_release(port, exclusive=rollback)
    try:
        since = time.time()
        systemctl("start", WEB)
        wait_web(port)
        systemctl("start", WORKER)
        wait_web(port, since=since)
        for name in UNITS:
            systemctl("is-active", name)
        systemctl("enable", *UNITS)
    except BaseException:
        systemctl("stop", WORKER, WEB)
        raise


def parse(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--check", action="store_true", help="Check the source and optionally a registry, no changes")
    group.add_argument("--verify", action="store_true", help="Verify the installed runtime and registry, no changes")
    group.add_argument("--upgrade", action="store_true", help="Switch to this release, keeping registry and state")
    group.add_argument("--rollback", action="store_true", help="Switch back to the verified previous release")
    parser.add_argument("--config", type=Path, help="Absolute path to a new JSON registry")
    parser.add_argument("--port", type=int, help=f"Loopback listener (default {DEFAULT_PORT})")
    parser.add_argument("--use-system-proxy", action="store_true", help="Worker CLI loopback proxy opt-in")
    parser.add_argument("--activate", action="store_true", help="Enable and (re)start both user services")
    args = parser.parse_args(argv)
    if args.activate and (args.check or args.verify):
        parser.error("--activate cannot be combined with read-only checks")
    if args.verify or args.upgrade or args.rollback or (args.activate and not args.config):
        if args.config or args.port is not None or args.use_system_proxy:
            parser.error("Existing installations always retain registry, port and proxy settings")
    elif not args.check and not args.config:
        parser.error("First installation requires --config")
    return args


def install(args, layout):
    files = source() if args.check or args.config or args.upgrade else None
    current = None
    if args.config or args.check:
        port = DEFAULT_PORT if args.port is None else args.port
        settings = dict(port=port, proxy=args.use_system_proxy)
        unit(WEB, **settings)
        if args.config:
            require(args.config.is_absolute(), "Use an absolute --config path")
            config = validate(layout, ROOT, args.config, port)
        if args.check:
            return digest(files)
        layout.preflight(True)
        if args.activate:
            check_port(port)
        layout.initialize(config, settings)
    else:
        settings = layout.installed(upgrade=args.upgrade)
        current = layout.linked_release("current")
    candidate = (stage(layout.releases, files) if files else
                 layout.linked_release("previous") if args.rollback else current)
    validate(layout, candidate, layout.config, settings["port"])
    if not args.verify:
        if args.upgrade:
            layout.upgrade_bootstrap()
        layout.switch(candidate, current)
        if args.activate:
            activate(layout, settings["port"], rollback=args.rollback)
    return candidate.name


def main():
    args = parse()
    require(sys.version_info >= (3, 12), "Python 3.12+ required")
    if not args.check:
        require(sys.platform == "linux" and os.getuid() == os.geteuid() != 0, "Use a regular Linux account")
        import pwd
        import fcntl
        home = Path(pwd.getpwuid(os.getuid()).pw_dir)
        require(home == Path.home() == home.resolve() and Path(PYTHON).samefile(sys.executable),
                "Use your login HOME and /usr/bin/python3")
        os.umask(0o077)
        if not args.config:
            lock = os.open(home / ".local/share/warden", os.O_DIRECTORY | os.O_NOFOLLOW)
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    release = install(args, Layout(Path.home()))
    print(f"OK runtime SHA-256 {release}")
    if args.activate:
        print(f"Active: {WEB}, {WORKER}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise SystemExit(f"Installation check failed: {exc}") from None
