"""Entry point for the optional administrator-managed, split-account systemd units."""
from __future__ import annotations

import os
from pathlib import Path
import stat
import sys

USERS = {"web": "warden-web", "worker": "warden-engineering"}
CONFIG = Path("/etc/warden/warden.json")
STATE = Path("/var/lib/warden/queue")
ROOT = Path(__file__).resolve().parents[1]


def require(condition):
    if not condition:
        raise ValueError("Unexpected service configuration")


def check_account(role):
    require(sys.platform == "linux" and sys.flags.isolated and sys.flags.no_site)
    import grp
    import pwd
    uid = os.getuid()
    user = pwd.getpwuid(uid)
    group = grp.getgrnam("warden-queue").gr_gid
    require(uid != 0 and uid == os.geteuid() and user.pw_name == USERS[role] and os.getegid() == group)
    require(Path.home() == Path("/var/lib") / user.pw_name)
    require(grp.getgrgid(user.pw_gid).gr_name in (user.pw_name, "warden-queue"))
    require(set(os.getgroups()) <= {group, user.pw_gid})
    require(ROOT.parent == Path("/opt/warden/releases") and ROOT == Path.cwd())
    for node in (ROOT, ROOT.parent, ROOT.parent.parent, CONFIG.parent, CONFIG):
        st = node.lstat()
        require(st.st_uid == 0 and not st.st_mode & 0o022 and node.resolve() == node)
        require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 if node == CONFIG else stat.S_ISDIR(st.st_mode))
    state = STATE.lstat()
    require(STATE.resolve() == STATE and stat.S_ISDIR(state.st_mode) and state.st_uid == 0
            and state.st_gid == group and stat.S_IMODE(state.st_mode) == 0o2770)
    db = (STATE / "warden.db").lstat()
    require(stat.S_ISREG(db.st_mode) and db.st_nlink == 1 and db.st_gid == group
            and stat.S_IMODE(db.st_mode) == 0o660)
    home = Path.home().lstat()
    require(home.st_uid == uid and stat.S_ISDIR(home.st_mode) and not home.st_mode & 0o077)
    key = STATE / "operator.key"
    if role == "web":
        meta = key.lstat()
        require(stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1 and meta.st_uid == uid
                and not meta.st_mode & 0o077 and os.access(key, os.R_OK) and not os.access(key, os.W_OK))
    else:
        require(not os.access(key, os.R_OK) and not os.access(key, os.W_OK))


def prepare(cfg, role, payload):
    from warden.ops.agent_cli import strict_json
    from warden.ops.registry import bindings, role_keys
    require(cfg.config_path == CONFIG and cfg.state_dir == STATE and bindings(cfg) and cfg.unchanged())
    require(cfg.bind_host == "127.0.0.1" and 1024 <= cfg.bind_port <= 65535)
    require(all(not service["actions"] and service["runtime"] == "none"
                for project in cfg.operations["projects"].values() for service in project["services"]))
    require(len(payload) <= 131072)
    values = strict_json(payload.decode("utf-8"))
    projects = [cfg.operations["projects"][key] for key in bindings(cfg)]
    allowed = role_keys(projects, role, avalon=cfg.operations.get("avalon", {}).get("enabled", False))
    require(isinstance(values, dict) and not values.keys() - allowed)
    require(all(isinstance(v, str) and 1 <= len(v) <= 32768 and "\0" not in v for v in values.values()))
    env = dict(HOME="/var/lib/" + USERS[role], LANG="C.UTF-8", PATH="/usr/local/bin:/usr/bin:/bin", **values)
    command = ["--config", str(CONFIG)] + (["serve", "--ops"] if role == "web" else ["worker"])
    return env, command


def launch():
    try:
        role, = sys.argv[1:]
        check_account(role)
        credentials = Path(os.environ["CREDENTIALS_DIRECTORY"])
        require(credentials == Path("/run/credentials") / ("warden-" + role + ".service"))
        path = credentials / "role.json"
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and not info.st_mode & 0o077 and info.st_size <= 131072)
        sys.path.insert(0, str(ROOT))
        from warden.cli import main
        from warden.config import load_warden_config
        cfg = load_warden_config(CONFIG)
        env, argv = prepare(cfg, role, path.read_bytes())
        os.environ.clear()
        os.environ.update(env)
    except Exception:
        raise SystemExit("Warden: check the system account, release, queue, registry and role credentials") from None
    return main(argv, config_override=cfg)


if __name__ == "__main__":
    raise SystemExit(launch())
