"""Command-line interface for Warden multi-repo external control plane."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import signal
import sqlite3
import sys
import threading

from warden import __version__
from warden.control_plane import WardenControlPlane
from warden.engine.policy import audit_unified_diff
from warden.engine.revocation import (
    build_and_sign_revocation,
    generate_ed25519_keypair,
    verify_revocation_payload,
)
from warden.engine.triage import plan_triage_microbatch
from warden.observer.snapshot_store import InspectionBusy, LeaseLost
from warden.observer.worker import ConfigChanged
from warden.onboarding import make_draft, write_new
from warden.repo_io import checked_path, read_file
from warden.report import render_report
from warden.server import create_server


def _configure_utf8_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


class _UsageError(ValueError):
    def __init__(self, parser: argparse.ArgumentParser, message: str):
        super().__init__(message)
        self.parser = parser


class _Parser(argparse.ArgumentParser):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, allow_abbrev=False, **kwargs)

    def error(self, message: str) -> None:
        raise _UsageError(self, message)


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="warden",
        description="Warden multi-repository external observer, defense-in-depth & AI Ops control plane.",
    )
    parser.add_argument("--config", type=Path, default=None, help="Path to warden.config.yaml (defaults to CWD).")
    parser.add_argument("--version", action="version", version=f"Warden {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    start = sub.add_parser("start", help="Start an isolated read-only example or inspect a Git working tree.")
    start.add_argument("path", type=Path, nargs="?", help="Project root. Omit for a disposable demo.")
    start.add_argument("--once", action="store_true", help="Print one JSON observation and exit.")
    start.add_argument("--port", type=int, default=0, help="Loopback port. Default selects an unused port.")
    brief = sub.add_parser("brief", help="Read a local warden.brief.v1 snapshot without triggering a scan.")
    brief.add_argument("--target", required=True)
    brief.add_argument("--json", action="store_true", default=True)

    init = sub.add_parser("init", help="Draft a local registration without modifying a repository or existing file.")
    init.add_argument("--target", type=Path, required=True, help="Local Git worktree root.")
    init.add_argument("--id", help="Short project ID. Defaults to the directory name when valid.")
    init.add_argument("--name", help="Display name.")
    init.add_argument("--repo-slug", default="", help="Optional owner/repository for manual GitHub reads.")
    init.add_argument("--ops-observe", action="store_true", help="Include read-only daily checks, no agent triggers.")
    init.add_argument("--branch", help="Trusted local branch for --ops-observe. Default: main.")
    init.add_argument("--merge-with", type=Path, help="Explicit base registry for a combined candidate.")
    init.add_argument("--out", type=Path, help="New JSON file outside all targets. Default: stdout.")

    fleet = sub.add_parser("fleet", help="Show maintenance priorities from local snapshots without scanning.")
    fleet.add_argument("--json", action="store_true")
    report = sub.add_parser("report", help="Render a Markdown review brief from cached local inspections.")
    report.add_argument("--out", type=Path, help="New Markdown file outside registered projects. Default: stdout.")
    maintain = sub.add_parser("maintain", help="Run a single bounded round of local maintenance.")
    maintain.add_argument("--due-only", action="store_true", help="Skip projects before their next due time.")
    maintain.add_argument("--target", action="append", help="Restrict to one project ID. Repeatable.")
    maintain.add_argument("--json", action="store_true")
    github = sub.add_parser("github", help="Manually read GitHub using WARDEN_GITHUB_TOKEN. Never writes.")
    github.add_argument("--target", required=True)

    p_status = sub.add_parser("status", help="List registered target repositories and control-plane health.")
    p_status.add_argument("--json", action="store_true")

    p_audit = sub.add_parser("audit", help="Run strictly read-only live local deep audit on a target repo.")
    p_audit.add_argument("--target", required=True, help="Target repo ID from warden.config.yaml.")
    p_audit.add_argument("--json", action="store_true")

    p_gate = sub.add_parser("gate-diff", help="Run target-repo 3-layer Default-Deny & AST gate on a diff patch.")
    p_gate.add_argument("--target", required=True)
    p_gate.add_argument("--patch", type=Path, required=True)
    p_gate.add_argument("--allow", type=str, default="")
    p_gate.add_argument("--rfc-approved", action="store_true")
    p_gate.add_argument("--json", action="store_true")

    p_triage = sub.add_parser("triage", help="Run Tier 0 deterministic triage micro-batch planner.")
    p_triage.add_argument("--target", required=True)
    p_triage.add_argument("--input-json", type=Path, required=True)

    p_ledger = sub.add_parser("ledger", help="Inspect dual-ledger budget & 4x6h UTC sub-bucket status.")
    p_ledger.add_argument("--target", required=True)

    p_rev = sub.add_parser("revocation", help="Offline Ed25519 revocation keygen / sign / verify / selfcheck.")
    rev_sub = p_rev.add_subparsers(dest="rev_cmd", required=True)
    rev_sub.add_parser("selfcheck", help="Run ephemeral offline Ed25519 sign/verify/anti-rollback drill.").add_argument(
        "--target", required=True
    )
    p_rev_kg = rev_sub.add_parser("keygen", help="Generate offline 32-byte Ed25519 keypair.")
    p_rev_kg.add_argument("--out-private-key", type=Path, required=True)

    p_rev_sign = rev_sub.add_parser("sign", help="Sign provider-revocations.json + .sig offline.")
    p_rev_sign.add_argument("--target", required=True)
    p_rev_sign.add_argument("--private-key", type=Path, required=True)
    p_rev_sign.add_argument("--seq", type=int, required=True)
    p_rev_sign.add_argument("--ttl-days", type=int, help="Defaults to the target's configured lifetime limit.")
    p_rev_sign.add_argument("--revoke", action="append", default=[])
    p_rev_sign.add_argument("--out-dir", type=Path, required=True)

    p_rev_ver = rev_sub.add_parser("verify", help="Verify signed provider-revocations.json + .sig.")
    p_rev_ver.add_argument("--target", required=True)
    p_rev_ver.add_argument("--payload", type=Path, required=True)
    p_rev_ver.add_argument("--sig", type=Path, required=True)
    p_rev_ver.add_argument("--public-key-hex", type=str, default=None)
    p_rev_ver.add_argument("--cached-seq", type=int, default=0)

    p_emit = sub.add_parser("emit-thin", help="Export inactive workflow examples and a review plan.")
    p_emit.add_argument("--target", required=True)
    p_emit.add_argument("--out", type=Path, required=True)

    p_serve = sub.add_parser("serve", help="Start Warden local-only Web Control Plane & REST API.")
    p_serve.add_argument("--host", type=str, default=None)
    p_serve.add_argument("--port", type=int, default=None)
    p_serve.add_argument("--watch", action="store_true", help="Check due local projects until this server exits.")
    p_serve.add_argument("--ops", action="store_true", help="启动已登记数据源的持续调度，工程任务由 worker 执行。")
    p_serve.add_argument("--promotion", action="store_true",help="启用本机推广发布工作台，默认不连接站外账号。")
    p_serve.add_argument("--publish-target", help="只为这个登记项目启用官方直连，需要操作员密钥。")
    p_promo = sub.add_parser("promotion",help="管理本机推广计划，不发布到站外。")
    actions = p_promo.add_subparsers(dest="action",required=True)
    actions.add_parser("list")
    pack = actions.add_parser("import")
    pack.add_argument("--target",required=True)
    pack.add_argument("--kit",type=Path,required=True)
    pack.add_argument("--name",required=True)
    pack.add_argument("--release",default="")
    pack.add_argument("--commit",default="")
    pack.add_argument("--website",default="")
    metrics=actions.add_parser("metrics")
    metrics.add_argument("--id",required=True)
    metrics.add_argument("--file",type=Path,required=True)
    from warden.ops.commands import register
    register(sub)

    return parser


def _print_json(data: dict) -> None:
    print(json.dumps(data, ensure_ascii=False, allow_nan=False, indent=2))


def _run(args: argparse.Namespace, *, config_override=None) -> int:
    if args.command == "start":
        if args.config or config_override is not None:
            raise ValueError("start 只接受本地项目路径。使用已有登记请执行 --config FILE serve。")
        from warden.start import first_run
        with first_run(args.path) as (config, report):
            if args.once:
                _print_json(report)
                return 0
            print("本机只读观察 · 不调用模型。按 Ctrl+C 停止，关闭浏览器不会停止巡检。")
            if args.path is None:
                print("临时示例中有一个失效链接。打开「AI 运维」查看待复核任务，停止后删除示例。")
            else:
                print(f"登记文件 {config.config_path} · 项目 {report['target']}")
            server = build_parser().parse_args(["--config", str(config.config_path), "serve",
                                                "--ops", "--host", "127.0.0.1", "--port", str(args.port)])
            return _run(server, config_override=config)
    if args.command == "init":
        if args.config:
            raise ValueError("Use init --merge-with FILE to explicitly combine registrations")
        draft = make_draft(args.target, target_id=args.id, name=args.name, repo_slug=args.repo_slug,
                           merge_with=args.merge_with, output=args.out, ops_observe=args.ops_observe, branch=args.branch)
        if args.out:
            import shlex
            source = Path.cwd().resolve() == Path(__file__).resolve().parents[1] and Path("warden.ps1").is_file()
            installed = (os.name == "posix" and Path(__file__).resolve().parents[2]
                         == Path.home() / ".local/share/warden/releases")
            command = ("~/.local/share/warden/bin/warden" if installed else
                       r".\warden.ps1" if os.name == "nt" and source else
                       "python -m warden" if os.name == "nt" else "python3 -m warden")
            filename = ("'" + str(args.out).replace("'", "''") + "'" if os.name == "nt" else shlex.quote(str(args.out)))
            print(f"已新建 {args.out}，共 {len(draft['targets'])} 个项目。核对路径和策略后执行以下命令。")
            # A combined draft can inherit active external integrations. Preview only the new local target.
            check = "ops tick" if args.ops_observe and not args.merge_with else "maintain"
            print(f'{command} --config {filename} {check} --target {draft["targets"][-1]["id"]}')
            if args.ops_observe:
                print("新项目只读观察，不自动调用模型。请复核原项目权限并避免重复启动调度。")
        else:
            _print_json(draft)
        return 0
    if config_override is not None:
        if (args.command not in ("serve", "worker") or args.config != config_override.config_path
                or not config_override.unchanged()):
            raise ConfigChanged()
        cp = WardenControlPlane(config_override)
    else:
        if args.config is None and not Path("warden.config.yaml").is_file():
            raise ValueError("尚未登记项目。运行 warden start 试用临时示例，或 warden start PATH 只读接入本地 Git 仓库。")
        cp = WardenControlPlane.from_config_path(args.config)
    if args.command == "brief":
        from warden.start import brief
        _print_json(brief(cp.ops, args.target))
        return 0

    if args.command == "promotion":
        from warden.promotion import local_cli
        _print_json(local_cli(cp,args))
        return 0
    if args.command in ("ops", "worker", "jobs", "doctor"):
        from warden.ops.commands import dispatch
        result = dispatch(cp.ops, args)
        _print_json(result)
        if args.command == "worker" and result["job"] and result["job"]["status"] not in ("ready", "diagnosed"):
            return 1
        if args.command == "ops" and args.action == "tick":
            if any(r["status"] in ("error", "unconfigured", "unknown") for r in result["observations"]):
                return 2
        if args.command == "jobs" and args.action == "approve" and result["status"] != "succeeded":
            return 1
        return 0

    if args.command == "fleet":
        report = cp.fleet.summary()
        if args.json:
            _print_json(report)
        else:
            print(f"Warden · 本地快照 {report['fleet_health']} · {report['counts']['due']} 个到期")
            for row in report["projects"]:
                last = row["last"] or {}
                print(f"  {row['id']} [{row['status']}]  {row['action']}")
                if last:
                    print(f"    {last['change']} · {last['reason']} · 下次 {last['next_due_at']}")
        return 0

    if args.command == "report":
        brief = render_report(cp.fleet.summary())
        if args.out:
            write_new(cp.config.output_path(args.out), brief.encode("utf-8"))
            print(f"已保存巡检简报到 {args.out}")
        else:
            print(brief, end="")
        return 0

    if args.command == "maintain":
        result = cp.fleet.maintain(due_only=args.due_only, target_ids=args.target)
        if args.json:
            _print_json(result)
        else:
            for row in result["results"]:
                print(f"  {row['target_id']} [{row.get('status', row['execution_status'])}] {row.get('action', '')}")
                if row.get("reason"):
                    print(f"    {row['reason']} · 下次 {row['next_due_at']}")
            print(f"本轮 {result['execution_status']} · 已执行 {result['executed']} · 全部项目 {result['fleet_health']}")
        return result["exit_code"]

    if args.command == "github":
        telemetry = cp.read_github(args.target)
        _print_json(telemetry)
        return 0 if telemetry.get("complete") else 2

    if args.command == "status":
        targets = cp.list_targets()
        if args.json:
            print(json.dumps({"control_plane": cp.config.name, "targets": targets}, ensure_ascii=False, indent=2))
        else:
            print(f"Warden Control Plane ({cp.config.config_path})")
            for t in targets:
                print(f"  - {t['id']} ({t['repo_slug'] or 'local'}) | cached={t['status']} | "
                      f"simulation mode={t['effective_mode'] or '-'}")
        return 0

    if args.command == "audit":
        res = cp.run_audit(args.target)
        if args.json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            print(f"Target: {res['name']} ({res['repo_slug']}) | Source: {res['data_source']}")
            for g in res.get("gate_matrix", []):
                badge = g["status"].upper()
                print(f"  [{badge}] {g['label']}: {g['detail']}")
            s = res.get("summary", {})
            if res["available"]:
                print(f"Summary: {s['gates_passed']}/{s['gates_total']} applicable checks passed")
            else:
                print(f"[{res['error_code']}] {res['error']}")
            print(f"{res['maintenance']['status']} · {res['maintenance']['action']}")
        return res["exit_code"]

    if args.command == "gate-diff":
        target = cp.config.get_target(args.target)
        diff_text = args.patch.read_bytes().decode("utf-8")
        allow = [x.strip() for x in args.allow.split(",") if x.strip()]
        res = audit_unified_diff(
            diff_text,
            target.policy,
            repo_root=target.local_path if (target.local_path and target.local_path.is_dir()) else None,
            explicit_allow=allow,
            rfc_approved=args.rfc_approved,
        )
        if args.json:
            print(json.dumps(res.to_dict(), ensure_ascii=False, indent=2))
        else:
            for v in res.violations:
                print(f"[DENY] {v}")
            for w in res.warnings:
                print(f"[WARN] {w}")
            print(f"gate-diff: {'PASS' if res.ok else 'FAIL'} ({len(res.touched_files)} files)")
        return 0 if res.ok else 1

    if args.command == "triage":
        target = cp.config.get_target(args.target)
        pending = json.loads(args.input_json.read_text(encoding="utf-8"))
        faq_entries = []
        ext_faq = checked_path(cp.config.root_dir, target.triage.faq_index_path)
        loc_faq = checked_path(target.local_path, target.triage.faq_index_path) if target.local_path else None
        faq_file = ext_faq if ext_faq.is_file() else (loc_faq if (loc_faq and loc_faq.is_file()) else None)
        if faq_file is not None:
            raw_faq = json.loads(read_file(faq_file).decode("utf-8-sig"))
            faq_entries = raw_faq.get("entries", raw_faq) if isinstance(raw_faq, dict) else raw_faq
        plan = plan_triage_microbatch(
            pending,
            faq_entries=faq_entries,
            max_users=target.triage.max_users_per_batch,
            min_account_age_days=target.triage.min_account_age_days,
        )
        print(json.dumps(plan, ensure_ascii=False, indent=2))
        return 0

    if args.command == "ledger":
        _print_json(cp.ledger_status(args.target))
        return 0

    if args.command == "revocation":
        if args.rev_cmd == "selfcheck":
            check = cp.run_revocation_selfcheck(args.target)
            _print_json(check)
            return 0 if (check["verify_valid"]["verified"] and check["rollback_guard"]["blocked"]
                         and check["tamper_guard"]["blocked"]) else 1
        if args.rev_cmd == "keygen":
            priv, pub = generate_ed25519_keypair()
            write_new(cp.config.output_path(args.out_private_key), priv)
            print(json.dumps({"public_key_hex": pub.hex(), "private_key_file": str(args.out_private_key)}, indent=2))
            return 0
        if args.rev_cmd == "sign":
            target = cp.config.get_target(args.target)
            limit = target.sponsors.max_revocation_ttl_days
            lifetime = limit if args.ttl_days is None else args.ttl_days
            if not 1 <= lifetime <= limit:
                raise ValueError(f"ttl_days must be within 1..{limit}")
            priv = args.private_key.read_bytes()
            raw, sig, payload = build_and_sign_revocation(
                private_key_32b=priv,
                seq=args.seq,
                revoked=[{"id": r, "reason": "maintainer-revoked"} for r in args.revoke],
                ttl_days=lifetime,
                domain_prefix=target.sponsors.revocation_domain_prefix.encode("utf-8"),
            )
            p_json = cp.config.output_path(args.out_dir / "provider-revocations.json")
            p_sig = cp.config.output_path(args.out_dir / "provider-revocations.json.sig")
            if p_json.exists() or p_sig.exists():
                raise FileExistsError("Choose a fresh output directory for the signed pair")
            write_new(p_json, raw)
            write_new(p_sig, sig)
            print(json.dumps({"payload": payload, "json_path": str(p_json), "sig_path": str(p_sig)}, ensure_ascii=False, indent=2))
            return 0
        if args.rev_cmd == "verify":
            target = cp.config.get_target(args.target)
            pub_hex = args.public_key_hex or target.sponsors.revocation_public_key_hex
            res = verify_revocation_payload(
                args.payload.read_bytes(),
                args.sig.read_bytes(),
                public_key_hex=pub_hex,
                domain_prefix=target.sponsors.revocation_domain_prefix.encode("utf-8"),
                cached_seq=args.cached_seq,
                max_ttl_days=target.sponsors.max_revocation_ttl_days,
            )
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 0

    if args.command == "emit-thin":
        res = cp.emit_thin(args.target, args.out)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0

    if args.command == "serve":
        try:
            srv = create_server(cp, host=args.host, port=args.port)
        except OSError as exc:
            raise ValueError("无法监听所选端口。请先确认已有服务，或带 --port 0 使用空闲端口。") from exc
        actual_host, actual_port = srv.server_address[:2]
        term_handler = None
        if os.name == "posix" and threading.current_thread() is threading.main_thread():
            term_handler = signal.signal(signal.SIGTERM, signal.default_int_handler)
        try:
            if args.promotion or args.publish_target:
                from warden.promotion import setup
                setup(srv,args.publish_target or "")
            if args.watch:
                cp.watch.start()
            if args.ops:
                cp.ops.pump.start()
            print(f"Warden Control Plane listening on http://{actual_host}:{actual_port} "
                  f"(local watch {'on' if args.watch else 'off'})", flush=True)
            srv.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            srv.server_close()
            if term_handler is not None:
                signal.signal(signal.SIGTERM, term_handler)
        return 0

    return 1


def main(argv: list[str] | None = None, *, config_override=None) -> int:
    _configure_utf8_stdio()
    argv = sys.argv[1:] if argv is None else argv
    if not argv:
        print("Warden · 运行 warden start 试用临时示例，warden start PATH 观察本地 Git 仓库。")
        return 0
    try:
        args = build_parser().parse_args(argv)
    except _UsageError as exc:
        if "--json" in argv:
            # Parser messages may quote raw, unrecognized arguments. Avoid echoing input in JSON.
            _print_json({"exit_code": 2, "error": f"Invalid arguments. See {exc.parser.prog} --help"})
        else:
            exc.parser.print_usage(sys.stderr)
            print(f"{exc.parser.prog}: {exc}", file=sys.stderr)
        return 2
    try:
        return _run(args, config_override=config_override)
    except (OSError, ValueError, KeyError, ConfigChanged, InspectionBusy, LeaseLost,
            sqlite3.Error, OverflowError, RecursionError) as exc:
        message = str(exc)
        if isinstance(exc, InspectionBusy):
            message = "此项目正在巡检，请稍后查看结果。"
        elif isinstance(exc, LeaseLost):
            message = "巡检已过期，结果未写入。"
        if getattr(args, "json", False):
            _print_json({"exit_code": 2, "error": message})
        else:
            print(f"Warden: {message}", file=sys.stderr)
        return 2
