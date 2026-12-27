"""Explicit, local operator CLI. Routine status reads never contact a provider."""
from __future__ import annotations

import getpass
import os
from pathlib import Path
import signal
import sys


def register(sub):
    doctor = sub.add_parser("doctor", help="核对运行环境、项目授权与心跳，不启动 Agent。")
    doctor.add_argument("--json", action="store_true")
    worker = sub.add_parser("worker", help="运行工程执行器，仅领取已授权的队列任务。")
    worker.add_argument("--once", action="store_true")
    worker.add_argument("--target")
    worker.add_argument("--json", action="store_true")
    op = sub.add_parser("ops", help="单次采集、初始化操作员或查阅项目档案。")
    branch = op.add_subparsers(dest="action", required=True)
    tick = branch.add_parser("tick", help="同步到期数据源并登记任务。")
    tick.add_argument("--target")
    tick.add_argument("--force", action="store_true", help="提前复查，不覆盖 GitHub 限流。")
    branch.add_parser("init-owner", help="仅创建一次本机操作员密钥，不输出密钥内容。")
    branch.add_parser("dossier").add_argument("--target", required=True)
    note = branch.add_parser("note")
    note.add_argument("--target", required=True)
    note.add_argument("--note", required=True)
    jobs = sub.add_parser("jobs", help="真实任务、回执、人工确认和导出。")
    branches = jobs.add_subparsers(dest="action")
    view = branches.add_parser("list")
    view.add_argument("--target")
    view.add_argument("--limit", type=int, default=60)
    view.add_argument("--before", type=int)
    view.add_argument("--json", action="store_true")
    add = branches.add_parser("add", help="创建诊断、方案或有验收标准的候选修改。")
    add.add_argument("--target", required=True)
    add.add_argument("--kind", required=True, choices=("diagnose", "plan", "patch"))
    add.add_argument("--title", required=True)
    add.add_argument("--context", default="")
    add.add_argument("--accept", default="")
    add.add_argument("--path", action="append", dest="paths")
    add.add_argument("--parent", default="")
    add.add_argument("--priority", type=int, default=60)
    for action in ("pause", "resume"):
        branches.add_parser(action).add_argument("--target", required=True)
    for action in ("show", "cancel", "retry", "reject", "resolve", "export", "approve"):
        command = branches.add_parser(action)
        command.add_argument("job")
        if action == "export":
            command.add_argument("--out", required=True, type=Path)
        if action == "approve":
            command.add_argument("--confirm", required=True, help="一次性确认单的完整指纹。")
        if action == "resolve":
            command.add_argument("--decision", default="resolved", choices=("accepted", "declined", "resolved"))
            command.add_argument("--note", required=True)
    propose = branches.add_parser("propose", help="针对已登记的持续故障申请一次固定操作。")
    propose.add_argument("--target", required=True)
    propose.add_argument("--service", required=True)
    propose.add_argument("--action", choices=("restart", "deploy", "rollback"), dest="operation", required=True)


def dispatch(ops, args):
    from . import approvals
    if args.command == "doctor":
        return ops.doctor()
    if args.command == "worker":
        from .worker import Worker
        w = Worker(ops)
        def stop(*_):
            w.stop.set()
        old = {}
        try:
            for sig in (signal.SIGINT, signal.SIGTERM):
                old[sig] = signal.signal(sig, stop)
            return {"job": w.run(args.target, once=args.once)}
        finally:
            for sig, handler in old.items():
                signal.signal(sig, handler)
    action = args.action
    if args.command == "ops":
        if action == "tick":
            return {"observations": ops.pump.tick(args.target, args.force)}
        if action == "dossier":
            return ops.dossier(args.target)
        if action == "note":
            return ops.remember(args.target, args.note)
        if action == "init-owner":
            return approvals.initialize(ops.config)
    if action is None:
        return ops.dashboard()
    if action == "list":
        return ops.dashboard(args.target, args.limit, args.before)
    if action == "show":
        return ops.queue.get(args.job)
    if action == "add":
        return ops.add(args.target, args.kind, args.title, context=args.context, accept=args.accept,
                       paths=args.paths, priority=args.priority, parent=args.parent)
    if action in ("pause", "resume"):
        ops.target(args.target)
        return ops.queue.pause(args.target, action == "pause")
    if action == "retry":
        return ops.retry(args.job)
    if action == "cancel":
        return ops.queue.cancel(args.job)
    if action == "resolve":
        tid = ops.queue.get(args.job)["target_id"]
        return ops.remember(tid, args.note, job_id=args.job, decision=args.decision)
    if action == "export":
        return ops.export(args.job, args.out)
    if action == "propose":
        return approvals.propose(ops, args.target, args.service, args.operation)
    if action == "reject":
        return approvals.reject(ops, args.job)
    if action == "approve":
        token = os.environ.get("WARDEN_OPERATOR_TOKEN")
        if not token and sys.stdin.isatty():
            token = getpass.getpass("操作员密钥（不回显） ")
        return approvals.approve(ops, args.job, args.confirm, token)
    raise ValueError("未知的运维操作")
