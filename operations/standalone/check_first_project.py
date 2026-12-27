"""Offline black-box exercise for an installed Warden wheel.

Uses a new disposable Git repo, no Git remote or model. Run with a trusted Python
installation containing Warden, or specify that interpreter with --python.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def check(ok, why):
    if not ok:
        raise RuntimeError(why)


def exercise(python, folder):
    work, target = folder / "control", folder / "sample-project"
    work.mkdir()
    target.mkdir()
    env = {k:v for k,v in os.environ.items() if not k.upper().startswith(
        ("GIT_", "GH_", "GITHUB_", "WARDEN_", "AVALON_", "PYTHON", "OPENAI_", "ANTHROPIC_"))}
    env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", GIT_TERMINAL_PROMPT="0",
               GIT_ALLOW_PROTOCOL="", GIT_ATTR_NOSYSTEM="1")

    def run(cwd, argv):
        proc = subprocess.run(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                              capture_output=True, timeout=90)
        check(proc.returncode == 0, f"{Path(argv[0]).name} failed at {argv[-1]} with exit {proc.returncode}")
        return proc.stdout.decode("utf8").strip()

    def git(*args):
        return run(target, ["git","-c","core.hooksPath="+os.devnull,"-c","core.autocrlf=false",
                         "-c","user.name=Local Example","-c","user.email=demo@example.invalid",*args])

    def app(*args):
        return run(work, [str(python),"-I","-B","-X","utf8","-m","warden",*args])

    def warden(*args):
        return json.loads(app("--config","test.json",*args))

    def commit(name, text):
        (target/name).write_text(text+"\n",encoding="utf-8")
        git("add","--",name)
        git("commit","-qm","Synthetic change to "+name)

    def signature():
        return (git("rev-parse","HEAD"),git("ls-files","--stage"),git("status","--porcelain","--ignored"),
                sorted((p.name,p.read_bytes()) for p in target.iterdir() if p.is_file()))

    def jobs():
        return warden("jobs","list","--target","demo-docs","--json")

    samples = []
    def tick(stage, expected):
        pre=signature()
        reply=warden("ops","tick","--force","--target","demo-docs")
        daily=next(r for r in reply["observations"] if r["name"]=="daily")
        items=jobs()
        check(signature()==pre, "Sample repo changed during observation")
        check(daily["status"]==expected, "Unexpected observation at "+stage)
        row=dict(stage=stage, status=expected, new_jobs=len(daily["new_jobs"]), counts=items["counts"])
        samples.append(row)
        return row

    version=app("--version")
    git("init","-q","--initial-branch=trunk")
    commit("guide.md","# Guide")
    commit("README.md","[Quickstart](guide.md)")
    initial=signature()
    app("init","--target",str(target),"--id","demo-docs","--branch","trunk","--ops-observe","--out","test.json")
    doctor=warden("doctor","--json")
    item,=doctor["projects"]
    check(item["mode"]=="observe" and not item["github"] and not item["triggers"] and not item["model"],
          "Unexpected default permissions")
    warden("maintain","--target","demo-docs","--json")
    check(signature()==initial, "Registration or maintenance changed the repo")
    check(tick("baseline","healthy")["new_jobs"]==0, "Unexpected initial tasks")
    commit("README.md","[Quickstart](docs/guide.md)")
    check(tick("broken","attention")["new_jobs"]==1, "Expected a single finding")
    check(tick("repeat","attention")["new_jobs"]==0, "Repeated identical input created a task")
    commit("note.txt","No change to documentation")
    unrelated=tick("unrelated_commit","attention")
    commit("README.md","[Quickstart](guide.md)")
    recovered=tick("fixed","healthy")
    for row in jobs()["jobs"]:
        check(row.get("observation") == "recovered", "Expected confirmed recheck before manual archive")
        check(row["origin"]=="daily" and row["target_id"]=="demo-docs" and row["status"]=="needs_review",
              "Review unexpected job before proceeding")
        warden("jobs","resolve",row["id"],"--decision","resolved","--note","Verified the synthetic link was repaired.")
    final=tick("confirmed","healthy")
    check(not final["counts"].get("needs_review") and final["new_jobs"]==0, "Follow-up still pending")
    return dict(version=version, steps=samples, mode="observe", target_unchanged_during_checks=True,
                new_job_on_unrelated_commit=bool(unrelated["new_jobs"]),
                pending_after_recovery=recovered["counts"].get("needs_review",0))


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--python", type=Path, default=Path(sys.executable))
    parser.add_argument("--require-one-incident", action="store_true",
                        help="Fail if an unrelated commit duplicates a still-open finding")
    opts=parser.parse_args()
    if not opts.python.is_absolute() or not opts.python.is_file():
        parser.error("Use the absolute path to a trusted Python with Warden installed.")
    with tempfile.TemporaryDirectory(prefix="warden-smoke-") as tmp:
        result=exercise(opts.python, Path(tmp).resolve())
        print(json.dumps(result,ensure_ascii=False,indent=2))
        if opts.require_one_incident and (result["new_job_on_unrelated_commit"]
                                         or result["pending_after_recovery"] > 1):
            sys.exit(2)
