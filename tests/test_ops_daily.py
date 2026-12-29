"""Offline daily observations through the persistent queue and candidate checks."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import call, patch

from warden.control_plane import WardenControlPlane
from warden.ops import daily, github
from warden.ops.engineering_source import Source
from warden.ops.runtime import Operations
from warden.ops.worker import Worker


SHA = "a" * 40
DOC = "docs/start/index.md"
GUIDE = "docs/manual/guide.md"
NPM = "client/package.json"
PYPI = "server/requirements-dev.txt"
DEPS = [
    dict(registry="npm", package="widget", file=NPM),
    dict(registry="pypi", package="demo-lib", file=PYPI),
]


class DailyTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.config = root / "fixture.json"
        self.repo = root / "repo"
        (self.repo / ".git").mkdir(parents=True)
        for name in ("socket.getaddrinfo", "socket.socket", "warden.ops.notify.send_notice"):
            guard = self.enterContext(patch(name, side_effect=AssertionError(name)))
            self.addCleanup(guard.assert_not_called)
        self.agent = self.enterContext(patch("warden.ops.engineering.invoke"))
        self.latest = self.enterContext(patch.object(daily, "_latest"))
        # Both readers see the same synthetic commit. Only git diff --no-index
        # runs, over the two disposable snapshots created by the real worker.
        self.files = {}
        commit = SimpleNamespace(files=self.files, text=self.files.__getitem__)
        self.enterContext(patch.object(daily, "Commit", return_value=commit))
        self.head = self.enterContext(patch.object(daily, "local_head", return_value=SHA))
        self.enterContext(patch.object(Source, "head", return_value=SHA))
        self.extract = self.enterContext(patch.object(
            Source, "extract", side_effect=lambda sha, names: {p: self.files[p] for p in names}))
        self.link = self.enterContext(patch.object(Source, "require_link_fix"))

    def open_ops(self):
        return Operations(WardenControlPlane.from_config_path(self.config))

    def register(self, files, *, automatic=True, mixed=False):
        self.files.update(files)
        deps = [d for d in DEPS if d["file"] in files]
        paths = [DOC] + [d["file"] for d in deps]
        engine = dict(patch_paths=paths, test_argv=["warden-daily"])
        if mixed:
            paths.append("locales/zh.json")
            engine.update(context_paths=["locales/en.json"], test_argv=["warden-json-parity", "locales/en.json"])
        project = dict(mode="patch", daily=True, triggers=["daily"] if automatic else [],
                       engineering=engine, dependencies=deps)
        settings = dict(enabled=True, projects={"sample": project})
        target = dict(id="sample", local_path="repo", policy=dict(layer_a=paths))
        control = dict(operations=settings, state_dir="state")
        config = dict(schema_version=1, targets=[target], control_plane=control)
        self.config.write_text(json.dumps(config), encoding="utf-8")
        self.ops = self.open_ops()

    def observe(self, body, guide=None):
        files = {DOC: body}
        if guide is not None:
            files[GUIDE] = guide
        self.register(files, automatic=False)
        config = json.loads(self.config.read_text(encoding="utf-8"))
        projects = config["control_plane"]["operations"]["projects"]
        projects["sample"] = dict(mode="observe", daily=True, triggers=[])
        self.config.write_text(json.dumps(config), encoding="utf-8")
        self.ops = self.open_ops()

    def rescan(self):
        return self.ops.pump.sample("sample", "daily", force=True)

    def test_link_identity_and_history_survive_refresh_reopen_and_recurrence(self):
        self.observe("[old](x.md?token=NEVERSTORE) [also](./x.md#header)")
        first, = self.rescan()["new_jobs"]
        self.assertNotIn("NEVERSTORE", json.dumps(self.ops.queue.get(first)))
        self.files[DOC] = "Intro\n\n[old](x.md)"
        self.head.return_value = "b" * 40
        self.ops = self.open_ops()
        self.assertEqual(self.rescan()["new_jobs"], [])
        self.assertEqual(self.rescan()["new_jobs"], [])
        job = self.ops.queue.get(first)
        self.assertEqual(job["base_sha"], SHA)
        self.assertEqual(job["evidence"]["latest_sha"], "b" * 40)
        self.assertEqual(job["evidence"]["observations"], 2)
        self.assertEqual(job["evidence"]["latest_line"], 3)
        self.files[DOC] = "fixed"
        self.head.return_value = "c" * 40
        self.assertEqual(self.rescan()["status"], "healthy")
        job = self.ops.queue.get(first)
        self.assertEqual((job["status"], job["observation"]), ("needs_review", "recovered"))
        self.head.return_value = SHA
        self.files[DOC] = "[old](x.md)"
        again, = self.rescan()["new_jobs"]
        self.assertNotEqual(first, again)
        self.ops.remember("sample", "Reviewed explicitly", job_id=again, decision="resolved")
        self.head.return_value = "d" * 40
        self.assertEqual(self.rescan()["new_jobs"], [])
        self.assertEqual(self.ops.queue.get(again)["status"], "archived")
        self.agent.assert_not_called()

    def legacy_job(self, count=1):
        old = daily.digest("daily", SHA, [f"{DOC} 有 {count} 处相对链接失效"])
        with self.ops.queue.transaction() as (db, now):
            job, _ = self.ops.queue.insert(db, now, target_id="sample", event=old,
                                           origin="daily", kind="diagnose", base_sha=SHA,
                                           title="检查文档链接和依赖更新", status="needs_review")
            db.execute("INSERT INTO ops_sources(binding,name,state) VALUES(?,?,?)",
                       (self.ops.keys["sample"], "daily", json.dumps({"base_sha": SHA})))
        return job["id"]

    def test_upgrade_reuses_only_one_verified_same_commit_observation(self):
        self.observe("[a](x.md)")
        original = self.legacy_job()
        self.assertEqual(self.rescan()["new_jobs"], [])
        self.assertEqual(self.ops.queue.get(original)["observation"], "open")
        self.head.return_value = "b" * 40
        self.assertEqual(self.rescan()["new_jobs"], [])
        self.files[DOC] = ""
        self.assertEqual(self.rescan()["new_jobs"], [])
        self.assertEqual(self.ops.queue.get(original)["observation"], "recovered")

    def test_upgrade_does_not_infer_a_match_across_commits_or_grouped_findings(self):
        self.observe("[a](x.md) [b](y.md)")
        original = self.legacy_job(2)
        self.assertEqual(len(self.rescan()["new_jobs"]), 2)
        self.assertNotIn("observation", self.ops.queue.get(original))

    def test_upgrade_never_equates_a_changed_baseline_to_an_old_issue(self):
        self.observe("[a](x.md)")
        original = self.legacy_job()
        self.head.return_value = "b" * 40
        self.assertEqual(len(self.rescan()["new_jobs"]), 1)
        self.assertNotIn("observation", self.ops.queue.get(original))

    def test_same_missing_link_in_two_documents_opens_two_tickets(self):
        self.observe("[shared](../shared/missing.md)", "[shared](../shared/missing.md)")
        jobs = self.rescan()["new_jobs"]
        self.assertEqual(len(jobs), 2)
        by_doc = {self.ops.queue.get(job)["title"].split(" · ")[0]: job for job in jobs}
        self.assertEqual(set(by_doc), {DOC, GUIDE})
        self.assertEqual(self.rescan()["new_jobs"], [])
        self.files[DOC] = "fixed"
        self.assertEqual(self.rescan()["new_jobs"], [])
        self.assertEqual(self.ops.queue.get(by_doc[DOC])["observation"], "recovered")
        self.assertEqual(self.ops.queue.get(by_doc[GUIDE])["observation"], "open")
        self.agent.assert_not_called()

    def test_two_destinations_partial_check_missing_document_and_old_cursor(self):
        self.observe("[a](x.md) [b](y.md)")
        a, b = self.rescan()["new_jobs"]
        self.files.clear()
        self.rescan()
        self.assertEqual(self.ops.queue.get(a)["observation"], "open")
        self.files.update({f"docs/z{i}.md": "" for i in range(42)})
        self.files[DOC] = "[b](y.md)"
        self.assertEqual(self.rescan()["status"], "partial")
        self.assertEqual(self.ops.queue.get(a)["observation"], "open")
        with patch.object(daily, "local_head", side_effect=ValueError("unavailable")):
            self.assertEqual(self.rescan()["status"], "error")
        self.files.clear()
        self.files[DOC] = "[b](y.md)"
        self.assertEqual(self.rescan()["new_jobs"], [])
        self.assertEqual(self.ops.queue.get(a)["observation"], "recovered")
        self.assertEqual(self.ops.queue.get(b)["observation"], "open")

    def exercise(self, proof, old, new):
        path = proof["file"]
        original = self.files[path]
        line = original[:original.index(old)].count("\n") + 1
        self.latest.return_value = proof["new"]
        sample = self.ops.pump.sample("sample", "daily")
        self.assertEqual(sample["status"], "attention", sample)
        job_id, = sample["new_jobs"]
        queued = self.ops.queue.get(job_id)
        self.assertEqual((queued["origin"], queued["kind"], queued["status"]), ("daily", "patch", "queued"))
        self.assertEqual((queued["base_sha"], queued["paths"]), (SHA, [path]))
        self.agent.assert_not_called()

        self.agent.side_effect = [
            dict(summary="更新指定项。", evidence=[dict(path=path, line=line, quote=old)],
                 edits=[dict(path=path, before=old, after=new)]),
            dict(summary="无额外改动。", evidence=[dict(path=path, line=line, quote=new)], decision="approve"),
        ]
        worker_ops = self.open_ops()
        self.assertIsNone(worker_ops.pump.sample("sample", "daily"))
        result = Worker(worker_ops).once()
        self.assertEqual((result["id"], result["status"]), (job_id, "ready"), result)
        self.extract.assert_called_once_with(SHA, {path})
        self.assertEqual([c.args[1] for c in self.agent.call_args_list], ["writing", "reviewing"])
        record = self.ops.queue.get(job_id, include_patch=True)
        evidence = record["evidence"]
        self.assertEqual(evidence["daily_check"], proof)
        baseline = evidence["baseline"]
        self.assertEqual((baseline["profile"], baseline["failures"]), ("warden-daily-" + proof["kind"], 1))
        self.assertEqual(evidence["candidate"], dict(baseline, failures=0))
        self.assertEqual(evidence["review"]["decision"], "approve")

        out = self.config.parent / "candidate.patch"
        receipt = self.ops.export(job_id, out)
        self.assertEqual(receipt["sha256"], hashlib.sha256(out.read_bytes()).hexdigest())
        self.assertEqual(out.read_bytes(), record["patch"].encode())
        changes = [s for s in record["patch"].splitlines(keepends=True)
                   if s.startswith(("+", "-")) and not s.startswith(("+++", "---"))]
        before = original.splitlines(keepends=True)[line - 1]
        self.assertEqual(changes, ["-" + before, "+" + before.replace(old, new)])
        self.assertFalse((self.repo / path).exists())
        self.assertEqual(worker_ops.pump.sample("sample", "daily", force=True)["new_jobs"], [])
        self.assertIsNone(Worker(worker_ops).once())

    def test_nested_link_uses_relative_destination_and_preserves_label(self):
        old, new = "moved/guide.md", "../manual/guide.md"
        self.register({DOC: "# 入门\r\n阅读 [详细指南](moved/guide.md)。\r\n", GUIDE: "# 指南\n"})
        self.exercise(dict(kind="markdown", file=DOC, old=old, new=new), old, new)
        self.link.assert_called_once_with(SHA, "docs/start/moved/guide.md", GUIDE)
        self.latest.assert_not_called()

    def test_npm_dev_dependency_preserves_other_occurrences_of_same_version(self):
        self.register({NPM: '{\n  "version": "1.9.4",\n  "devDependencies": '
                            '{"widget" : "1.9.4", "other": "1.9.4"}\n}\n'})
        self.exercise(dict(DEPS[0], kind="dependency", old="1.9.4", new="1.10.0"),
                      '"widget" : "1.9.4"', '"widget" : "1.10.0"')
        self.assertEqual(self.latest.call_args_list, [call("npm", "widget")] * 2)

    def test_daily_reminds_about_old_work_without_another_model_call(self):
        self.register({DOC: "All good."})
        with self.ops.queue.transaction() as (db, now):
            self.ops.queue.insert(db, now - 9 * 86400, target_id="sample", origin="manual",
                                  kind="diagnose", title="previous", event="prior", status="needs_review")
        report = self.ops.pump.sample("sample", "daily")
        self.assertEqual((report["status"], report["new_jobs"]), ("attention", []))
        self.assertEqual(self.ops.queue.dashboard()["sources"][0]["evidence"]["older_than_seven_days"],
                         {"needs_review": 1})
        self.agent.assert_not_called()

    def test_github_visibility_change_stops_before_review_session(self):
        self.register({NPM: '{"dependencies":{"widget":"1.2.3"}}\n'})
        cfg = json.loads(self.config.read_text("utf-8"))
        cfg["targets"][0]["repo_slug"] = "demo/isolated"
        cfg["control_plane"]["operations"]["projects"]["sample"]["github"] = {"sync_source": False}
        self.config.write_text(json.dumps(cfg), encoding="utf-8")
        self.ops = self.open_ops()
        state = {"head_sha": SHA, "repo_id": 14, "visibility": "public"}
        result = dict(state=state, status="ok", summary="ok", events=[], **state)
        self.latest.return_value = "1.2.4"
        with patch.object(github, "poll", return_value=result), patch.object(github, "verify_head"):
            self.ops.pump.sample("sample", "github")
            job_id, = self.ops.pump.sample("sample", "daily")["new_jobs"]
        self.agent.return_value = dict(summary="Update", evidence=[dict(path=NPM, line=1, quote="1.2.3")],
                                       edits=[dict(path=NPM, before="1.2.3", after="1.2.4")])
        def recheck(*args, **kwargs):
            if self.agent.called:
                raise github.GitHubError("visibility_changed")
        with patch.object(github, "verify_head", side_effect=recheck):
            outcome = Worker(self.open_ops()).once()
        self.assertEqual((outcome["status"], outcome["code"]), ("stale", "visibility_changed"), outcome)
        self.agent.assert_called_once()
        self.assertEqual(self.agent.call_args.args[1], "writing")
        self.assertFalse(self.ops.queue.get(job_id, include_patch=True)["patch"])

    def test_pypi_zero_major_patch_preserves_crlf_case_comments_and_spaces(self):
        self.register({PYPI: "# 0.9.9\r\n\r\n  Demo-Lib==0.9.9  \r\nother==0.9.9\r\n"})
        self.exercise(dict(DEPS[1], kind="dependency", old="0.9.9", new="0.9.10"),
                      "Demo-Lib==0.9.9", "Demo-Lib==0.9.10")
        self.assertEqual(self.latest.call_args_list, [call("pypi", "demo-lib")] * 2)

    def inspect(self):
        return daily.inspect_commit(*self.ops.target("sample"), SHA)

    def test_examples_external_links_images_anchors_and_existing_directories_are_ignored(self):
        self.register({DOC: "[外部](https://example.invalid/a) ![图](missing.png) [本页](#here)\n"
                            "[目录](../manual/) [章节](../manual/guide.md#page)\n"
                            "```md\n[示例](missing.md)\n```\n", GUIDE: ""})
        result = self.inspect()
        self.assertEqual((result["status"], result["events"]), ("healthy", []))

    def test_multiple_destinations_or_nonexact_links_never_create_patch_jobs(self):
        self.register({GUIDE: ""})
        for body, duplicate in (("[指南](old/guide.md)", True), ("[指南](old/guide.md#part)", False),
                                ("[指南](old/guide.md?x)", False), ("[一](guide.md) [二](guide.md)", False)):
            with self.subTest(body=body):
                self.files[DOC] = body
                if duplicate:
                    self.files["docs/other/guide.md"] = ""
                else:
                    self.files.pop("docs/other/guide.md", None)
                event, = self.inspect()["events"]
                self.assertFalse(event.get("patchable"))
                self.assertFalse(event.get("rule"))

    def test_major_and_zero_minor_changes_only_queue_a_diagnosis(self):
        self.register({NPM: '{"dependencies":{"widget":"1.9.4"}}', PYPI: "demo-lib==0.9.9\n"})
        self.latest.side_effect = lambda registry, package: {"npm": "2.0.0", "pypi": "0.10.0"}[registry]
        job_id, = self.ops.pump.sample("sample", "daily")["new_jobs"]
        job = self.ops.queue.get(job_id)
        self.assertEqual((job["kind"], job["status"], job["paths"]), ("diagnose", "queued", []))
        for version in ("2.0.0", "0.10.0"):
            self.assertIn(version, job["context"])
        self.agent.assert_not_called()

    def test_unchanged_or_older_registry_versions_produce_no_work(self):
        self.register({NPM: '{"dependencies":{"widget":"1.10.0"}}', PYPI: "demo-lib==1.9.9\n"})
        self.latest.return_value = "1.9.9"
        result = self.inspect()
        self.assertEqual((result["status"], result["events"]), ("healthy", []))
        self.assertEqual(len(result["evidence"]["versions"]), 2)

    def test_noncanonical_or_duplicate_pins_skip_registry_lookup(self):
        self.register({NPM: "{}", PYPI: ""})
        for npm, pypi in (
            ('{"dependencies":{"widget":"01.2.3"}}', "demo-lib==1.02.3\n"),
            ('{"dependencies":{"widget":"1.2.3-rc.1"}}', "demo-lib>=1.2.3\n"),
            ('{"dependencies":{"widget":"1.2.3"},"devDependencies":{"widget":"1.2.3"}}',
             "demo-lib==1.2.3\r\nDemo-Lib==1.2.3\r\n"),
        ):
            with self.subTest(npm=npm, pypi=pypi):
                self.files.update({NPM: npm, PYPI: pypi})
                result = self.inspect()
                self.assertEqual(result["status"], "partial")
                self.assertEqual(result["evidence"]["unverified"], 2)
                self.assertEqual(result["events"], [])
        self.latest.assert_not_called()

    def test_invalid_pins_and_lookup_failure_are_partial_without_leaking_errors(self):
        self.register({NPM: '{"dependencies":{"widget":"^1.2.3"}}', PYPI: "demo-lib==1.0.1\n"})
        self.latest.side_effect = TimeoutError("private registry detail")
        result = self.inspect()
        self.latest.assert_called_once_with("pypi", "demo-lib")
        self.assertEqual((result["status"], result["evidence"]["unverified"], result["events"]), ("partial", 2, []))
        self.assertNotIn("private registry detail", str(result))

    def test_mixed_profile_never_grants_manifest_scope_to_manual_tasks(self):
        self.register({NPM: "{}", PYPI: ""}, mixed=True)
        for path in (NPM, PYPI):
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.ops.add("sample", "patch", "每日更新", accept="只改版本", paths=[path])
        other = dict(DEPS[0], kind="dependency", package="other", old="1.0.0", new="1.0.1")
        with self.assertRaises(ValueError):
            self.ops.check_scope("sample", "patch", [NPM], other)
        job = self.ops.add("sample", "patch", "补齐译文", accept="键名一致")
        self.assertEqual(job["paths"], ["locales/zh.json"])
        self.assertEqual(self.ops.queue.dashboard()["counts"], {"queued": 1})

    def test_observation_without_trigger_cannot_start_worker(self):
        self.register({DOC: "[指南](old/guide.md)", GUIDE: ""}, automatic=False)
        job_id, = self.ops.pump.sample("sample", "daily")["new_jobs"]
        self.assertEqual(self.ops.queue.get(job_id)["status"], "needs_review")
        self.assertIsNone(Worker(self.ops).once())
        self.agent.assert_not_called()

    def test_drift_after_sampling_disarms_queued_dependency_update(self):
        self.register({NPM: '{"dependencies":{"widget":"1.0.1"}}'})
        self.latest.return_value = "1.0.2"
        job_id, = self.ops.pump.sample("sample", "daily")["new_jobs"]
        self.head.return_value = "b" * 40
        result = Worker(self.open_ops()).once()
        self.assertEqual((result["id"], result["status"], result["patch_size"]), (job_id, "stale", 0))
        self.extract.assert_not_called()
        self.agent.assert_not_called()

    def test_retry_of_rejected_daily_candidate_keeps_original_rule(self):
        self.register({PYPI: "demo-lib==1.2.3\n"})
        self.latest.return_value = "1.3.0"
        job_id, = self.ops.pump.sample("sample", "daily")["new_jobs"]
        self.agent.side_effect = [
            dict(summary="更新版本。", evidence=[dict(path=PYPI, line=1, quote="1.2.3")],
                 edits=[dict(path=PYPI, before="1.2.3", after="1.3.0")]),
            dict(summary="需再次核对。", evidence=[dict(path=PYPI, line=1, quote="1.3.0")], decision="revise"),
        ]
        result = Worker(self.ops).once()
        self.assertEqual((result["status"], result["code"], result["patch_size"]),
                         ("needs_review", "review_not_approved", 0))
        self.assertEqual(self.agent.call_count, 2)
        self.assertIsNone(self.ops.queue.claim())
        retry = self.ops.retry(job_id)
        claimed = self.open_ops().queue.claim()
        self.assertEqual((claimed["id"], claimed["parent"], claimed["base_sha"]), (retry["id"], job_id, SHA))
        self.assertEqual(claimed["rule"], dict(DEPS[1], kind="dependency", old="1.2.3", new="1.3.0"))
        self.latest.assert_called_once_with("pypi", "demo-lib")
