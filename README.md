# Warden

**You shipped the release. Did the post go live?**

Warden is a local console for solo developers. Track a broken link across commits, then keep each release's drafts, media and publication receipts next to the project.

[Download Alpha 2](https://github.com/avalon-relaydesk/warden/releases/tag/v0.4.0-alpha.2) · [Watch the demo](https://avalon-relaydesk.github.io/warden/) · [Publishing guide](docs/publishing/README.md) · [简体中文](README.zh-CN.md)

[![Did it go live? See the release campaign in Warden Alpha 2.](https://avalon-relaydesk.github.io/warden/alpha2/cover-en.jpg)](https://avalon-relaydesk.github.io/warden/)

## New in Alpha 2

Open a composer and the draft stays pending. Record a published link and Warden locks the entry against a second send. If a delivery is uncertain, check the platform before trying again.

Choose from 22 web destinations. You finish the submission on each site. Two optional clients can submit directly to X or YouTube with your own developer app and explicit confirmation. Both are off by default and have only been tested against simulated responses. Platform access, costs and quotas vary.

## Try it with a disposable repository

You need **Git and Python 3.12+**. The demo runs locally without a GitHub token, an AI account or Avalon. The console is currently in Chinese. The CLI can print a JSON summary with English field names.

```sh
git clone --single-branch https://github.com/avalon-relaydesk/warden.git
cd warden
python -m warden start --once
```

Look for `"needs_review": 1` and `"queued": 0`. The demo created a temporary Git repository with a broken Markdown link. It recorded one task and queued no model work. The demo cleans up its temporary files on normal exit.

To see the console, run `python -m warden start` and open the loopback URL printed in your terminal. Follow the demo ticket without unlocking the console.

| Step | Look for | What to do |
| --- | --- | --- |
| 1. Worktree overview | **项目巡检** | The worktree can pass (**通过**) while one task still needs review (**1 项待人工处理**). Select **查看任务队列** (View task queue). |
| 2. Job queue | **任务队列** | Open the row starting with **文档相对链接失效** (broken relative link). |
| 3. Read-only receipt | **任务回执** | Check **待复核** (needs review) and **执行时间线** (timeline). Select **关闭** (Close) to return to the queue. |

Stop the server with Ctrl+C. Closing the browser leaves it running.

### Install the released wheel

In an activated virtual environment, install the [published build](https://github.com/avalon-relaydesk/warden/releases/tag/v0.4.0-alpha.2) and choose a local repository with at least one commit.

```sh
python -m pip install --no-deps https://github.com/avalon-relaydesk/warden/releases/download/v0.4.0-alpha.2/warden_control_plane-0.4.0a2-py3-none-any.whl
warden start /path/to/your/repo
```

Point Warden at the root of a local Git working tree. The first run is read-only. History lives under `~/.warden/projects/`, separate from the project. Reopen the same path and branch to resume. Switching branches gives you a separate history.

## What happens after the first alert?

A README links to `docs/guide.md`, which does not exist. You commit a change to `note.txt`. The README is still broken. Should you get a second ticket?

| Step in the local replay | New tickets | What you see |
| --- | ---: | --- |
| Start with a working link | 0 | Healthy |
| Commit the broken link | 1 | One task needs review |
| Recheck the same commit | 0 | The task stays open |
| Commit an unrelated note | 0 | New evidence on the same task |
| Commit a fix and recheck | 0 | Recovered, awaiting confirmation |
| Confirm the outcome | 0 | One archived task |

The ticket press in the [original walkthrough](https://github.com/avalon-relaydesk/warden/releases/download/v0.4.0-alpha.1/guide-en.mp4) illustrates this sequence. The console screenshots and counts come from a local test using synthetic files. To repeat the six steps, install the wheel in a virtual environment, then run this command from the source checkout.

```sh
python operations/standalone/check_first_project.py --require-one-incident
```

The replay creates its own project on a `trunk` branch and explicitly simulates the maintainer's final decision. The [test script](operations/standalone/check_first_project.py) checks that observation leaves the working tree and Git index unchanged.

In observe mode the same missing destination in the same document is tracked across unrelated commits. Warden checks up to 40 committed Markdown files at the root and under `docs/`, and records up to 100 distinct broken links per scan. It never follows the links over the network. A partial scan, an unreadable file or a missing document cannot prove recovery.

## Try the campaign workflow without a social account

After installing the wheel, work in an empty directory outside your Git projects. Substitute a real local repository path. If you already have a registry, use it in the second command.

```sh
warden init --target /path/to/your/repo --id sample --out launch.json
warden --config launch.json serve --promotion --port 0
```

Open the printed address. Choose **推广发布** (Publishing), then **新建计划** (New campaign). Pick X, save a test sentence and confirm its review. Change one word and save again. The draft now needs review again. You can stop here without opening any external site.

The [publishing guide](docs/publishing/README.md) covers bilingual drafts, attachments, author-only communities, calendar reminders, evidence exports and opt-in official APIs.

## Watch two projects together

Run these commands in a private directory outside both repositories. Set the two paths and branches to match your projects. Each registration creates a new file for you to review.

```sh
warden init --target /path/to/notes --id notes --ops-observe --branch trunk --out warden.local.json
warden init --target /path/to/app --id app --ops-observe --branch main --merge-with warden.local.json --out warden.local-team.json
warden --config warden.local-team.json serve --ops --port 0
```

The overview separates worktree checks from pending decisions. A project can pass its checks while a ticket still awaits human review. To inspect a project from another terminal, use the same working directory and configuration.

```sh
warden --config warden.local-team.json ops tick --target notes --force
warden --config warden.local-team.json jobs list --target notes --json
warden --config warden.local-team.json brief --target notes --json
```

The `brief` command reads a bounded snapshot without starting a scan. It includes a project ID, six job counts and observation times. It excludes code, paths and job descriptions. [Host interface](docs/HOSTS.md) · [Disabled configuration example](examples/warden.example.yaml)

## Scope of this Alpha

Windows and Linux are tested. The local console is intended for loopback use. Registration, remote reads, model work and service operations have separate permissions. The default demo does not install a background service, run an agent, push changes or merge pull requests.

Optional features include [GitHub observation](docs/architecture/GITHUB_SYNC.md), [service checks](docs/architecture/SERVICE_OPS.md) and [supervised patch proposals](docs/architecture/ENGINEERING_RUNNER.md). These advanced guides are in Chinese. Review costs, permissions and isolation before enabling any external integration. The budget simulation does not cap real model charges.

## Help improve Warden

Did the demo show one pending item? If you had to guess what to do next, [tell us which step was unclear](https://github.com/avalon-relaydesk/warden/issues/new/choose). English and Chinese are both welcome. Please share only synthetic examples.

[Good first issues](https://github.com/avalon-relaydesk/warden/issues?q=is%3Aissue%20is%3Aopen%20label%3A%22good%20first%20issue%22) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Support](SUPPORT.md) · [Build and test](docs/RELEASING.md) · [Changelog](CHANGELOG.md)

## License

Warden is distributed under [GNU AGPL-3.0-or-later](LICENSE). See [NOTICE](NOTICE) and [third-party notices](THIRD_PARTY.md). If you modify Warden and let users interact with it remotely, provide those users a prominent way to obtain the corresponding source for the running version. The source link in the console must match the build you deploy.
