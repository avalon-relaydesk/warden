"""Compare Warden's existing source release manifest with a local Git commit.

No calls to remotes, writes, credentials, project scans or imports of target code.
Run from a trusted Warden source checkout, before building a public candidate.
"""
import argparse
import ast
from collections import Counter
import json
from pathlib import Path, PurePosixPath
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]


def git(*args):
    return subprocess.run(["git", "-C", str(ROOT), *args], check=True, capture_output=True,
                          stdin=subprocess.DEVNULL, timeout=30).stdout


def release_files():
    """Read the literal allowlist without executing a build script."""
    builder = ROOT / "scripts/build_release.py"
    if builder.resolve() != builder:
        raise ValueError("Unexpected builder location")
    module = ast.parse(builder.read_text(encoding="utf-8-sig"))
    assigned = [n for n in module.body if isinstance(n, ast.Assign) and
                any(isinstance(t, ast.Name) and t.id == "_GROUPS" for t in n.targets)]
    if len(assigned) != 1:
        raise ValueError("Review the changed release manifest format")
    groups = ast.literal_eval(assigned[0].value)
    files = [prefix + name for prefix, names in groups.items() for name in names.split()]
    if not files or len(set(files)) != len(files):
        raise ValueError("Missing or duplicate release inputs")
    for name in files:
        p = PurePosixPath(name)
        if (p.is_absolute() or p.as_posix() != name or "\\" in name or ":" in name
                or any(part in ("..", ".git", ".warden-state", ".build-warden") for part in p.parts)):
            raise ValueError("Unexpected manifest entry")
    return sorted(files)


def collect():
    revision = git("rev-parse", "--verify", "HEAD").decode().strip()
    files = release_files()
    tree = {}
    records = git("ls-tree", "-rz", "--full-tree", revision).split(b"\0")
    for row in records:
        if not row:
            continue
        info, name = row.split(b"\t", 1)
        mode, kind, blob = info.split()
        if kind != b"blob" or mode not in (b"100644", b"100755"):
            raise ValueError("Unexpected non-regular Git entry")
        tree[name.decode("utf8")] = blob.decode()
    absent, different, unavailable, mentions, same = [], [], [], [], []
    for name in files:
        path = ROOT / name
        if (path.resolve() != path or not path.is_file() or path.stat().st_nlink != 1
                or path.stat().st_size > 4_000_000):
            unavailable.append(name)
            continue
        data = path.read_bytes().replace(b"\r\n", b"\n")
        if name.startswith("warden/") and any(s in data.lower() for s in (b"avalon", b"relaydesk")):
            mentions.append(name)
        if name not in tree:
            absent.append(name)
        elif git("cat-file", "blob", tree[name]).replace(b"\r\n", b"\n") != data:
            different.append(name)
        else:
            same.append(name)
    root_markers = ["LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING", "COPYING.md"]
    counts = dict(total=len(files), same=len(same), missing_in_commit=len(absent),
                  changed=len(different), unavailable=len(unavailable))
    return dict(revision=revision, source_files=counts,
                distribution_matches_committed_inputs=(len(same) == len(files) == len(tree)),
                unexpected_in_commit=sorted(set(tree)-set(files)),
                tracked_source_files=len(tree),
                missing_by_directory=dict(sorted(Counter(f.split("/")[0] for f in absent).items())),
                license_markers=[p for p in root_markers if p in tree],
                root_community_files={p:(p in tree) for p in ["CONTRIBUTING.md","SECURITY.md","SUPPORT.md"]},
                workflows_in_commit=sum(p.startswith(".github/workflows/") for p in tree),
                missing_in_commit=absent, changed=different, unavailable=unavailable,
                review_product_names=mentions)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--require-parity",action="store_true",
                        help="Return 2 if current source inputs cannot be rebuilt from HEAD")
    parser.add_argument("--details",action="store_true",help="Include the full list of missing paths")
    args=parser.parse_args()
    result=collect()
    if not args.details:
        result.pop("missing_in_commit")
    print(json.dumps(result,ensure_ascii=False,indent=2))
    return 2 if args.require_parity and not result["distribution_matches_committed_inputs"] else 0


if __name__=="__main__":
    sys.exit(main())
