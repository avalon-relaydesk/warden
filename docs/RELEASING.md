# Releasing an independent Warden build

1. Work in a clean, dedicated clone. Never use a directory containing customer state or an operational registry. Check all source, tests, examples, dependencies, SVG, attribution and release identities before adding files. Update the version in `warden/__init__.py`, source links, workflow, release notes and README. Keep the explicit manifest in `scripts/build_release.py` up to date.
2. Run the following checks on Windows and a non-root Linux host with Python 3.12+, Git and Node.js 22. Put temporary files outside all Git worktrees. Check skipped tests per platform. Use disposable projects only.

```sh
python operations/standalone/audit_release.py --require-parity
python -B -X utf8 -m unittest discover -s tests -v
python scripts/build_release.py
python scripts/build_release.py --verify dist/warden-0.4.0a2.zip
python -m zipfile -e dist/warden-0.4.0a2.zip dist/unpacked
python dist/unpacked/warden-0.4.0a2/scripts/build_release.py --verify-tree
python -m pip wheel --no-deps --wheel-dir dist dist/unpacked/warden-0.4.0a2
```

3. Activate an empty virtual environment. Install the local wheel. From a separate empty directory check `warden --version`, `warden start --once` and `warden start`. In the console verify the project list, pending finding and registration page. Run the black-box test below from the source root with that environment active.

```sh
python -m pip install --no-index --no-deps dist/warden_control_plane-0.4.0a2-py3-none-any.whl
python operations/standalone/check_first_project.py --require-one-incident
```

4. Verify the wheel's license metadata, static UI, pricing data and packaged notices. Inspect the source manifest for local state, identities or credentials. Rebuild from the same clean tree with the same toolchain and `SOURCE_DATE_EPOCH=1767225600`. Use short temporary paths on Windows.
5. Use the exact verified commit for the release tag. Upload the source ZIP, wheel and SHA-256 checksums together as a prerelease. Download again, compare hashes with the local artifacts and run the smoke test. Record actual platforms, skipped cases and limitations. Never add a live registry or raw test log to release assets.
6. For rollback, preserve the previous release and offline state backup. Stop both the front end and any workers before restoring matching versions. Never silently overwrite an existing version.
