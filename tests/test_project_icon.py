"""A PNG can be approved only by an independent rule and a matching project manifest."""
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import struct
import tempfile
import unittest
import zlib

from warden.config import BrandWhitelistRule, ProjectIconRule, load_warden_config
from warden.engine.dlp import _check_brand_asset, _load_brand_whitelist, validate_project_icon


def chunk(tag, data):
    return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data))


MAGIC = b"\x89PNG\r\n\x1a\n"
HEADER = MAGIC + chunk(b"IHDR", struct.pack(">IIBBBBB", 1024, 1024, 8, 2, 0, 0, 0))
END = chunk(b"IEND", b"")
ROWS = bytes(1024 * (1 + 3 * 1024))
BODY = zlib.compress(ROWS, 9)
IMAGE = HEADER + chunk(b"IDAT", BODY[:1024]) + chunk(b"IDAT", BODY[1024:]) + END
SHA = hashlib.sha256(IMAGE).hexdigest()
RULE = ProjectIconRule("logo", ".png", 65536, True, "image.png", SHA, "LicenseRef-Example")
ENTRY = {"path": "logo/image.png", "sha256": SHA, "license": RULE.license_id,
         "bytes": len(IMAGE), "optional_local_asset": True}


class IconTests(unittest.TestCase):
    def check(self, *, raw=IMAGE, rule=RULE, entry=ENTRY, section="project_icons", foss=False, **extra):
        rules = {"logo": rule}
        contents = json.dumps({section: [entry], **extra}).encode()
        allowed = _load_brand_whitelist(contents, rules)
        return _check_brand_asset(Path(entry["path"]), raw, allowed, rules, foss_mode=foss)

    def test_authorized_project_only(self):
        self.assertEqual(self.check(), set())
        self.assertTrue(self.check(foss=True))
        self.assertTrue(self.check(rule=BrandWhitelistRule("logo", ".png", 65536, True)))
        self.assertTrue(self.check(foss_mode=True))
        self.assertTrue(self.check(section="scene_assets"))
        self.assertTrue(self.check(project_icons=[ENTRY, ENTRY]))
        for update in ({"optional_local_asset": False}, {"path": "logo/other.png"},
                       {"license": "MIT"}, {"bytes": 0}, {"sha256": "a" * 64}):
            with self.subTest(update=update):
                self.assertTrue(self.check(entry=ENTRY | update))
        for update in ({"proprietary": False}, {"pinned_sha256": ""}, {"max_bytes": 42}):
            self.assertTrue(self.check(rule=replace(RULE, **update)))

    def test_replacing_image_and_signing_own_manifest_cannot_repin_it(self):
        other = HEADER + chunk(b"IDAT", zlib.compress(ROWS, 1)) + END
        self.assertEqual(validate_project_icon(other), set())
        self.assertTrue(self.check(raw=other, entry=ENTRY | {
            "bytes": len(other), "sha256": hashlib.sha256(other).hexdigest(),
        }))

    def test_only_bounded_rgb_scanlines_without_metadata(self):
        for data in (b"", IMAGE[:-1], IMAGE + b"other", IMAGE[:35] + chunk(b"tEXt", b"key\0text") + IMAGE[35:],
                     IMAGE[:-1] + b"\0", HEADER + END, HEADER + chunk(b"IDAT", BODY + BODY) + END,
                     HEADER + chunk(b"IDAT", BODY[:-1]) + END,
                     HEADER + chunk(b"IDAT", zlib.compress(ROWS + b"\0")) + END,
                     HEADER + chunk(b"IDAT", zlib.compress(b"\x05" + ROWS[1:])) + END,
                     HEADER + chunk(b"IDAT", b"not compressed") + END):
            with self.subTest(length=len(data)):
                self.assertTrue(validate_project_icon(data))

    def test_configuration_requires_independent_pin(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "config.json"
            def read(**fields):
                spec = dict(ext=".png", filename="image.png", pinned_sha256=SHA,
                            max_bytes=65536, proprietary=True, license_id=RULE.license_id)
                project = {"id": "project", "security": {"brand_whitelist_dirs": {"logo": spec | fields}}}
                path.write_text(json.dumps({"schema_version": 1, "targets": [project]}), encoding="utf-8")
                return load_warden_config(path).get_target("project").security.brand_whitelist_dirs["logo"]
            self.assertEqual(read(), RULE)
            for invalid in ({"ext": ".webp"}, {"filename": "../logo.png"}, {"filename": ""},
                            {"pinned_sha256": "abc"}, {"proprietary": False}, {"license_id": " "},
                            {"license_id": "MIT"}):
                with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                    read(**invalid)
