#!/usr/bin/env python3
"""Every finding must reach people in plain words: both languages have the same texts, and every family
the engine reports has a name in them. Run: python3 -m unittest scripts/test_i18n.py"""
import glob
import json
import os
import re
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")


def texts(lang: str) -> dict:
    with open(os.path.join(ROOT, "app", "src", "i18n", f"{lang}.json"), encoding="utf-8") as f:
        return json.load(f)


class Texts(unittest.TestCase):
    def test_both_languages_have_the_same_keys(self):
        self.assertEqual(set(texts("vi")) ^ set(texts("en")), set())

    def test_every_built_in_family_has_a_name_and_advice(self):
        families = set()
        for path in glob.glob(os.path.join(ROOT, "crates", "core", "src", "*.rs")):
            with open(path, encoding="utf-8") as f:
                code = f.read().split("#[cfg(test)]\nmod ")[0].split("#[cfg(test)]\npub(crate) mod ")[0]
            families |= set(re.findall(r'family: "([a-z_]+)"\.into\(\)', code))
            # finding("builtin.x", "family", ...) in heur.rs
            families |= set(re.findall(r'finding\(\s*"builtin\.[a-z_]+",\s*"([a-z_]+)"', code))
        self.assertGreaterEqual(families, {"program", "script", "archive", "exploit", "pdf", "remote_control"})
        for lang in ("vi", "en"):
            t = texts(lang)
            self.assertEqual([f for f in sorted(families) if f"family.{f}" not in t], [], lang)


if __name__ == "__main__":
    unittest.main()
