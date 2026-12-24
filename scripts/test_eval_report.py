#!/usr/bin/env python3
"""Tests for eval/report.py's three rates (no network). Run: python3 -m unittest scripts/test_eval_report.py"""
import importlib.util
import json
import os
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("report", os.path.join(os.path.dirname(__file__), "eval", "report.py"))
report = importlib.util.module_from_spec(spec)
spec.loader.exec_module(report)


def finding(rule, severity="suspicious"):
    return {"rule": rule, "severity": severity}


class Rates(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = self.tmp.name
        samples = [
            # Seen before the pack: hash-caught, rules-caught, missed.
            {"sha256": "a" * 64, "type": "exe", "family": "Remcos", "first_seen": "2026-12-21 10:00:00", "facts": {"magic": "pe", "pe": {"dll": False, "packer": "UPX"}}},
            {"sha256": "b" * 64, "type": "js", "family": "", "first_seen": "2026-12-21 11:00:00", "facts": {"magic": "text", "text": {"tokens": ["activexobject"], "longest_token": 5000}}},
            # Seen after the pack: one caught by a list that was ahead, one missed.
            {"sha256": "c" * 64, "type": "exe", "family": "AgentTesla", "first_seen": "2026-12-22 03:00:00", "facts": None},
            {"sha256": "d" * 64, "type": "exe", "family": "AgentTesla", "first_seen": "2026-12-22 04:00:00", "facts": {"magic": "pe", "pe": {"dll": False, "dotnet": True}}},
            # Downloaded but never scanned (failed to unpack): counts as missed in every rate.
            {"sha256": "e" * 64, "type": "js", "family": "", "first_seen": "2026-12-22 05:00:00"},
        ]
        with open(os.path.join(d, "manifest.json"), "w") as f:
            json.dump({"pack_published": "2026-12-22T00:47:05Z", "engine_committed": "2026-12-21T10:30:00Z", "samples": samples}, f)
        scans = [
            {"path": "/s/exe/a.exe", "sha256": "a" * 64, "findings": [finding("hash.trusted-1", "malware")]},
            {"path": "/s/js/b.js", "sha256": "b" * 64, "findings": [finding("builtin.script_dropper")]},
            {"path": "/s/exe/c.exe", "sha256": "c" * 64, "findings": [finding("hash.untrusted-1")]},
            {"path": "/s/exe/d.exe", "sha256": "d" * 64, "findings": [{"rule": "x", "severity": "info"}]},
        ]
        with open(os.path.join(d, "malware.jsonl"), "w") as f:
            f.write("\n".join(json.dumps(s) for s in scans))
        with open(os.path.join(d, "clean.jsonl"), "w") as f:
            f.write(json.dumps({"path": "clean\\office\\pinned\\jq\\ok.exe", "findings": []}) + "\n")
            f.write(json.dumps({"path": "C:/bad.dll", "findings": [finding("yara.Foo@x"), finding("builtin.pe_packed")]}) + "\n")
        self.r = report.build(os.path.join(d, "malware.jsonl"), os.path.join(d, "manifest.json"), [os.path.join(d, "clean.jsonl")])

    def tearDown(self):
        self.tmp.cleanup()

    def test_time_split_counts_only_samples_newer_than_the_pack(self):
        t = self.r["total"]
        self.assertEqual((t["fresh"], t["fresh_caught"]), (3, 1))

    def test_rules_alone_ignores_hash_lists_and_unscanned_samples_count_as_missed(self):
        t = self.r["total"]
        self.assertEqual((t["n"], t["scanned"], t["no_hash"], t["any"]), (5, 4, 1, 3))
        self.assertEqual(self.r["by_type"]["js"]["n"], 2)

    def test_rules_alone_is_also_given_on_samples_the_engine_cannot_have_seen(self):
        t = self.r["total"]
        self.assertEqual((t["unseen"], t["unseen_no_hash"]), (4, 1), "js b is newer than the engine, exe a is not")
        self.assertIn("**25 %** of 4", report.markdown(self.r))

    def test_the_pinned_corpus_is_counted(self):
        self.assertEqual((self.r["clean"], self.r["clean_pinned"]), (2, 1))
        self.assertIn("1 of them from the pinned public corpus", report.markdown(self.r))

    def test_misses_carry_a_shape(self):
        shapes = {m["sha256"][0]: (m["shape"], m["hash_only"]) for m in self.r["misses"]}
        self.assertEqual(shapes["a"], ("pe exe, UPX", True))
        self.assertEqual(shapes["d"], ("pe exe, .NET", False))
        self.assertEqual(shapes["c"], ("no facts", True))
        self.assertNotIn("b", shapes)

    def test_false_positives_by_rule(self):
        self.assertEqual(self.r["false_positives"], 1)
        self.assertEqual(self.r["false_positive_rules"], {"yara.Foo": 1, "builtin.pe_packed": 1})
        self.assertEqual(self.r["yara_false_positive_rules"], {"Foo": 1})

    def test_clean_files_by_kind_and_false_positives_by_rule_in_the_page(self):
        self.assertEqual(self.r["clean_kinds"], {"libraries": {"n": 1, "pinned": 0, "flagged": 1}, "programs": {"n": 1, "pinned": 1, "flagged": 0}})
        md = report.markdown(self.r)
        self.assertIn("| libraries | 1 | 0 | 1 |", md)
        self.assertIn("- **builtin.pe_packed** (1): `C:/bad.dll`", md)
        self.assertEqual([report.clean_kind(p) for p in ("a/b.PS1", "x.d\\LICENSE", "a.tar.gz")], ["scripts", "other", "archives"])

    def test_samples_of_earlier_runs_are_kept_apart(self):
        d = self.tmp.name
        r = report.build(os.path.join(d, "malware.jsonl"), os.path.join(d, "manifest.json"), [], known={"a" * 64, "c" * 64})
        self.assertEqual((r["total"]["new"], r["total"]["new_no_hash"]), (3, 1))
        self.assertIn("On samples no earlier run had: 33 %", report.markdown(r))

    def test_a_corpus_scanned_in_part_is_said(self):
        self.assertEqual(self.r["clean_sources"], 1)
        self.assertGreater(self.r["clean_sources_listed"], 100)
        self.assertIn("Only 1 of the corpus'", report.markdown(self.r))

    def test_shapes_name_archives_installers_and_macros(self):
        self.assertEqual(report.shape({"magic": "7z", "archive": [{"name": "a.exe", "encrypted": True}]}), "7z of exe (locked)")
        self.assertEqual(report.shape({"magic": "ole", "msi": {"actions": {"1": 2, "34": 1}, "remote_agent": True}}), "msi, actions 1/34, remote agent")
        self.assertEqual(report.shape({"magic": "zip", "vba": {"auto_exec": ["auto_open"], "reaches_out": ["shell"]}}), "zip with VBA: auto_open, shell")

    def test_markdown_leads_with_the_time_split_rate(self):
        md = report.markdown(self.r)
        self.assertIn("**Time-split rate: 33 %** of 3 samples", md)
        self.assertIn("**Rules and heuristics alone: 20 %** of 5 samples", md)
        self.assertNotIn("\u2014", md)

    def test_old_list_manifests_still_read(self):
        with open(os.path.join(self.tmp.name, "old.json"), "w") as f:
            json.dump([{"sha256": "a" * 64, "type": "exe", "family": ""}], f)
        r = report.build(os.path.join(self.tmp.name, "malware.jsonl"), os.path.join(self.tmp.name, "old.json"), [])
        self.assertEqual(r["pack_published"], "")
        self.assertIn("not measured", report.markdown(r))
        self.assertIn("pinned public corpus was not among them", report.markdown(r))


if __name__ == "__main__":
    unittest.main()
