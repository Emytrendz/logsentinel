"""Baselines: a recurring scan should report what changed, not what it always says.

These tests pin the three properties that make that trustworthy: ids are stable
across runs, a missing baseline is not an error, and a corrupt one fails loudly
instead of silently reporting everything as known.
"""

import json
import tempfile
import unittest
from pathlib import Path

from logsentinel import __version__
from logsentinel.baseline import annotate, load_ids, save


def findings(*ids):
    return [{"id": i, "severity": "low", "title": i} for i in ids]


class SaveAndLoad(unittest.TestCase):
    def test_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "base.json"
            save(path, findings("a", "b"))
            self.assertEqual(load_ids(path), {"a", "b"})

    def test_file_is_readable_json_with_version(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "base.json"
            save(path, findings("a"))
            data = json.loads(path.read_text())
            self.assertEqual(data["tool"], "logsentinel")
            self.assertEqual(data["version"], __version__)
            self.assertEqual(data["ids"], ["a"])

    def test_ids_are_sorted_and_deduplicated(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "base.json"
            save(path, findings("b", "a", "a"))
            self.assertEqual(json.loads(path.read_text())["ids"], ["a", "b"])

    def test_parent_directories_are_created(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "deep" / "er" / "base.json"
            save(path, findings("a"))
            self.assertTrue(path.exists())

    def test_empty_run_writes_an_empty_baseline(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "base.json"
            save(path, [])
            self.assertEqual(load_ids(path), set())


class LoadingEdgeCases(unittest.TestCase):
    def test_missing_baseline_is_empty_not_an_error(self):
        self.assertEqual(load_ids("/nonexistent/definitely/not/here.json"), set())

    def test_bare_list_is_accepted(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "base.json"
            path.write_text(json.dumps(["x", "y"]))
            self.assertEqual(load_ids(path), {"x", "y"})

    def test_corrupt_json_fails_loudly(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "base.json"
            path.write_text("{not json")
            with self.assertRaises(SystemExit):
                load_ids(path)

    def test_wrong_shape_fails_loudly(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "base.json"
            path.write_text(json.dumps({"ids": "single-string"}))
            with self.assertRaises(SystemExit):
                load_ids(path)


class Annotation(unittest.TestCase):
    def test_known_ids_are_marked_not_new(self):
        found = findings("a", "b")
        new = annotate(found, {"a"})
        self.assertEqual(new, 1)
        self.assertEqual([f["new"] for f in found], [False, True])

    def test_empty_baseline_marks_everything_new(self):
        found = findings("a", "b")
        self.assertEqual(annotate(found, set()), 2)
        self.assertTrue(all(f["new"] for f in found))

    def test_full_baseline_marks_nothing_new(self):
        found = findings("a", "b")
        self.assertEqual(annotate(found, {"a", "b"}), 0)
        self.assertFalse(any(f["new"] for f in found))

    def test_no_findings(self):
        self.assertEqual(annotate([], {"a"}), 0)


if __name__ == "__main__":
    unittest.main()
