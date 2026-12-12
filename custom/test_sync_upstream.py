import pathlib
import tempfile
import unittest
import json
import types
from unittest.mock import patch

from sync_upstream import apply_edits, prepare


class RepairScopeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name)
        self.path = "apps/desktop/src-tauri/core/src/agent/mod.rs"
        self.file = self.root / self.path
        self.file.parent.mkdir(parents=True)
        self.original = 'fn budget() { old(); }\n#[cfg(test)]\nmod tests { keep_assertion(); }\n'
        self.file.write_text(self.original)

    def test_changes_only_unique_allowed_source_content(self):
        apply_edits(self.root, [{"path": self.path, "old": "old();", "new": "fixed();"}], {self.path})
        self.assertEqual(self.file.read_text(), self.original.replace("old();", "fixed();"))

    def test_rejects_scope_escape_and_test_edits_without_partial_writes(self):
        for edit in [
            {"path": "../escape.rs", "old": "old();", "new": "bad();"},
            {"path": ".github/workflows/ci.yml", "old": "old();", "new": "bad();"},
            {"path": self.path, "old": "keep_assertion();", "new": ""},
            {"path": self.path, "old": "", "new": "bad();"},
            {"path": self.path, "old": "missing();", "new": "bad();"},
        ]:
            with self.subTest(edit=edit):
                with self.assertRaises(ValueError):
                    apply_edits(self.root, [{"path": self.path, "old": "old();", "new": "fixed();"}, edit], {self.path})
                self.assertEqual(self.file.read_text(), self.original)

    def test_rejects_a_symlink_even_when_its_name_is_allowed(self):
        target = self.root / "outside.rs"
        target.write_text(self.original)
        self.file.unlink()
        self.file.symlink_to(target)
        with self.assertRaises(ValueError):
            apply_edits(self.root, [{"path": self.path, "old": "old();", "new": "bad();"}], {self.path})
        self.assertEqual(target.read_text(), self.original)

    def test_cannot_disable_the_preserved_test_module_with_an_attribute(self):
        with self.assertRaises(ValueError):
            apply_edits(self.root, [{"path": self.path, "old": "fn budget() { old(); }",
                                    "new": "fn budget() { fixed(); }\n#[cfg(any())]"}], {self.path})
        self.assertEqual(self.file.read_text(), self.original)

    def test_test_only_source_files_are_never_model_editable(self):
        test_source = "#[test]\nfn invariant() { assert!(true); }\n"
        self.file.write_text(test_source)
        with self.assertRaises(ValueError):
            apply_edits(self.root, [{"path": self.path, "old": "assert!(true);", "new": ""}], {self.path})
        self.assertEqual(self.file.read_text(), test_source)

    def test_a_second_sync_fetches_its_previous_unpublished_upstream_anchor(self):
        metadata = self.root / "custom/release.json"
        metadata.parent.mkdir()
        metadata.write_text(json.dumps({"upstream": "v0.12.5", "revision": 1}))
        calls = []
        fetched = None

        def git(args, repo, check=True):
            nonlocal fetched
            calls.append(args)
            text = ""
            if args[0] == "fetch":
                fetched = args[-1]
            elif args == ["rev-parse", "HEAD"]:
                text = "b" * 40
            elif args == ["rev-parse", "FETCH_HEAD^{commit}"]:
                text = ("a" if fetched == "refs/tags/v0.12.5" else "c") * 40
            elif args[:2] == ["diff", "--name-only"] and args[-1] == "HEAD":
                self.assertEqual(fetched, "refs/tags/v0.12.5")
                self.assertEqual(args[2], "a" * 40)
                text = self.path
            return types.SimpleNamespace(stdout=text, returncode=0)

        def github(args):
            if args[0] == "api":
                return '{"workflow_runs":[]}'
            if args[0] == "release":
                return '{"tagName":"v0.12.6"}'
            return "[]"

        with patch("sync_upstream.run", side_effect=git), patch("sync_upstream.gh", side_effect=github), \
             patch.dict("os.environ", {"GITHUB_OUTPUT": str(self.root / "output")}):
            prepare(self.root, self.root / "state.json")
        state = json.loads((self.root / "state.json").read_text())
        self.assertEqual(state["upstream"], "c" * 40)
        self.assertEqual(state["tag"], "v0.12.6")


if __name__ == "__main__":
    unittest.main()
