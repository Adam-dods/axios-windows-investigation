from contextlib import redirect_stderr
from importlib.util import module_from_spec, spec_from_file_location
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock
import unittest

# import check-doc-links fails on the hyphen before it ever finds the file, so it gets loaded from its path instead
spec = spec_from_file_location("check_doc_links", Path(__file__).with_name("check-doc-links.py"))
checker = module_from_spec(spec)
spec.loader.exec_module(checker)


class CheckDocLinksTest(unittest.TestCase):

    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        # ROOT comes from __file__, so without this every test reads the real guides
        # resolve() because the macOS temp dir is under /var -> /private/var and the checker resolves targets
        self.root = Path(tmp.name).resolve()
        patch = mock.patch.object(checker, "ROOT", self.root)
        patch.start()
        self.addCleanup(patch.stop)
        # parse and anchors are cached by path, so a Guide.md from one test could hand its headings to the next one
        self.clear_caches()
        self.addCleanup(self.clear_caches)

    def clear_caches(self):
        checker.parse.cache_clear()
        checker.anchors.cache_clear()

    def guide(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def errors(self, path):
        return list(checker.check(path))

    def test_a_relative_link_and_its_heading_pass(self):
        self.guide("docs/Other.md", "# Other\n\n## Install steps\n")
        guide = self.guide("Guide.md", "# Guide\n\n## Usage\n\n[install](docs/Other.md#install-steps) [usage](#usage)\n")
        self.assertEqual(self.errors(guide), [])

    # heading is Quick start now but the link still asks for getting-started, file exists so only the fragment check catches it
    def test_renamed_heading_names_guide_and_fragment(self):
        self.guide("Other.md", "# Other\n\n## Quick start\n")
        guide = self.guide("Guide.md", "# Guide\n\n[start](Other.md#getting-started)\n")
        self.assertEqual(self.errors(guide), ["Guide.md:3: Other.md#getting-started: missing heading fragment"])

    def test_a_missing_file_names_the_guide_and_the_target(self):
        guide = self.guide("Guide.md", "# Guide\n\n[gone](docs/Removed.md)\n")
        self.assertEqual(self.errors(guide), ["Guide.md:3: docs/Removed.md: missing local target"])

    # socket.socket raises if called, so an external link that got fetched instead of skipped fails here
    def test_external_links_are_skipped_without_the_network(self):
        guide = self.guide("Guide.md", "# Guide\n\n[site](https://example.invalid/page) [mail](mailto:test@example.invalid)\n")
        with mock.patch("socket.socket", side_effect=AssertionError("network was used")):
            self.assertEqual(self.errors(guide), [])

    # second Setup on the page comes back as setup-1, so setup-1 has to pass and setup-2 has to fail
    def test_a_duplicate_heading_gets_a_numeric_suffix(self):
        guide = self.guide("Guide.md", "# Guide\n\n## Setup\n\n## Setup\n\n[first](#setup) [second](#setup-1) [none](#setup-2)\n")
        self.assertEqual(self.errors(guide), ["Guide.md:7: #setup-2: missing heading fragment"])

    # é in the link comes in as %C3%A9, which only matches the heading after unquote decodes it
    def test_a_percent_encoded_fragment_matches_its_heading(self):
        guide = self.guide("Guide.md", "# Guide\n\n## Café notes\n\n[notes](#caf%C3%A9-notes)\n")
        self.assertEqual(self.errors(guide), [])

    # main is what CI runs, so all seven guides are there and one broken link has to exit 1
    def test_main_fails_and_prints_the_broken_link(self):
        for name in checker.GUIDES:
            self.guide(name, f"# {name}\n")
        self.guide("README.md", "# README\n\n[commands](Commands.md#old-heading)\n")
        stderr = StringIO()
        with redirect_stderr(stderr):
            self.assertEqual(checker.main(), 1)
        self.assertEqual(stderr.getvalue().strip(), "README.md:3: Commands.md#old-heading: missing heading fragment")


if __name__ == "__main__":
    unittest.main()
