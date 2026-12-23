# ---
# relationships:
#   verifies: overview
# ---
"""Exercise freshness, publication link, design-link, and asset-use checks without Docker."""
import contextlib
import importlib.util
import io
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('media_check', Path(__file__).with_name('check.py'))
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)

BASE_MANIFEST = """schemaVersion: 1
assets:
  - assets/web-example.png
  - assets/logo.svg
  - schemas/sample.schema.json
products:
  wyrwood:
    name: wyrwood
    logo: assets/logo.svg
    media:
      - src: assets/web-example.png
        caption: Example UI.
    nav:
      - section: Users
        groups:
          - group: Explanation
            pages: [ overview ]
"""

BASE_PAGE = """---
title: Overview
product: wyrwood
---

## Overview

![UI](assets/web-example.png)
[Start](#overview)
[Schema](schemas/sample.schema.json)
"""


class MediaCheckTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        for directory in ('docs/demo', 'docs/user/assets', 'docs/user/schemas', 'internal/web/frontend/src'):
            (self.root / directory).mkdir(parents=True)
        (self.root / 'docs/user/overview.md').write_text(BASE_PAGE)
        (self.root / 'docs/user/docs.yml').write_text(BASE_MANIFEST)
        (self.root / 'docs/user/assets/web-example.png').write_bytes(b'\x89PNG\r\n\x1a\nfixture')
        (self.root / 'docs/user/assets/logo.svg').write_text('<svg viewBox="0 0 10 10"></svg>')
        (self.root / 'docs/user/schemas/sample.schema.json').write_text('{"type": "object"}\n')
        self.source = self.root / 'internal/web/frontend/src/app.tsx'
        self.source.write_text('original')
        self.addCleanup(patch.stopall)
        patch.object(check, 'ROOT', self.root).start()
        patch.object(check, 'RECEIPT', self.root / 'docs/demo/screenshots.json').start()
        self.assertEqual(self.run_check('--record'), 0)

    def run_check(self, *args):
        stderr = io.StringIO()
        with patch.object(sys, 'argv', ['check.py', *args]), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(stderr):
            code = check.main()
        self.last_stderr = stderr.getvalue()
        return code

    def test_record_and_unchanged_check(self):
        self.assertEqual(self.run_check(), 0)

    def test_changed_added_and_removed_source(self):
        self.source.write_text('changed')
        self.assertEqual(self.run_check(), 1)
        self.assertEqual(self.run_check('--record'), 0)
        added = self.source.with_name('new.tsx')
        added.write_text('new page')
        self.assertEqual(self.run_check(), 1)
        self.assertEqual(self.run_check('--record'), 0)
        added.unlink()
        self.assertEqual(self.run_check(), 1)

    def test_test_only_frontend_changes_preserve_receipt(self):
        for name in ('test-setup.ts', 'render-test.tsx', 'example.test.tsx'):
            source = self.source.with_name(name)
            source.write_text('test fixture')
            self.assertEqual(self.run_check(), 0, name)
            self.assertEqual(self.run_check('--record'), 0)
            source.write_text('changed test fixture')
            self.assertEqual(self.run_check(), 0, name)
            source.unlink()
            self.assertEqual(self.run_check(), 0, name)
        self.source.write_text('production page changed')
        self.assertEqual(self.run_check(), 1)

    def test_changed_image(self):
        with (self.root / 'docs/user/assets/web-example.png').open('ab') as image:
            image.write(b'changed')
        self.assertEqual(self.run_check(), 1)

    def test_broken_link_anchor_and_manifest(self):
        page = self.root / 'docs/user/overview.md'
        for content in ('[Missing](absent.md)', '[Missing](#absent)'):
            page.write_text(BASE_PAGE + '\n' + content + '\n')
            self.assertEqual(self.run_check('--record'), 1)
        page.write_text(BASE_PAGE)
        (self.root / 'docs/user/docs.yml').write_text(
            BASE_MANIFEST.replace(
                '  - assets/web-example.png\n',
                '  - assets/web-example.png\n  - assets/absent.png\n',
            )
        )
        self.assertEqual(self.run_check('--record'), 1)

    def test_rejects_design_document_links(self):
        page = self.root / 'docs/user/overview.md'
        design_url = 'https://github.com/wyrd-company/wyrwood/blob/main/docs/technical-designs/openbao-admin-access.yml'
        for bad in (
            f'[Design]({design_url})',
            f'<{design_url}>',
            f'See {design_url} for details.',
            f'[Design][d]\n\n[d]: {design_url}',
            f'<a href="{design_url}">ACL</a>',
            f'[![Logo](assets/logo.svg)]({design_url})',
            '[Spec](../specifications/policy.yml)',
            '[Spec][s]\n\n[s]: ../specifications/policy.yml',
        ):
            page.write_text(BASE_PAGE + '\n' + bad + '\n')
            self.assertEqual(self.run_check(), 1, bad)
            self.assertTrue(
                'private design document' in self.last_stderr or 'escapes published docs' in self.last_stderr,
                self.last_stderr,
            )

    def test_rejects_broken_reference_and_html_downloads_or_fragments(self):
        page = self.root / 'docs/user/overview.md'
        for bad in (
            '[Missing][m]\n\n[m]: schemas/missing.json',
            '[Broken][b]\n\n[b]: overview.md#no-such-heading',
            '<a href="schemas/missing.json">Download</a>',
            '<img src="assets/missing.png" alt="missing">',
            '[![Logo](assets/logo.svg)](schemas/missing.json)',
            '[![Logo](assets/logo.svg)](overview.md#no-such-heading)',
        ):
            page.write_text(BASE_PAGE + '\n' + bad + '\n')
            self.assertEqual(self.run_check(), 1, bad)
            self.assertTrue(
                'missing ' in self.last_stderr or 'missing anchor' in self.last_stderr,
                self.last_stderr,
            )

    def test_rejects_unused_listed_asset_and_dropped_sole_link(self):
        # 1. Listed-but-unused asset must fail.
        unused = self.root / 'docs/user/schemas/unused.schema.json'
        unused.write_text('{}\n')
        manifest = self.root / 'docs/user/docs.yml'
        manifest.write_text(
            BASE_MANIFEST.replace(
                '  - schemas/sample.schema.json\n',
                '  - schemas/sample.schema.json\n  - schemas/unused.schema.json\n',
            )
        )
        self.assertEqual(self.run_check(), 1)
        self.assertIn('unused.schema.json', self.last_stderr)
        manifest.write_text(BASE_MANIFEST)
        unused.unlink()

        # 2. Removing the sole owning-page link to an asset not named by a product field must fail.
        page = self.root / 'docs/user/overview.md'
        page.write_text(BASE_PAGE.replace('[Schema](schemas/sample.schema.json)\n', ''))
        self.assertEqual(self.run_check(), 1)
        self.assertIn('sample.schema.json', self.last_stderr)

    def test_rejects_unlisted_linked_asset_and_missing_nav(self):
        extra = self.root / 'docs/user/schemas/unlisted.json'
        extra.write_text('{}\n')
        page = self.root / 'docs/user/overview.md'
        page.write_text(BASE_PAGE + '\n[Unlisted](schemas/unlisted.json)\n')
        self.assertEqual(self.run_check(), 1)
        self.assertIn('absent from docs.yml assets', self.last_stderr)
        page.write_text(BASE_PAGE)
        extra.unlink()

        orphan = self.root / 'docs/user/orphan.md'
        orphan.write_text('---\ntitle: Orphan\nproduct: wyrwood\n---\n\n## Orphan\n')
        self.assertEqual(self.run_check(), 1)
        self.assertIn('missing from nav', self.last_stderr)


if __name__ == '__main__':
    unittest.main()
