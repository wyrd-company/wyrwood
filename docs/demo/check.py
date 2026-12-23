#!/usr/bin/env python3
# ---
# relationships:
#   validates: overview
#   references: web-interface
# ---
"""Check published user documentation links, listed assets, and UI screenshot receipts."""
import argparse
import hashlib
import json
from pathlib import Path
import posixpath
import re
import sys
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[2]
RECEIPT = ROOT / 'docs/demo/screenshots.json'

PRIVATE_DOC_DIRS = (
    'assumptions',
    'concepts',
    'decisions',
    'design',
    'ideas',
    'jobs',
    'mockups',
    'risks',
    'specifications',
    'spikes',
    'technical-designs',
)

PRIVATE_URL_PATTERN = re.compile(
    r'(?:^|/)docs/(?:' + '|'.join(PRIVATE_DOC_DIRS) + r')(?:/|$)',
    re.IGNORECASE,
)

REF_DEF_PATTERN = re.compile(
    r'^\s{0,3}\[([^\]]+)\]:\s*(?:<([^>\n]+)>|(\S+))',
    re.MULTILINE,
)
AUTOLINK_PATTERN = re.compile(r'<((?:https?|mailto|ftp):[^>\s]+)>', re.IGNORECASE)
HTML_ATTR_PATTERN = re.compile(
    r'<(?:a|img|source|link)\b[^>]*?\b(?:href|src)\s*=\s*(?:"([^"]+)"|\'([^\']+)\'|([^\s"\'=<>`]+))',
    re.IGNORECASE,
)
BARE_URL_PATTERN = re.compile(r'(?<![<("\'])\bhttps?://[^\s<>()\[\]"\']+', re.IGNORECASE)
CODE_SPAN_PATTERN = re.compile(r'(`+)(?:(?!\1).)*?\1')
FENCE_PATTERN = re.compile(r'^(```+|~~~+)')


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def inputs():
    paths = set()
    for pattern in ('internal/web/frontend/src/**/*', 'internal/web/frontend/public/*',
                    'internal/web/*.go', 'docs/demo/*.sh', 'docs/demo/check.py',
                    'internal/integration/testdata/Dockerfile',
                    'internal/web/frontend/index.html', 'internal/web/frontend/pnpm-lock.yaml'):
        paths.update(p for p in ROOT.glob(pattern) if p.is_file()
                     and '_test.go' not in p.name and '.test.' not in p.name
                     and p.relative_to(ROOT).as_posix() not in (
                         'internal/web/frontend/src/test-setup.ts',
                         'internal/web/frontend/src/render-test.tsx'))
    return {str(p.relative_to(ROOT)): digest(p) for p in sorted(paths)}


def assets():
    # Only screenshots, not the independently maintained CLI animation or branding.
    return {str(p.relative_to(ROOT)): digest(p)
            for p in sorted((ROOT / 'docs/user/assets').glob('web-*.png'))}


def strip_fenced_code(text):
    """Replace fenced code block interiors with blank lines so link scans ignore code samples."""
    out = []
    fence = None
    for line in text.splitlines():
        match = FENCE_PATTERN.match(line.lstrip())
        if match:
            marker = match.group(1)
            if fence is None:
                fence = marker[0] * len(marker)
            elif marker[0] == fence[0] and len(marker) >= len(fence):
                fence = None
            out.append('')
        elif fence is not None:
            out.append('')
        else:
            out.append(line)
    return '\n'.join(out)


def strip_code_spans(text):
    """Remove inline code spans so code literals are not mistaken for links."""
    return CODE_SPAN_PATTERN.sub('', text)


def extract_inline_destinations(text):
    """Extract every Markdown inline link/image destination, including links wrapping images."""
    destinations = []
    n = len(text)
    i = 0
    while i < n:
        if text[i] == '\\' and i + 1 < n:
            i += 2
            continue
        if text[i] == ']' and i + 1 < n and text[i + 1] == '(':
            j = i + 2
            while j < n and text[j] in ' \t\r\n':
                j += 1
            if j >= n:
                break
            if text[j] == '<':
                end = text.find('>', j + 1)
                if end != -1 and '\n' not in text[j + 1:end]:
                    destinations.append(text[j + 1:end])
            else:
                start = j
                depth = 0
                while j < n:
                    ch = text[j]
                    if ch == '\\' and j + 1 < n:
                        j += 2
                        continue
                    if ch in ' \t\r\n':
                        break
                    if ch == '(':
                        depth += 1
                    elif ch == ')':
                        if depth == 0:
                            break
                        depth -= 1
                    j += 1
                if j > start:
                    destinations.append(text[start:j])
        i += 1
    return destinations


def extract_targets(markdown_body):
    """Return every rendered link/media target across inline, reference, autolink, bare URL, and raw HTML forms."""
    scanned = strip_code_spans(strip_fenced_code(markdown_body))
    targets = []
    seen = set()

    def add(raw):
        target = raw.strip()
        if not target or target in seen:
            return
        seen.add(target)
        targets.append(target)

    for dest in extract_inline_destinations(scanned):
        add(dest)
    for _label, angle, bare in REF_DEF_PATTERN.findall(scanned):
        add(angle or bare)
    for url in AUTOLINK_PATTERN.findall(scanned):
        add(url)
    for dq, sq, unq in HTML_ATTR_PATTERN.findall(scanned):
        add(dq or sq or unq)
    for url in BARE_URL_PATTERN.findall(scanned):
        add(url.rstrip('.,;:!?'))
    return targets


def parse_front_matter(text):
    """Extract top-level scalar fields from YAML front matter."""
    lines = text.splitlines()
    if not lines or lines[0].strip() != '---':
        return {}, text
    meta = {}
    end = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == '---':
            end = idx
            break
        m = re.match(r'^([A-Za-z0-9_-]+):\s*(.+?)\s*$', lines[idx])
        if m:
            meta[m.group(1)] = m.group(2).strip('\'"')
    if end is None:
        return {}, text
    return meta, '\n'.join(lines[end + 1:])


def heading_anchors(markdown_body):
    """Return the set of GitHub/wyrd.foo heading anchors for a Markdown document."""
    body = strip_fenced_code(markdown_body)
    seen = {}
    anchors = set()
    for heading in re.findall(r'^#+\s+(.+)$', body, re.M):
        base = re.sub(r'[^\w\- ]', '', heading.lower()).replace(' ', '-')
        count = seen.get(base, 0)
        seen[base] = count + 1
        anchors.add(base if count == 0 else f'{base}-{count}')
    return anchors


def parse_docs_manifest(text):
    """Parse assets, products, product asset fields, and nav slugs from docs/user/docs.yml."""
    listed_assets = []
    products = {}
    section = None
    current_product = None
    in_product_sub = None
    in_nav_pages = False

    def clean_scalar(raw):
        val = raw.split('#', 1)[0].strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
            return val[1:-1]
        return val

    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith('#'):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(' '))

        if indent == 0:
            current_product = None
            in_product_sub = None
            in_nav_pages = False
            if stripped == 'assets:':
                section = 'assets'
            elif stripped == 'products:':
                section = 'products'
            else:
                section = None
            continue

        if section == 'assets' and indent == 2 and stripped.startswith('- '):
            listed_assets.append(clean_scalar(stripped[2:]))
            continue

        if section == 'products':
            if indent == 2 and stripped.endswith(':'):
                key = stripped[:-1].strip()
                current_product = products.setdefault(
                    key, {'field_assets': set(), 'nav_pages': [], 'has_nav': False}
                )
                in_product_sub = None
                in_nav_pages = False
                continue

            if current_product is None:
                continue

            if indent == 4:
                in_nav_pages = False
                if stripped.startswith('media:'):
                    in_product_sub = 'media'
                elif stripped.startswith('kinds:'):
                    in_product_sub = 'kinds'
                elif stripped.startswith('nav:'):
                    in_product_sub = 'nav'
                    current_product['has_nav'] = True
                else:
                    in_product_sub = None
                    m = re.match(r'^(logo|logo-dark|favicon|social-image):\s*(.+)$', stripped)
                    if m:
                        current_product['field_assets'].add(clean_scalar(m.group(2)))
                continue

            if in_product_sub == 'media':
                m = re.match(r'^(?:-\s+)?src:\s*(.+)$', stripped)
                if m:
                    current_product['field_assets'].add(clean_scalar(m.group(1)))
            elif in_product_sub == 'kinds':
                m = re.match(r'^(?:-\s+)?(compose|kubernetes):\s*(.+)$', stripped)
                if m:
                    current_product['field_assets'].add(clean_scalar(m.group(2)))
            elif in_product_sub == 'nav':
                m_inline = re.match(r'^pages:\s*\[(.*)\]\s*$', stripped)
                if m_inline:
                    in_nav_pages = False
                    for item in m_inline.group(1).split(','):
                        slug = clean_scalar(item)
                        if slug:
                            current_product['nav_pages'].append(slug)
                elif stripped == 'pages:':
                    in_nav_pages = True
                elif in_nav_pages and stripped.startswith('- '):
                    slug = clean_scalar(stripped[2:])
                    if slug:
                        current_product['nav_pages'].append(slug)
                elif not stripped.startswith('- '):
                    in_nav_pages = False

    return listed_assets, products


def product_docs_root(user_root, product_key):
    scoped = user_root / product_key
    if scoped.is_dir() and any(p.is_file() for p in scoped.rglob('*')):
        return scoped
    return user_root


def link_errors():
    errors = []
    user_root = (ROOT / 'docs/user').resolve()
    manifest_path = user_root / 'docs.yml'
    manifest_text = manifest_path.read_text()
    listed_assets, products = parse_docs_manifest(manifest_text)
    listed_set = set(listed_assets)

    # Track per-product asset references from owning-product pages.
    page_used_assets = {}
    product_pages = {}
    all_page_targets = set()

    for page in sorted(user_root.rglob('*.md')):
        if page.name == 'CHANGELOG.md':
            continue
        rel_page = page.relative_to(ROOT).as_posix()
        raw_text = page.read_text()
        meta, body = parse_front_matter(raw_text)
        product_key = meta.get('product')
        if product_key:
            product_pages.setdefault(product_key, []).append(page)
        owning_root = product_docs_root(user_root, product_key) if product_key else user_root

        for target in extract_targets(body):
            url = urlsplit(target)
            if url.scheme or url.netloc:
                if PRIVATE_URL_PATTERN.search(unquote(url.path)):
                    errors.append(f'{rel_page}: link into private design document {target}')
                continue

            raw_path = unquote(url.path)
            resolved = (page.parent / raw_path).resolve() if raw_path else page.resolve()
            try:
                resolved.relative_to(owning_root)
            except ValueError:
                errors.append(f'{rel_page}: relative link escapes published docs {target}')
                continue

            if not resolved.is_file():
                errors.append(f'{rel_page}: missing {target}')
                continue

            if url.fragment and resolved.suffix == '.md':
                _, target_body = parse_front_matter(resolved.read_text())
                if unquote(url.fragment) not in heading_anchors(target_body):
                    errors.append(f'{rel_page}: missing anchor {target}')

            if resolved.suffix != '.md':
                rel_asset = resolved.relative_to(user_root).as_posix()
                all_page_targets.add((rel_page, target, rel_asset))
                # Record normalized relative path match for the owning product.
                expected_rel = posixpath.relpath(rel_asset, page.parent.relative_to(user_root).as_posix())
                if posixpath.normpath(raw_path) == expected_rel:
                    page_used_assets.setdefault(product_key or '_default', set()).add(rel_asset)

    # Verify every asset listed in docs.yml exists and is used by a product field or owning page.
    field_used_assets = set()
    for product_key, info in products.items():
        p_root = product_docs_root(user_root, product_key)
        for field_asset in info['field_assets']:
            resolved = (p_root / field_asset).resolve()
            try:
                rel_asset = resolved.relative_to(user_root).as_posix()
            except ValueError:
                errors.append(f'docs.yml: product {product_key} field asset escapes docs/user: {field_asset}')
                continue
            field_used_assets.add(rel_asset)
            if rel_asset not in listed_set:
                errors.append(f'docs.yml: product {product_key} field asset {rel_asset} missing from assets list')

    for asset_rel in listed_assets:
        asset_path = (user_root / asset_rel).resolve()
        try:
            asset_path.relative_to(user_root)
        except ValueError:
            errors.append(f'docs.yml: asset escapes docs/user: {asset_rel}')
            continue
        if not asset_path.is_file():
            errors.append(f'docs.yml: missing {asset_rel}')
            continue
        used_by_field = asset_rel in field_used_assets
        used_by_page = any(asset_rel in used for used in page_used_assets.values())
        if not used_by_field and not used_by_page:
            errors.append(f'docs.yml: listed asset {asset_rel} is unused by any product field or owning page')

    # Verify every non-Markdown asset linked from a published page is listed in docs.yml assets.
    for rel_page, target, rel_asset in sorted(all_page_targets):
        if rel_asset not in listed_set:
            errors.append(f'{rel_page}: linked asset {target} ({rel_asset}) is absent from docs.yml assets')

    # Verify product nav covers every page once when nav is present.
    for product_key, info in products.items():
        if not info['has_nav']:
            continue
        nav_pages = info['nav_pages']
        seen_nav = set()
        for slug in nav_pages:
            if slug in seen_nav:
                errors.append(f'docs.yml: duplicate nav page {slug} in product {product_key}')
            seen_nav.add(slug)
        actual_slugs = {p.stem for p in product_pages.get(product_key, [])}
        for missing in sorted(actual_slugs - seen_nav):
            errors.append(f'docs.yml: page {missing} of product {product_key} is missing from nav')
        for unknown in sorted(seen_nav - actual_slugs):
            errors.append(f'docs.yml: nav page {unknown} of product {product_key} has no Markdown file')

    for path in assets():
        if not (ROOT / path).read_bytes().startswith(b'\x89PNG\r\n\x1a\n'):
            errors.append(f'{path}: invalid PNG')
        rel_asset = Path(path).relative_to('docs/user').as_posix()
        if rel_asset not in listed_set:
            errors.append(f'{path}: absent from publishing manifest')
    return errors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--record', action='store_true', help='used by record.sh after capture')
    args = parser.parse_args()
    errors = link_errors()
    current = {'inputs': inputs(), 'screenshots': assets()}
    if args.record and not errors:
        RECEIPT.write_text(json.dumps(current, indent=2, sort_keys=True) + '\n')
    elif not args.record:
        if not RECEIPT.is_file():
            errors.append('No screenshot receipt. Run task docs:screenshots.')
        else:
            recorded = json.loads(RECEIPT.read_text())
            for category, values in current.items():
                previous = recorded.get(category, {})
                changed = sorted(k for k in values.keys() | previous.keys()
                                 if values.get(k) != previous.get(k))
                if changed:
                    errors.append(f'Stale screenshot {category}: ' + ', '.join(changed)
                                  + '. Run task docs:screenshots and review the images.')
    if errors:
        print('\n'.join(errors), file=sys.stderr)
        return 1
    print('Documentation links, assets, and screenshot receipt OK.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
