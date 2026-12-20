#!/usr/bin/env python3
"""Static security, CSP, and SEO checks for HTML templates and proxy configuration."""
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / 'traffic-analyzer' / 'src'
VHOST = ROOT / 'deploy' / 'crystal.micutu.com.conf'

PUBLIC_PAGES = {'landing.html', 'demo.html'}
PRIVATE_PAGES = {'index.html', 'login.html', 'mfa.html'}


def check_html(path: Path):
    name = path.name
    content = path.read_text(encoding='utf-8')
    assert not re.search(r'\sstyle\s*=', content, re.I), f'{name}: inline style attribute violates strict CSP'
    assert not re.search(r'\son(?:click|error|load|change|submit|focus|mouseover)\s*=', content, re.I), f'{name}: inline event handler violates CSP'
    for match in re.finditer(r'<script\b([^>]*)>', content, re.I):
        attrs = match.group(1)
        if 'src=' in attrs.lower():
            assert re.search(r'src="/[^"]+"', attrs), f'{name}: external script forbidden: {attrs}'
        else:
            assert 'application/ld+json' in attrs.lower(), f'{name}: inline executable script violates CSP: {attrs}'

    if name in PUBLIC_PAGES:
        for needle in ['<title>', 'name="description"', 'rel="canonical"', 'property="og:title"', 'property="og:description"', 'property="og:image"', 'name="twitter:card"', 'name="robots" content="index, follow"']:
            assert needle in content, f'{name}: missing SEO tag {needle}'
        assert '/api/' not in content and '/live' not in content, f'{name}: public template must not reference private endpoints'
    elif name in PRIVATE_PAGES:
        assert 'noindex' in content, f'{name}: private page must declare noindex'


def check_vhost():
    text = VHOST.read_text(encoding='utf-8')
    assert 'location = /robots.txt' not in text, 'Nginx vhost must delegate /robots.txt to the application'
    for header in ['Content-Security-Policy', 'X-Robots-Tag', 'X-Frame-Options', 'X-Content-Type-Options', 'Referrer-Policy', 'Cache-Control']:
        assert f'add_header {header}' not in text, f'Nginx vhost duplicates app-owned header {header}'
    assert 'proxy_hide_header Cache-Control' not in text, 'Nginx vhost must preserve app-owned Cache-Control (including no-transform)'
    assert 'add_header Strict-Transport-Security' in text, 'Nginx vhost must enforce HSTS'
    assert 'proxy_set_header X-Real-IP $remote_addr;' in text, 'Nginx vhost must overwrite X-Real-IP'
    assert 'proxy_set_header CF-Connecting-IP "";' in text, 'Nginx vhost must strip CF-Connecting-IP'


def main():
    html_files = sorted(SRC.glob('*.html'))
    assert html_files, 'No HTML templates found'
    found_names = {p.name for p in html_files}
    assert PUBLIC_PAGES | PRIVATE_PAGES <= found_names, f'Missing templates: {(PUBLIC_PAGES | PRIVATE_PAGES) - found_names}'
    for html in html_files:
        check_html(html)
    check_vhost()
    print(f'Static CSP/SEO checks passed for {len(html_files)} templates and proxy config.')


if __name__ == '__main__':
    try:
        main()
    except AssertionError as exc:
        print(f'Static check failed: {exc}', file=sys.stderr)
        sys.exit(1)
