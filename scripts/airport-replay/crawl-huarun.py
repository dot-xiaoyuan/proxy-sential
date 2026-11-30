#!/usr/bin/env python3
"""Read one public Huarun provider page for offline portal-contact matching."""

import argparse
import hashlib
from html.parser import HTMLParser
from ipaddress import ip_address
import json
from pathlib import Path
import re
import sys
import time
from urllib.error import HTTPError
from urllib.parse import urljoin, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener
from urllib.robotparser import RobotFileParser


ORIGIN = 'https://huarun.win'
USER_AGENT = 'ProxySentinelOfflineCatalog/1.0'
SLUG = re.compile(r'[a-z0-9][a-z0-9-]{0,79}', re.ASCII)
DOMAIN_LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', re.ASCII)
SHARED_DOMAINS = (
    'huarun.win', 't.me', 'telegram.me', 'github.com', 'github.io', 'discord.com',
    'discord.gg', 'bit.ly', 't.co', 'tinyurl.com', 'linktr.ee', 'workers.dev',
    'pages.dev', 'cloudfront.net', 'notion.site', 'google.com',
)


class NoRedirects(HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        return None


class ProviderPage(HTMLParser):
    def __init__(self, url):
        super().__init__()
        self.url = url
        self.headings = []
        self.current_heading = None
        self.canonical = None
        self.has_purchase_link = False

    def handle_starttag(self, tag, attributes):
        attrs = dict(attributes)
        if tag == 'h1':
            self.current_heading = []
            self.headings.append(self.current_heading)
        if tag == 'link' and attrs.get('rel') == 'canonical' and attrs.get('href'):
            self.canonical = urljoin(self.url, attrs['href'])
        if tag == 'a' and attrs.get('href'):
            link = urlsplit(urljoin(self.url, attrs['href']))
            if (link.scheme, link.netloc, link.path) == (
                'https', 'huarun.win', urlsplit(self.url).path + '/buy',
            ):
                self.has_purchase_link = True

    def handle_endtag(self, tag):
        if tag == 'h1':
            self.current_heading = None

    def handle_data(self, data):
        if self.current_heading is not None:
            self.current_heading.append(data)

    def name(self):
        if self.canonical != self.url or len(self.headings) != 1:
            raise ValueError('页面不是所选机场的规范详情页')
        name = ' '.join(''.join(self.headings[0]).split())
        if not name or len(name) > 200:
            raise ValueError('详情页的机场名称无效')
        return name


class PublicSite:
    def __init__(self):
        self.opener = build_opener(NoRedirects())
        robots_url = ORIGIN + '/robots.txt'
        robots_text = self.read_text(robots_url, 'text/plain', 64 * 1024)
        self.robots = RobotFileParser(robots_url)
        self.robots.parse(robots_text.splitlines())
        rate = self.robots.request_rate(USER_AGENT)
        rate_delay = rate.seconds / rate.requests if rate and rate.requests else 0
        self.delay = max(0.5, self.robots.crawl_delay(USER_AGENT) or 0, rate_delay)

    def request(self, url, method='GET'):
        return self.opener.open(Request(url, headers={'User-Agent': USER_AGENT}, method=method), timeout=10)

    def read_text(self, url, expected_type, size_limit):
        with self.request(url) as response:
            if response.status != 200 or response.headers.get_content_type() != expected_type:
                raise ValueError('站点响应类型与预期不符')
            body = response.read(size_limit + 1)
        if len(body) > size_limit:
            raise ValueError('站点响应大小超过限制')
        return body.decode('utf-8')

    def allowed_wait(self, url):
        if not self.robots.can_fetch(USER_AGENT, url):
            raise ValueError('robots.txt 未允许访问所选路径')
        time.sleep(self.delay)

    def provider_page(self, url):
        self.allowed_wait(url)
        page = ProviderPage(url)
        page.feed(self.read_text(url, 'text/html', 2 * 1024 * 1024))
        page.close()
        return page

    def purchase_host(self, url):
        self.allowed_wait(url)
        try:
            with self.request(url, method='HEAD'):
                return ''
        except HTTPError as error:
            with error:
                if error.code in {301, 302, 303, 307, 308}:
                    return external_host(error.headers.get('Location', ''))
                if error.code in {404, 405}:
                    return ''
                raise


def external_host(location):
    # Retain only the host of the first redirect. The URL can carry a referral.
    try:
        url = urlsplit(location)
        if url.scheme not in {'http', 'https'} or url.username is not None or url.password is not None:
            return ''
        if url.port not in {None, 80, 443}:
            return ''
        host = (url.hostname or '').rstrip('.').encode('idna').decode('ascii').lower()
    except (ValueError, UnicodeError):
        return ''
    try:
        ip_address(host)
    except ValueError:
        pass
    else:
        return ''
    labels = host.split('.')
    if len(host) > 253 or len(labels) < 2 or any(not DOMAIN_LABEL.fullmatch(label) for label in labels):
        return ''
    if not any(c.isalpha() for c in labels[-1]):
        return ''
    if any(host == shared or host.endswith('.' + shared) for shared in SHARED_DOMAINS):
        return ''
    return host


def crawl(slug):
    if not SLUG.fullmatch(slug):
        raise ValueError('机场 slug 必须与公开详情路径一致')
    url = f'{ORIGIN}/jichang/{slug}'
    site = PublicSite()
    page = site.provider_page(url)
    provider_id = f'huarun-{slug}'
    provider = {'id': provider_id, 'name': page.name(), 'source': url}
    indicators = []
    if page.has_purchase_link:
        host = site.purchase_host(url + '/buy')
        if host:
            # The directory links to a portal. It does not verify domain ownership.
            indicators.append({
                'id': f'{provider_id}-website', 'provider_id': provider_id,
                'role': 'website', 'host': host, 'source': url,
            })
    seed = {'providers': [provider], 'indicators': indicators}
    canonical = json.dumps(seed, sort_keys=True, ensure_ascii=False).encode('utf-8')
    return {'version': 'huarun-public-' + hashlib.sha256(canonical).hexdigest()[:16], **seed}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--slug', required=True, help='one provider slug from /jichang/<slug>')
    parser.add_argument('--output', type=Path, help='new JSON file (default stdout)')
    args = parser.parse_args()
    try:
        data = json.dumps(crawl(args.slug), indent=2, ensure_ascii=False) + '\n'
        if args.output:
            with args.output.open('x', encoding='utf-8') as destination:
                destination.write(data)
        else:
            sys.stdout.write(data)
    except (OSError, ValueError) as error:
        parser.exit(1, f'机场目录读取失败：{error}\n')


if __name__ == '__main__':
    main()
