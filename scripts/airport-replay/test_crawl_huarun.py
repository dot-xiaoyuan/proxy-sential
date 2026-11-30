import importlib.util
from pathlib import Path
import unittest
from unittest.mock import Mock, patch


spec = importlib.util.spec_from_file_location('crawl_huarun', Path(__file__).with_name('crawl-huarun.py'))
crawler = importlib.util.module_from_spec(spec)
spec.loader.exec_module(crawler)


class PublicCatalogTest(unittest.TestCase):
    def test_public_purchase_host_is_website_evidence(self):
        url = crawler.ORIGIN + '/jichang/example'
        page = crawler.ProviderPage(url)
        page.feed(f'<link rel="canonical" href="{url}"><h1>Example <b>Airport</b></h1>'
                  '<a href="/jichang/example/buy?source=detail">购买</a>')
        site = Mock()
        site.provider_page.return_value = page
        site.purchase_host.return_value = crawler.external_host('https://example.test/join?code=private')

        with patch.object(crawler, 'PublicSite', return_value=site):
            catalog = crawler.crawl('example')
        site.provider_page.assert_called_once_with(url)
        site.purchase_host.assert_called_once_with(url + '/buy')
        self.assertEqual(catalog['providers'][0]['name'], 'Example Airport')
        self.assertEqual(catalog['indicators'], [{
            'id': 'huarun-example-website', 'provider_id': 'huarun-example',
            'role': 'website', 'host': 'example.test', 'source': url,
        }])

    def test_purchase_targets_that_cannot_identify_provider_host_are_ignored(self):
        for url in (
            'https://192.0.2.1/', 'https://[2001:db8::1]/', 'https://www.t.me/brand',
            'https://brand.pages.dev/', 'https://customer:secret@example.test/',
            'https://example.test:1234/', '/local-path', 'https://example.1234/',
        ):
            with self.subTest(url=url):
                self.assertEqual(crawler.external_host(url), '')

    def test_rejects_unknown_page_and_path(self):
        url = crawler.ORIGIN + '/jichang/example'
        page = crawler.ProviderPage(url)
        page.feed('<link rel="canonical" href="https://huarun.win/jichang"><h1>品牌列表</h1>')
        with self.assertRaises(ValueError):
            page.name()
        with self.assertRaises(ValueError):
            crawler.crawl('../api/config')


if __name__ == '__main__':
    unittest.main()
