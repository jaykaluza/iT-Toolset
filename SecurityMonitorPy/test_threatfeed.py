r"""
Tests for the Latest threats module. Run from this folder:  py test_threatfeed.py
Everything here is made up; nothing is downloaded and nothing about this PC is read.
"""

import tempfile
import unittest

import threatfeed as T


def pc(ubr=100, **more):
    base = {'windows': {'build': 26300, 'ubr': ubr, 'release': '26H2', 'server': False, 'arch': 'x64', 'name': 'Windows 11 26H2'}, 'netfx': '4.8.9000.0', 'edge': '140.0.1.1',
            'cpu': '13th Gen Intel(R) Core(TM) i7', 'bios': 'A1', 'biosDate': '2025-01-01', 'maker': 'Example', 'model': 'PC', 'apps': [], 'appx': [],
            'drivers': [{'Name': 'Intel(R) Wireless Bluetooth(R)', 'Version': '23.10.0.1'}],
            'ai': [{'Name': 'open-webui', 'Version': '0.9.0', 'Kind': 'Python package', 'Match': 'open[-_ ]webui'},
                   {'Name': 'Ollama', 'Version': '0.20.0', 'Kind': 'app', 'Match': 'ollama'}]}
    base.update(more)
    return base


PRODUCTS = {'1': 'Windows 11 Version 26H2 for x64-based Systems', '2': 'Windows 11 Version 26H2 for ARM64-based Systems', '3': 'Microsoft Edge (Chromium-based)',
            '4': 'HEIF Image Extension on Windows 11 version 26H2', '5': 'Windows Server 2025'}


def document():
    def fix(product, build, subtype='Security Update', kb='5000001'):
        return {'ProductID': [product], 'FixedBuild': build, 'SubType': subtype, 'Description': {'Value': kb}}

    def flaw(cve, remediations, exploited='No'):
        return {'CVE': cve, 'Title': {'Value': f'{cve} test flaw'}, 'Notes': [{'Title': 'Description', 'Value': '<p>Bad &amp; worse.</p>'}], 'ProductStatuses': [],
                'Threats': [{'Type': 1, 'Description': {'Value': f'Exploited:{exploited}'}}, {'Type': 3, 'Description': {'Value': 'Critical'}}],
                'CVSSScoreSets': [{'BaseScore': 9.1}], 'Remediations': remediations}

    return {'ProductTree': {'FullProductName': [{'ProductID': k, 'Value': v} for k, v in PRODUCTS.items()]},
            'Vulnerability': [flaw('CVE-2026-0001', [fix('1', '10.0.26300.500'), fix('1', '10.0.26300.400', 'Security Hotpatch Update'), fix('2', '10.0.26300.999')], 'Yes'),
                              flaw('CVE-2026-0002', [fix('3', '141.0.0.1')]), flaw('CVE-2026-0003', [fix('4', '1.2.62.0')]),
                              flaw('CVE-2026-0004', [fix('2', '10.0.26300.500'), fix('5', '10.0.26100.500')])]}


def month(computer):
    rows = T.parse_month(document(), computer['windows'])
    return {f['Id']: f for f in T.windows_findings(rows, '2026-Nov', '2026-11-10', computer)}


class Windows(unittest.TestCase):
    def test_older_build_is_affected_and_says_how_to_fix(self):
        found = month(pc(ubr=100))['win:CVE-2026-0001']
        self.assertEqual((found['State'], found['Exploited'], found['Page']), ('affected', True, 'windowsupdate'))
        self.assertIn('10.0.26300.500', found['Why'])
        self.assertIn('KB5000001', ' '.join(found['Fix']))

    def test_patched_and_hotpatched(self):
        self.assertEqual(month(pc(ubr=500))['win:CVE-2026-0001']['State'], 'fixed')
        self.assertEqual(month(pc(ubr=450))['win:CVE-2026-0001']['State'], 'check')

    def test_other_processors_and_servers_are_left_out(self):
        self.assertNotIn('win:CVE-2026-0004', month(pc()))

    def test_edge_and_store_add_on(self):
        self.assertEqual(month(pc())['edge:CVE-2026-0002']['State'], 'affected')
        self.assertEqual(month(pc(edge='141.0.0.1'))['edge:CVE-2026-0002']['State'], 'fixed')
        self.assertEqual(month(pc())['ext:CVE-2026-0003']['State'], 'none')
        old = pc(appx=[{'Name': 'Microsoft.HEIFImageExtension', 'Version': '1.2.0.0'}])
        self.assertEqual(month(old)['ext:CVE-2026-0003']['State'], 'affected')


def entry(cve, text, advisory='', date='2026-11-10', ranges=()):
    return {'cve': cve, 'date': date, 'text': text, 'score': 7.0, 'severity': 'High', 'advisory': advisory, 'ranges': list(ranges)}


class AiAndIntel(unittest.TestCase):
    def state(self, text, **more):
        return T.ai_findings([entry('CVE-2026-1000', text, **more)], pc())[0]['State']

    def test_ai_versions(self):
        self.assertEqual(self.state('Open WebUI before 0.11.4 lets users reach Ollama servers.'), 'affected')
        self.assertEqual(self.state('Open WebUI before 0.8.0 has a flaw.'), 'fixed')
        self.assertEqual(self.state('Open WebUI through 0.9.0 has a flaw.'), 'affected')
        self.assertEqual(self.state('Open WebUI has a flaw.'), 'check')
        self.assertEqual(self.state('SomethingElse before 3.0 talks to Ollama.'), 'none')   # about the other product

    def test_product_named_after_the_opening_words(self):
        text = 'A security flaw has been discovered in Open WebUI up to 0.9.0. Upgrading to version 1.0.0 resolves this.'
        found = T.ai_findings([entry('CVE-2026-1000', text)], pc())[0]
        self.assertEqual((found['State'], found['Title']), ('affected', 'CVE-2026-1000: Open WebUI'))

    def test_database_ranges_are_used(self):
        self.assertEqual(self.state('Ollama allows a thing.', ranges=[['ollama', '0.21.0', '']]), 'affected')

    def test_intel(self):
        found = {f['Id']: f['State'] for f in T.intel_findings([
            entry('CVE-2026-2000', 'Improper access control for some Intel(R) Wireless Bluetooth(R) software before version 23.50.0.3 may allow escalation.', 'intel-sa-00001'),
            entry('CVE-2026-2001', 'Race condition in UEFI firmware for some Intel(R) Processors may allow escalation.', 'intel-sa-00002'),
            entry('CVE-2026-2002', 'Flaw in the Intel(R) TDX module before version 1.5 may allow escalation.', 'intel-sa-00003'),
        ], pc())}
        self.assertEqual(found, {'intel:intel-sa-00001': 'affected', 'intel:intel-sa-00002': 'check', 'intel:intel-sa-00003': 'none'})


class Connection(unittest.TestCase):
    def setUp(self):
        self.real = T.fetch, T.computer, T.S.fetch_kev
        T.computer = pc
        T.S.fetch_kev = lambda: (None, 'failed')

    def tearDown(self):
        T.fetch, T.computer, T.S.fetch_kev = self.real

    def no_network(self, url, timeout=60):
        raise T.Offline('unreachable')

    def test_no_connection_is_said(self):
        T.fetch = self.no_network
        with tempfile.TemporaryDirectory() as folder:
            feed = T.Feed(folder)
            feed.busy = True
            feed.run()
            status = feed.status()
        self.assertTrue(status['offline'])
        self.assertIn('No internet connection', status['message'])
        self.assertIn('no saved list', status['message'])

    def test_saved_list_is_shown_without_a_connection(self):
        T.fetch = self.no_network
        with tempfile.TemporaryDirectory() as folder:
            feed = T.Feed(folder)
            feed.data['ai'] = [entry('CVE-2026-1000', 'Open WebUI before 0.11.4 has a flaw.')]
            feed.data['at'] = {'ai': '2026-11-28T10:00:00+00:00'}
            feed._save()
            again = T.Feed(folder)
            again.busy = True
            again.run()
            self.assertIn('saved on 2026-11-28 10:00', again.status()['message'])
            self.assertEqual(again.listing()['items'][0]['State'], 'affected')

    def test_a_damaged_saved_file_is_ignored(self):
        with tempfile.TemporaryDirectory() as folder:
            for text in ('not json', '[]', '{"months": []}'):
                with open(f'{folder}/{T.CACHE_NAME}', 'w', encoding='utf-8') as f:
                    f.write(text)
                self.assertEqual(T.Feed(folder).data['ai'], [])


class Untrusted(unittest.TestCase):
    def test_markup_and_bad_ids(self):
        self.assertEqual(T.clean('<img src=x onerror=1>hi &lt;b&gt;'), 'hi <b>')       # shown as text; the page escapes it
        self.assertEqual(T.nvd_entries({'vulnerabilities': [{'cve': {'id': 'javascript:alert(1)'}}, {}]}), [])
        self.assertEqual(T.nvd_link('x"y'), '')


if __name__ == '__main__':
    unittest.main()
