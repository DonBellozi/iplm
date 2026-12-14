import unittest
from validator import inspect

class ValidatorTests(unittest.TestCase):
    def test_normalize(self):
        for raw, expected in [('185,12,10,0/24','185.12.10.0/24'), ('\ufeff 192.0.2.1 / 32','192.0.2.1/32'), ('192.0.2.1–192.0.2.4','192.0.2.1-192.0.2.4'), ('2001:DB8::1','2001:db8::1/128')]:
            self.assertEqual(inspect(raw),(expected,'',''))
    def test_ocr(self):
        for char in 'OoОо':
            self.assertEqual(inspect('192.0.2.'+char)[:2],(None,'192.0.2.0/32'))
        self.assertEqual(inspect('192.0.2.15/24')[:2],(None,'192.0.2.0/24'))
        self.assertEqual(inspect('192.0.2.9-192.0.2.1')[:2],(None,'192.0.2.1-192.0.2.9'))
    def test_invalid(self):
        for raw in ['192.0.2.256','192.0.2.1/33','2001:db8::O','::ffff:192,0,2,1','fe80::1%eth0','bad']:
            self.assertEqual(inspect(raw)[:2],(None,''))

    def test_ipv6_homoglyphs(self):
        for raw, expected in [
            ('2001:678:57с::/48', '2001:678:57c::/48'),
            ('2001:dВ8::/32', '2001:db8::/32'),
            ('2001:db8:аа::/48', '2001:db8:aa::/48'),
            ('2001:db8::АаВС', '2001:db8::aabc/128'),
            ('2001:db8::СЕе', '2001:db8::cee/128'),
            ('2001:db8::а–2001:db8::с', '2001:db8::a-2001:db8::c'),
            ('2001:db8::B', '2001:db8::b/128'),
        ]:
            with self.subTest(raw=raw):
                self.assertEqual(inspect(raw), (expected, '', ''))

    def test_ipv6_remaining_errors(self):
        for raw in ['2001:db8::О', '2001:db8::G', '2001:db8::в',
                    '2001:db8::с/129', '2001:db8::с/64',
                    '2001:db8::с%eth0', '2001:db8::с-2001:db8::а']:
            with self.subTest(raw=raw):
                self.assertEqual(inspect(raw)[:2], (None, ''))
