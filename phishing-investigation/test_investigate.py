import unittest
from investigate import ROOT, analyze


def sample(n):
    return (ROOT / f'samples/ORB00{n}.eml').read_bytes()


class InvestigationTests(unittest.TestCase):
    def test_unaligned_passes(self):
        auth = analyze(sample(1))['authentication']
        self.assertIs(auth['aligned_pass'], False)
        self.assertEqual((auth['ignored_fields'], auth['dmarc']), (1, 'fail'))

    def test_link_despite_pass(self):
        row = analyze(sample(2))
        self.assertEqual(row['authentication']['dmarc'], 'pass')
        self.assertTrue(row['links'][0]['mismatch'])
        self.assertEqual(row['links'][0]['target'], 'hxxps://check[.]example/benefits')

    def test_decoded_bytes(self):
        a, b = [analyze(sample(i))['attachments'][0] for i in (3, 5)]
        self.assertNotEqual(a['name'], b['name'])
        self.assertEqual(a['sha256'], b['sha256'])
        self.assertEqual(a['sha256'], 'a6951e36ab7f2127851ad1688cf270c93682862d5cbc8243a38c6edf301e57be')

    def test_forward(self):
        row = analyze(sample(4))
        self.assertEqual(len(row['received']), 2)
        self.assertEqual(row['authentication']['spf'][0]['status'], 'fail')
        self.assertTrue(row['authentication']['aligned_pass'])
        self.assertEqual(row['flags'], [])

    def test_untrusted_only(self):
        auth = analyze(sample(5))['authentication']
        self.assertEqual(auth['dmarc'], 'unknown')
        self.assertIsNone(auth['aligned_pass'])

    def test_duplicate_gateway(self):
        raw = b'Authentication-Results: mx.orbit.test; dmarc=pass header.from=orbit.test\r\n'
        self.assertEqual(analyze(raw + sample(1))['authentication']['dmarc'], 'unknown')

    def test_second_signature(self):
        raw = sample(1).replace(b'dkim=pass', b'dkim=pass header.d=orbit.test; dkim=pass')
        auth = analyze(raw)['authentication']
        self.assertEqual(len(auth['dkim']), 2)
        self.assertTrue(auth['aligned_pass'])

    def test_subdomain_is_not_exact(self):
        raw = sample(4).replace(b'header.d=orbit.test', b'header.d=mail.orbit.test')
        auth = analyze(raw)['authentication']
        self.assertFalse(auth['aligned_pass'])
        self.assertEqual(auth['dmarc'], 'pass')

    def test_reply_and_suffix(self):
        self.assertEqual(len(analyze(sample(3))['flags']), 3)
