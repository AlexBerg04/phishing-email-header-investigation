import csv
import unittest
from correlate import correlate
from investigate import ROOT, analyze


class CorrelationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = {p.stem: analyze(p.read_bytes()) for p in (ROOT / 'samples').glob('*.eml')}
        with (ROOT / 'samples/events.csv').open(encoding='utf8') as stream:
            cls.events = list(csv.DictReader(stream))

    def test_shared_observables(self):
        shared, _ = correlate(self.rows, self.events)
        self.assertEqual([(x['kind'], x['cases']) for x in shared],
                         [('host', ['ORB001', 'ORB002']), ('sha256', ['ORB003', 'ORB005'])])

    def test_proxy_independent_of_case_labels(self):
        _, visits = correlate(self.rows, [dict(e, case='wrong') for e in self.events])
        self.assertEqual([v['candidates'] for v in visits], [['ORB002']])

    def test_same_host_different_path(self):
        event = dict(source='proxy', event='allowed', detail='WS07 check.example/unrelated')
        self.assertEqual(correlate(self.rows, [event])[1], [])

    def test_duplicate_links_do_not_create_cross_case_matches(self):
        row = self.rows['ORB002']
        self.assertEqual(correlate({'A': dict(row, links=row['links'] * 2)}, []), ([], []))
