"""Offline triage for the Orbit training corpus. Python 3.10+."""
import csv
import hashlib
import json
import re
from email import policy
from email.parser import BytesParser
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit
from correlate import report

ROOT = Path(__file__).resolve().parent
GATEWAY = 'mx.orbit.test'
URL = re.compile(r"""https?://[^\s<>"']+""", re.I)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def authentication(message, author):
    """Read the lab gateway's simplified result syntax, without network lookups."""
    fields = [str(v).split(';') for v in message.get_all('Authentication-Results', [])]
    accepted = [f for f in fields if f[0].strip().lower() == GATEWAY]
    result = {'ignored_fields': len(fields) - len(accepted), 'spf': [], 'dkim': [],
              'dmarc': 'unknown', 'aligned_pass': None}
    if len(accepted) != 1 or not author:
        return result
    for clause in accepted[0][1:]:
        props = dict(re.findall(r'([\w.]+)=([^\s;]+)', clause.lower()))
        for method, key in [('spf', 'smtp.mailfrom'), ('dkim', 'header.d')]:
            if method in props:
                domain = props.get(key, '').split('@')[-1]
                result[method].append(dict(status=props[method], domain=domain,
                                           exact_match=domain == author if domain else None))
        if 'dmarc' in props and props.get('header.from') == author:
            result['dmarc'] = props['dmarc']
    records = result['spf'] + result['dkim']
    if any(r['status'] == 'pass' and r['exact_match'] for r in records):
        result['aligned_pass'] = True
    elif result['spf'] and result['dkim'] and all(r['domain'] for r in records):
        result['aligned_pass'] = False
    return result


def host(url):
    try:
        return urlsplit(url).hostname or ''
    except ValueError:
        return ''


def link(target, label=''):
    displayed = host(label.strip())
    return dict(target=target.replace('https://', 'hxxps://').replace('http://', 'hxxp://')
                .replace('.', '[.]'), host=host(target), displayed_host=displayed,
                mismatch=bool(displayed and displayed != host(target)))


class Anchors(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []
        self.target = None

    def handle_starttag(self, tag, attrs):
        if tag == 'a':
            self.target = dict(attrs).get('href')
            self.label = ''

    def handle_data(self, data):
        if self.target:
            self.label += data

    def handle_endtag(self, tag):
        if tag == 'a' and self.target:
            if URL.match(self.target):
                self.links.append(link(self.target, self.label))
            self.target = None


def analyze(raw):
    msg = BytesParser(policy=policy.default).parsebytes(raw)

    def domain(key):
        if len(msg.get_all(key, [])) == 1 and len(msg[key].addresses) == 1:
            return msg[key].addresses[0].domain.lower()
        return ''

    author = domain('From')
    reply = domain('Reply-To')
    auth = authentication(msg, author)
    links, files, flags = [], [], []
    if auth['dmarc'] == 'fail':
        flags.append('Gateway reports DMARC failure')
    if auth['dmarc'] == 'unknown':
        flags.append('Missing or ambiguous gateway evidence')
    if reply and author != reply:
        flags.append('Reply-To differs from From domain')
    for part in msg.walk():
        if part.is_multipart():
            continue
        name = part.get_filename()
        if name or part.get_content_disposition() == 'attachment':
            data = part.get_payload(decode=True) or b''
            name = name or '(unnamed)'
            files.append(dict(name=name, mime=part.get_content_type(), size=len(data),
                              sha256=digest(data), prefix_hex=data[:12].hex()))
            if name.lower().endswith(('.html', '.htm', '.exe', '.js', '.lnk', '.docm')):
                flags.append('Review attachment extension')
            if name.count('.') > 1:
                flags.append('Multiple filename suffixes')
        elif part.get_content_type() == 'text/html':
            parser = Anchors()
            parser.feed(part.get_content())
            links.extend(parser.links)
        elif part.get_content_type() == 'text/plain':
            links.extend(link(u.rstrip('.,)')) for u in URL.findall(part.get_content()))
    if any(item['mismatch'] for item in links):
        flags.append('Displayed and destination hosts differ')
    headers = {key: str(msg.get(key, '')) for key in
               ('From', 'Reply-To', 'Return-Path', 'To', 'Subject', 'Date', 'Message-ID')}
    return dict(sha256=digest(raw), headers=headers, received=msg.get_all('Received', []),
                from_domain=author, authentication=auth, links=links, attachments=files,
                flags=flags)


def summary(records):
    lines = ['# Message triage', '', 'Exact domain comparison against From. An asterisk marks a matching domain, regardless of authentication status. A dash means unavailable.', '',
             '| Case | SPF | DKIM | Aligned pass | Gateway DMARC | Review flags |',
             '|---|---|---|---|---|---|']
    for code, row in records.items():
        auth = row['authentication']
        def render(method):
            return ', '.join(r['status'] + ' ' + r['domain'] + ('\\*' if r['exact_match'] else '')
                             for r in auth[method]) or '-'
        match = {True:'Yes', False:'No', None:'Unknown'}[auth['aligned_pass']]
        flags = ' · '.join(row['flags']) or 'None'
        lines.append(f"| {code} | {render('spf')} | {render('dkim')} | {match} | {auth['dmarc']} | {flags} |")
    return '\n'.join(lines) + '\n'


def main():
    output = ROOT / 'reports'
    output.mkdir(exist_ok=True)
    records = {p.stem: analyze(p.read_bytes()) for p in sorted((ROOT / 'samples').glob('*.eml'))}
    with (ROOT / 'samples/events.csv').open(encoding='utf8') as stream:
        events = list(csv.DictReader(stream))
    for code, row in records.items():
        row['events'] = [e for e in events if e['case'] == code]
    (output / 'evidence.json').write_text(json.dumps(records, indent=2) + '\n', encoding='utf8')
    (output / 'triage.md').write_text(summary(records), encoding='utf8')
    with (output / 'observables.csv').open('w', newline='', encoding='utf8') as stream:
        writer = csv.writer(stream, lineterminator='\n')
        writer.writerow(['case', 'type', 'value'])
        for code, row in records.items():
            for item in row['links']:
                writer.writerow([code, 'url', item['target']])
                writer.writerow([code, 'destination', item['host'].replace('.', '[.]')])
            for item in row['attachments']:
                writer.writerow([code, 'attachment_sha256', item['sha256']])
    (output / 'correlations.md').write_text(report(records, events), encoding='utf8')
    print(f'Analyzed {len(records)} messages. See reports/triage.md')


if __name__ == '__main__':
    main()
