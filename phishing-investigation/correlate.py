"""Find repeated evidence and exact proxy matches in the synthetic Orbit corpus."""
from collections import defaultdict


def correlate(records, events):
    index = defaultdict(set)
    for case, record in records.items():
        for link in record['links']:
            if link['host']:
                index['host', link['host'].replace('.', '[.]')].add(case)
                index['url', link['target']].add(case)
        for file in record['attachments']:
            index['sha256', file['sha256']].add(case)

    shared = [{'kind': key, 'value': value, 'cases': sorted(cases)}
              for (key, value), cases in sorted(index.items()) if len(cases) > 1]
    visits = []
    for event in events:
        if event['source'] != 'proxy' or event['event'] != 'allowed':
            continue
        # Lab proxy rows contain a device and an HTTPS host/path without scheme.
        device, _, path = event['detail'].partition(' ')
        target = 'hxxps://' + path.replace('.', '[.]')
        cases = index.get(('url', target))
        if cases:
            visits.append(dict(utc=event['utc'], device=device, target=target,
                               candidates=sorted(cases)))
    return shared, visits


def report(records, events):
    shared, visits = correlate(records, events)
    lines = ['# Cross-message evidence', '', '## Shared values', '']
    for item in shared:
        lines.append(f"- **{item['kind']}** · {', '.join(item['cases'])} · `{item['value']}`")
    lines.extend(['', '## Allowed proxy requests matching an exact URL', ''])
    for visit in visits:
        lines.append(f"- {visit['utc']} · {visit['device']} · `{visit['target']}`"
                     f" · candidate messages {', '.join(visit['candidates'])}")
    lines.extend(['', 'Matching uses the HTTPS host and path recorded by the lab proxy. '
                  'It ignores event case labels. A match alone cannot establish which '
                  'message prompted a request, who made it or what they submitted.',
                  '', 'A shared host supports a wider mail search. A shared file hash '
                  'supports comparison of decoded content. Neither proves common authorship.'])
    return '\n'.join(lines) + '\n'
