"""Original bounded query exercises and optional loopback Elasticsearch retest.

CC0-1.0. The offline evaluator is a narrow teaching model, NOT Elasticsearch.
Live mode touches only its newly created teaching index, then deletes that index.
"""
from datetime import datetime, timezone
from pathlib import Path
import argparse
import getpass
import json
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request
import uuid

MAPPING = {'properties': {'@timestamp': {'type': 'date'}, 'event': {'properties': {'module': {'type': 'keyword'}}},
                         'zeek': {'properties': {'uid': {'type': 'keyword'}}},
                         'source': {'properties': {'ip': {'type': 'ip'}, 'port': {'type': 'integer'}}},
                         'destination': {'properties': {'ip': {'type': 'ip'}, 'port': {'type': 'integer'}}},
                         'http': {'properties': {'response': {'properties': {'status_code': {'type': 'integer'}}}}}}}


def field(document, name):
    value = document
    for key in name.split('.'):
        if not isinstance(value, dict) or key not in value: return None
        value = value[key]
    return value


def timestamp(value):
    if not isinstance(value, str): raise ValueError('Expected an ISO timestamp string.')
    result = datetime.fromisoformat(value.replace('Z', '+00:00'))
    if result.tzinfo is None: raise ValueError('Explicit timestamp timezone is required.')
    return result.timestamp()


def matches(document, clause):
    if not isinstance(clause, dict): raise ValueError('Expected a query object.')
    if clause == {'match_all': {}}: return True
    if set(clause) == {'term'} and isinstance(clause['term'], dict) and len(clause['term']) == 1:
        name, value = next(iter(clause['term'].items()))
        if name not in ['event.module', 'zeek.uid', 'source.ip', 'source.port', 'destination.ip', 'destination.port', 'http.response.status_code']:
            raise ValueError('Unknown/unmapped exact field; this teaching evaluator cannot infer text analysis.')
        observed = field(document, name)
        # JSON bool is not an integer field value in this deliberately strict model.
        return type(observed) is type(value) and observed == value
    if set(clause) == {'range'} and isinstance(clause['range'], dict) and set(clause['range']) == {'@timestamp'}:
        bounds = clause['range']['@timestamp']
        if not isinstance(bounds, dict) or not bounds or not set(bounds) <= {'gte', 'gt', 'lte', 'lt'}: raise ValueError('Unsupported time range operator.')
        value = timestamp(document['@timestamp'])
        operations = {'gte': lambda a, b: a >= b, 'gt': lambda a, b: a > b, 'lte': lambda a, b: a <= b, 'lt': lambda a, b: a < b}
        return all(operations[op](value, timestamp(bound)) for op, bound in bounds.items())
    if set(clause) == {'bool'} and isinstance(clause['bool'], dict) and set(clause['bool']) <= {'filter', 'must_not'}:
        positive = clause['bool'].get('filter', []); negative = clause['bool'].get('must_not', [])
        if not isinstance(positive, list) or not isinstance(negative, list) or len(positive) + len(negative) > 16: raise ValueError('Invalid bounded bool query.')
        # Evaluate each clause, including later clauses after a non-match, so bad
        # query structure cannot silently become a valid empty result.
        selected = [matches(document, c) for c in positive]; excluded = [matches(document, c) for c in negative]
        return all(selected) and not any(excluded)
    raise ValueError('Query form outside the documented teaching subset.')


def normalize(http_records):
    documents = []
    for row in http_records:
        if not isinstance(row.get('status_code'), int): continue
        documents.append({'@timestamp': datetime.fromtimestamp(row['ts'], timezone.utc).isoformat(), 'event': {'module': 'zeek'}, 'zeek': {'uid': row['uid']},
                          'source': {'ip': row['id.orig_h'], 'port': row['id.orig_p']}, 'destination': {'ip': row['id.resp_h'], 'port': row['id.resp_p']},
                          'http': {'response': {'status_code': row['status_code']}}})
    return documents


def exercises(documents):
    if not isinstance(documents, list) or not 1 <= len(documents) <= 32: raise ValueError('Provide 1–32 complete teaching HTTP documents.')
    for document in documents:
        if not isinstance(document, dict) or not isinstance(field(document, 'zeek.uid'), str) or type(field(document, 'http.response.status_code')) is not int:
            raise ValueError('Invalid teaching document schema.')
        timestamp(document.get('@timestamp'))
    start = timestamp(min(d['@timestamp'] for d in documents)); end = timestamp(max(d['@timestamp'] for d in documents)) + 60
    iso = lambda t: datetime.fromtimestamp(t, timezone.utc).isoformat()
    scope = [{'term': {'event.module': 'zeek'}}, {'range': {'@timestamp': {'gte': iso(start), 'lt': iso(end)}}}]
    queries = {
        'visible-records': {'match_all': {}},
        'http-allowed': {'bool': {'filter': scope + [{'term': {'http.response.status_code': 200}}]}},
        'http-denied': {'bool': {'filter': scope + [{'term': {'http.response.status_code': 403}}]}},
        'wrong-clock-window': {'range': {'@timestamp': {'gte': iso(start + 3600), 'lt': iso(end + 3600)}}},
        'exclude-denied': {'bool': {'filter': scope, 'must_not': [{'term': {'http.response.status_code': 403}}]}},
    }
    results = {name: {'query': query, 'matched_uids': [d['zeek']['uid'] for d in documents if matches(d, query)]} for name, query in queries.items()}
    try: matches(documents[0], {'term': {'http.response.status_code.keyword': 200}})
    except ValueError as error: broken = {'status': 'query-error', 'reason': str(error)}
    return {'status': 'model-checked', 'engine_executed': False, 'source': 'Normalized actual Zeek records when available; narrow Python model evaluates the explicit subset.',
            'documents': documents, 'mapping': MAPPING, 'queries': results, 'broken-field': broken,
            'limits': 'No Elasticsearch engine, analyzer, index ingestion or cluster permissions are established by this offline model.'}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs): return None


def live(endpoint, documents, *, api_key=None, ca_file=None):
    if not isinstance(documents, list) or not 1 <= len(documents) <= 32 or len(json.dumps(documents).encode()) > 65536:
        raise ValueError('Provide 1–32 teaching documents within 64 KiB.')
    parsed = urllib.parse.urlsplit(endpoint)
    if parsed.scheme not in ['http', 'https'] or parsed.hostname not in ['127.0.0.1', '::1'] or parsed.username or parsed.password or parsed.path not in ['', '/'] or parsed.query or parsed.fragment:
        raise ValueError('Use a literal loopback HTTP(S) origin without userinfo, path, query or fragment.')
    if api_key and parsed.scheme != 'https': raise ValueError('API-key mode requires HTTPS and a trusted CA.')
    if api_key and not re.fullmatch(r'[A-Za-z0-9+/=_-]{1,4096}', api_key): raise ValueError('Invalid API-key encoding.')
    expected_queries = exercises(documents)['queries']
    context = ssl.create_default_context(cafile=str(ca_file) if ca_file else None)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(), urllib.request.HTTPSHandler(context=context))
    index = 'teaching-b013-' + uuid.uuid4().hex[:12]
    if not re.fullmatch(r'teaching-b013-[a-f0-9]{12}', index): raise ValueError('Invalid owned index name.')
    def request(method, path, value=None, ndjson=None):
        body = ndjson if ndjson is not None else json.dumps(value).encode() if value is not None else None
        headers = {'Content-Type': 'application/x-ndjson' if ndjson is not None else 'application/json'}
        if api_key: headers['Authorization'] = 'ApiKey ' + api_key
        req = urllib.request.Request(endpoint.rstrip('/') + path, data=body, method=method, headers=headers)
        with opener.open(req, timeout=5) as response:
            if response.headers.get('X-Elastic-Product') != 'Elasticsearch': raise ValueError('Endpoint did not identify Elasticsearch.')
            data = response.read(1048577)
        if len(data) > 1048576: raise ValueError('Response exceeds 1 MiB bound.')
        return json.loads(data)
    report = {'status': 'inconclusive', 'engine_executed': False, 'index': index, 'results': {}, 'credentials_recorded': False}
    created = False
    creation_attempted = False
    try:
        server = request('GET', '/')
        report['version'] = server.get('version', {}).get('number')
        creation_attempted = True
        creation = request('PUT', '/' + index, {'mappings': MAPPING}); created = True
        if creation.get('acknowledged') is not True: raise ValueError('Index creation was not acknowledged.')
        lines = []
        for ordinal, document in enumerate(documents): lines.extend([json.dumps({'index': {'_id': str(ordinal)}}), json.dumps(document)])
        ingestion = request('POST', '/' + index + '/_bulk?refresh=wait_for', ndjson=('\n'.join(lines) + '\n').encode())
        if ingestion.get('errors'): raise ValueError('Bulk item errors; an empty search would not be a valid negative.')
        for name, exercise in expected_queries.items():
            value = request('POST', '/' + index + '/_search', {'size': 32, 'track_total_hits': True, 'query': exercise['query']})
            if value.get('timed_out') or value.get('_shards', {}).get('failed', 0): raise ValueError('Partial/timed-out search; result is inconclusive.')
            hits = value['hits']; total = hits['total']
            if not isinstance(total, dict) or total.get('relation') != 'eq' or total['value'] > 32: raise ValueError('Exact bounded hit total is required.')
            uids = sorted(hit['_source']['zeek']['uid'] for hit in hits['hits'])
            if len(uids) != total['value']: raise ValueError('Incomplete hit list.')
            if uids != sorted(exercise['matched_uids']): raise ValueError('Engine/model control disagreement: ' + name)
            report['results'][name] = {'query': exercise['query'], 'hits': total['value'], 'matched_uids': uids, 'failed_shards': 0}
        report.update({'status': 'passed', 'engine_executed': True})
    except (OSError, ValueError, KeyError, urllib.error.URLError) as error:
        # Do not log request headers/API keys or arbitrary response bodies.
        report['error'] = type(error).__name__ + ': ' + str(error)
    finally:
        if created:
            try: request('DELETE', '/' + index); report['owned_index_removed'] = True
            except (OSError, ValueError, urllib.error.URLError): report['owned_index_removed'] = False; report['status'] = 'cleanup-required'
        elif creation_attempted:
            # A dropped/error response cannot prove that creation had no effect.
            # Do not delete an index whose successful creation is unconfirmed.
            report['owned_index_removed'] = False
            report['status'] = 'cleanup-required'
            report['cleanup_note'] = 'Creation was attempted but not confirmed. The local owner must verify the reported candidate index; no existing index is automatically deleted.'
        else: report['owned_index_removed'] = 'Index creation was not attempted.'
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--documents', type=Path, required=True); parser.add_argument('--endpoint')
    parser.add_argument('--ca', type=Path); parser.add_argument('--ask-api-key', action='store_true')
    args = parser.parse_args()
    if args.documents.stat().st_size > 65536: raise ValueError('Document input exceeds 64 KiB.')
    documents = json.loads(args.documents.read_text())
    if not isinstance(documents, list) or not 1 <= len(documents) <= 32: raise ValueError('Provide 1–32 teaching documents.')
    key = getpass.getpass('Local Elasticsearch API key: ') if args.ask_api_key else None
    result = live(args.endpoint, documents, api_key=key, ca_file=args.ca) if args.endpoint else exercises(documents)
    print(json.dumps(result, indent=2)); return 0 if result['status'] in ['passed', 'model-checked'] else 2


if __name__ == '__main__': raise SystemExit(main())
