"""Fixed two-role, opaque evidence declaration checker. No file IO."""
import hashlib
import re

ROLES = ('zip', 'sqlite')
FIELDS = {'legacy': ('label',), 'run': ('provider', 'repository', 'run'),
          'attempt': ('provider', 'repository', 'run', 'attempt'),
          'job': ('provider', 'repository', 'run', 'attempt', 'job')}
LIMIT = 64 * 1024 * 1024


def valid_field(key, value):
    if key in ('provider', 'label'):
        return type(value) is str and 0 < len(value) <= 128 and value.isascii() and all(c.isalnum() or c in '._:/-' for c in value)
    return type(value) is int and 0 < value < 2**63


def verdict(states):
    return 'DIFFER' if 'DIFFER' in states else 'UNKNOWN' if 'UNKNOWN' in states else 'MATCH'


def check(entries, target, level='run'):
    out = {'question': 'OPAQUE_BYTES_AND_DECLARED_LINKAGE', 'scope': 'INVALID',
           'verdict': 'UNKNOWN', 'roles': {}, 'issues': [],
           'actual_generation': 'UNKNOWN', 'authentication': 'UNKNOWN',
           'format_semantics': 'UNKNOWN', 'effect': 'UNKNOWN', 'retry_authorized': False}
    if type(level) is not str or level not in FIELDS:
        out['issues'].append('INVALID_SCOPE'); return out
    out['scope'] = level
    fields = FIELDS[level]
    if type(target) is not dict or not all(valid_field(k, target.get(k)) for k in fields):
        out['issues'].append('INVALID_TARGET'); return out
    if type(entries) is not list or len(entries) > 16:
        out['issues'].append('INVALID_ENTRIES'); return out
    groups = {role: [] for role in ROLES}
    for entry in entries:
        if type(entry) is not dict or type(entry.get('role')) is not str or entry['role'] not in groups:
            if 'UNEXPECTED_ENTRY' not in out['issues']:
                out['issues'].append('UNEXPECTED_ENTRY')
            continue
        groups[entry['role']].append(entry)
    states = ['UNKNOWN'] if out['issues'] else []
    for role in ROLES:
        detail = {'digest': 'UNKNOWN', 'declared_linkage': 'UNKNOWN', 'issues': []}
        out['roles'][role] = detail
        group = groups[role]
        if len(group) != 1:
            detail['issues'].append('MISSING_ROLE' if not group else 'DUPLICATE_ROLE')
        else:
            entry = group[0]; blob = entry.get('blob'); record = entry.get('record')
            if type(blob) is not bytes or len(blob) > LIMIT:
                detail['issues'].append('MISSING_OR_UNSUPPORTED_BYTES')
            if type(record) is not dict:
                detail['issues'].append('MISSING_OR_INVALID_RECORD')
            else:
                digest = record.get('digest')
                if type(digest) is not str or re.fullmatch(r'[0-9a-f]{64}', digest) is None:
                    detail['issues'].append('MISSING_OR_INVALID_DIGEST')
                elif type(blob) is bytes and len(blob) <= LIMIT:
                    detail['digest'] = 'MATCH' if hashlib.sha256(blob).hexdigest() == digest else 'DIFFER'
                kind = record.get('kind')
                scope = record.get('scope')
                if type(kind) is not str or kind != 'declared':
                    detail['issues'].append('DECLARATION_REQUIRED')
                elif type(scope) is not dict:
                    detail['issues'].append('MISSING_OR_INVALID_SCOPE')
                else:
                    comparisons = [('UNKNOWN' if not valid_field(k, scope.get(k)) else
                                    'MATCH' if scope[k] == target[k] else 'DIFFER') for k in fields]
                    detail['declared_linkage'] = verdict(comparisons)
                    if 'UNKNOWN' in comparisons:
                        detail['issues'].append('MISSING_OR_INVALID_SCOPE_FIELD')
        states.extend((detail['digest'], detail['declared_linkage']))
    out['verdict'] = verdict(states)
    return out


def legacy(blobs, records, target):
    """B204 regression only. Labels are not provider identities."""
    entries = []
    for name, role in (('a.zip', 'zip'), ('b.db', 'sqlite')):
        if name not in blobs and name not in records:
            continue
        rec = records.get(name)
        entries.append({'role': role, 'blob': blobs.get(name), 'record':
                        {'digest': rec.get('digest'), 'kind': 'declared', 'scope': {'label': rec.get('run')}}
                        if type(rec) is dict else None})
    if set(blobs).union(records) - {'a.zip','b.db'}:
        entries.append({'role': 'unexpected'})
    return check(entries, {'label': target}, 'legacy')
