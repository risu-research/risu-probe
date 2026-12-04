"""Restricted research CLI; stdout is a fixed vocabulary, not raw evidence."""
import os, sys, json, re

MAX_REQUEST = 32768
ROLES = ('zip','sqlite')
FIELDS = {'run':('provider','repository','run'), 'attempt':('provider','repository','run','attempt'), 'job':('provider','repository','run','attempt','job')}
STATES = {'MATCH','DIFFER','UNKNOWN'}
ACQUIRE = {'ACQUIRED_BYTES','INVALID_INPUT','OFFLINE_REQUIRED','SIDECAR_PRESENT','UNSUPPORTED_FILE','INPUT_LIMIT','CHANGED_DURING_READ','ACQUISITION_FAILED','NOT_REQUESTED'}
FORMATS = {'CHECKED_SUBSET','UNSUPPORTED_ZIP','ZIP_LIMIT','INVALID_ZIP','INVALID_SQLITE','WAL_UNSUPPORTED','SQLITE_SCHEMA_UNSUPPORTED','SQLITE_LIMIT','PARSER_FAILED','INVALID_INPUT','INPUT_LIMIT','OFFLINE_REQUIRED','UNKNOWN'}
ISSUES = {'INVALID_SCOPE','INVALID_TARGET','INVALID_ENTRIES','UNEXPECTED_ENTRY','MISSING_ROLE','DUPLICATE_ROLE','MISSING_OR_UNSUPPORTED_BYTES','MISSING_OR_INVALID_RECORD','MISSING_OR_INVALID_DIGEST','DECLARATION_REQUIRED','MISSING_OR_INVALID_SCOPE','MISSING_OR_INVALID_SCOPE_FIELD'}
class BadRequest(Exception): pass

def pairs(items):
    out = {}
    for k,v in items:
        if k in out: raise BadRequest()
        out[k] = v
    return out

def reject(_): raise BadRequest()
def number(s):
    if len(s)>19: raise BadRequest()
    return int(s)
def decode(raw):
    if not raw or len(raw)>MAX_REQUEST: raise BadRequest()
    try: return json.loads(raw.decode('utf-8'),object_pairs_hook=pairs,parse_constant=reject,parse_float=reject,parse_int=number)
    except (ValueError,UnicodeError,RecursionError): raise BadRequest() from None

def fields(d, allowed, required=()):
    if type(d) is not dict or not set(d)<=set(allowed) or not set(required)<=set(d): raise BadRequest()

def request(d):
    fields(d, ('level','target','entries','offline'), ('level','target','entries','offline'))
    level=d['level']
    if type(level) is not str or level not in FIELDS or type(d['offline']) is not bool: raise BadRequest()
    fields(d['target'],FIELDS[level],FIELDS[level])
    entries=d['entries']
    if type(entries) is not list or len(entries)>16: raise BadRequest()
    for e in entries:
        fields(e,('role','file','record'),('role',))
        if type(e['role']) is not str or e['role'] not in ROLES: raise BadRequest()
        if 'file' in e and type(e['file']) is not str: raise BadRequest()
        if 'record' in e:
            rec=e['record']; fields(rec,('digest','kind','scope'))
            if 'scope' in rec: fields(rec['scope'],FIELDS[level])
    return d

def token(x, allowed):
    if type(x) is not str or x not in allowed: raise RuntimeError()
    return x

def issues(x):
    if type(x) is not list or len(x)>16: raise RuntimeError()
    return [token(v,ISSUES) for v in x]

def base(code='INVALID_REQUEST'):
    return {'schema':'risu.private-review.v0','status':code,'question':'BYTES_DECLARATIONS_AND_OFFLINE_FORMAT_SUBSET','verdict':'UNKNOWN','opaque_verdict':'UNKNOWN','scope':'UNKNOWN','roles':{},'issues':[], 'actual_generation':'UNKNOWN','authentication':'UNKNOWN','effect':'UNKNOWN','live_consistency':'UNKNOWN','retry_authorized':False}

def project(result, acquisitions, level):
    # No passthrough of backend objects, paths, values, exceptions, or extra keys.
    out=base('REVIEWED'); core=result['opaque']; out['scope']=token(core['scope'],set(FIELDS)|{'INVALID'})
    if result['question']!=out['question'] or core['question']!='OPAQUE_BYTES_AND_DECLARED_LINKAGE': raise RuntimeError()
    out['verdict']=token(result['verdict'],STATES);out['opaque_verdict']=token(core['verdict'],STATES)
    out['issues']=issues(core['issues'])
    for r in ROLES:
        d=core['roles'].get(r,{'digest':'UNKNOWN','declared_linkage':'UNKNOWN','issues':[]})
        out['roles'][r]={'acquisition':token(acquisitions[r],ACQUIRE),'format':token(result['format_checks'][r],FORMATS),'digest':token(d['digest'],STATES),'declared_linkage':token(d['declared_linkage'],STATES),'issues':issues(d['issues'])}
    # Defense in depth: support requires exactly two complete roles, narrow scope, no errors.
    if out['verdict']=='MATCH' and (out['scope']!=level or out['opaque_verdict']!='MATCH' or out['issues'] or any(d['acquisition']!='ACQUIRED_BYTES' or d['format']!='CHECKED_SUBSET' or d['digest']!='MATCH' or d['declared_linkage']!='MATCH' or d['issues'] for d in out['roles'].values())): raise RuntimeError()
    return out

def review(d, backend):
    entries=[]; acquisitions={r:'NOT_REQUESTED' for r in ROLES}
    fd=os.open('.',os.O_RDONLY|os.O_DIRECTORY)
    try:
        for e in d['entries']:
            r=e['role']; blob=None
            # Never acquire ambiguous duplicates.
            if sum(v['role']==r for v in d['entries'])==1 and 'file' in e:
                blob,acquisitions[r]=backend.acquire(fd,e['file'],r,offline=d['offline'])
            entries.append({'role':r,'blob':blob,'record':e.get('record')})
        return project(backend.combined(entries,d['target'],d['level'],offline=d['offline']), acquisitions,d['level'])
    finally: os.close(fd)

def main(backend=None):
    # Save response descriptor, silence inherited process diagnostic streams.
    saved=os.dup(1)
    try:
        with open(os.devnull,'wb') as sink:
            os.dup2(sink.fileno(),1);os.dup2(sink.fileno(),2)
        try:
            if len(sys.argv)!=1: raise BadRequest()
            d=request(decode(sys.stdin.buffer.read(MAX_REQUEST+1)))
            if backend is None:
                sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
                import intake206 as backend
            result=review(d,backend)
            rc={'MATCH':0,'DIFFER':1,'UNKNOWN':2}[result['verdict']]
        except BadRequest: result=base();rc=2
        except (Exception,KeyboardInterrupt): result=base('INTERNAL_ERROR');rc=3
        data=(json.dumps(result,ensure_ascii=True,separators=(',',':'),sort_keys=True)+'\n').encode('ascii')
        while data:
            n=os.write(saved,data)
            if n<=0: return 3
            data=data[n:]
        return rc
    except OSError: return 3
    finally: os.close(saved)

if __name__=='__main__': raise SystemExit(main())
