"""Development companion for the exact B230 wheel. Local trusted inputs only."""
import hashlib, json, os, pathlib, sys
from risu_evidence208 import artifact227 as a, cli207 as c, launcher
from risu_beta_cli import supported
U,M,D='UNKNOWN','MATCH','DIFFER'
MAX_SLOTS=4
SCHEMA='risu.expected-evidence-plan.v1'
REQUEST='risu.plan-review-request.v1'
REPORT='risu.plan-review.v1'

def encoded(o):return json.dumps(o,sort_keys=True,separators=(',',':')).encode('ascii')
def h(b):return hashlib.sha256(b).hexdigest()
def base(status):return {'schema':REPORT,'status':status,'plan_acquisition':'NOT_REQUESTED','plan_pin':U,'required_slots':0,'slots':[],'verdict':U,'authentication':U,'actual_generation':U,'effect':U,'live_consistency':U,'retry_authorized':False}
def requirement(q):
    a.exact(q,('target','receipt_sha256','archive_sha256','member_path'))
    # Reuse original request validator, with harmless placeholder leaves.
    a.request(compose(q,{'receipt_file':'receipt.json','archive_file':'archive.zip','comparison_file':'comparison.db'}))
    return q

def compose(q,b):
    x={'offline':True,'target':q['target'],'receipt':{'file':b['receipt_file'],'sha256':q['receipt_sha256']},'archive':{'file':b['archive_file'],'sha256':q['archive_sha256']},'member':{'path':q['member_path']}}
    if 'comparison_file' in b:x['member']['comparison_file']=b['comparison_file']
    return x

def plan(raw):
    p=c.decode(raw);a.exact(p,('schema','requirements'))
    if p['schema']!=SCHEMA or type(p['requirements']) is not list or not 1<=len(p['requirements'])<=MAX_SLOTS:raise c.BadRequest()
    for r in p['requirements']:requirement(r)
    # Duplicate questions cannot count as distinct requirements.
    if len({encoded(r) for r in p['requirements']})!=len(p['requirements']):raise c.BadRequest()
    return p['requirements']

def envelope(raw):
    q=c.decode(raw);a.exact(q,('schema','offline','plan','bindings'))
    if q['schema']!=REQUEST or q['offline'] is not True:raise c.BadRequest()
    a.exact(q['plan'],('file','sha256'))
    if not a.leaf(q['plan']['file']) or not a.digest(q['plan']['sha256']):raise c.BadRequest()
    if type(q['bindings']) is not list or len(q['bindings'])>MAX_SLOTS:raise c.BadRequest()
    b={}
    for x in q['bindings']:
        c.fields(x,('slot','receipt_file','archive_file','comparison_file'),('slot','receipt_file','archive_file'))
        n=x['slot']; names=[v for k,v in x.items() if k!='slot']
        if type(n) is not int or not 1<=n<=MAX_SLOTS or n in b or not all(a.leaf(v) for v in names):raise c.BadRequest()
        if len({a.canon(v) for v in names+[q['plan']['file']]})!=len(names)+1:raise c.BadRequest()
        b[n]=x
    return q['plan'],b

def review(raw,backend):
    try:p,b=envelope(raw)
    except c.BadRequest:return base('INVALID_REQUEST'),2
    o=base('PLAN_UNAVAILABLE');root=os.open('.',os.O_RDONLY|os.O_DIRECTORY)
    try:pb,o['plan_acquisition']=a.acquire(root,p['file'],c.MAX_REQUEST)
    finally:os.close(root)
    if pb is None:return o,2
    o['plan_pin']=M if h(pb)==p['sha256'] else D
    if o['plan_pin']==D:o.update(status='PLAN_PIN_DIFFER',verdict=D);return o,1
    try:
        reqs=plan(pb)
        if any(n>len(reqs) for n in b):raise c.BadRequest()
        # Validate all bound requests before any evidence processing.
        requests={n:a.request(compose(reqs[n-1],x)) for n,x in b.items()}
    except c.BadRequest:o['status']='INVALID_PLAN_OR_BINDINGS';return o,2
    o.update(status='REVIEWED',required_slots=len(reqs))
    for n in range(1,len(reqs)+1):
        if n not in requests:o['slots'].append({'slot':n,'status':'BINDING_MISSING','report':None});continue
        r=a.review(requests[n],backend)
        rc={M:0,D:1,U:2}[r['verdict']]
        a.validate(encoded(r),rc)
        o['slots'].append({'slot':n,'status':'REVIEWED','report':r})
    states=[s['report']['verdict'] if s['report'] is not None else U for s in o['slots']]
    o['verdict']=D if D in states else M if all(x==M for x in states) else U
    return o,{M:0,D:1,U:2}[o['verdict']]

def validate(raw,rc):
    o=c.decode(raw);a.exact(o,base(''))
    status=o['status'];z=base(status)
    for k in ('schema','authentication','actual_generation','effect','live_consistency','retry_authorized'):
        if type(o[k]) is not type(z[k]) or o[k]!=z[k]:raise ValueError()
    if type(o['required_slots']) is not int or type(o['slots']) is not list:raise ValueError()
    ac=o['plan_acquisition'];pin=o['plan_pin']
    if status in ('INVALID_REQUEST','INTERNAL_ERROR'):
        if o!=z or rc!=(3 if status=='INTERNAL_ERROR' else 2):raise ValueError()
        return o
    if status=='PLAN_UNAVAILABLE':
        if ac not in ('UNSUPPORTED_FILE','INPUT_LIMIT','CHANGED_DURING_READ','ACQUISITION_FAILED') or pin!=U:raise ValueError()
    elif status=='PLAN_PIN_DIFFER':
        if ac!='ACQUIRED_BYTES' or pin!=D:raise ValueError()
    elif status in ('INVALID_PLAN_OR_BINDINGS','REVIEWED'):
        if ac!='ACQUIRED_BYTES' or pin!=M:raise ValueError()
    else:raise ValueError()
    if status!='REVIEWED':
        v=D if status=='PLAN_PIN_DIFFER' else U
        if o['required_slots']!=0 or o['slots'] or o['verdict']!=v or rc!={D:1,U:2}[v]:raise ValueError()
        return o
    if not 1<=o['required_slots']<=MAX_SLOTS or len(o['slots'])!=o['required_slots']:raise ValueError()
    states=[]
    for n,s in enumerate(o['slots'],1):
        a.exact(s,('slot','status','report'))
        if type(s['slot']) is not int or s['slot']!=n:raise ValueError()
        if s['status']=='BINDING_MISSING' and s['report'] is None:states.append(U)
        elif s['status']=='REVIEWED' and type(s['report']) is dict and s['report']['status']=='REVIEWED':
            r=s['report'];v=r['verdict'];a.validate(encoded(r),{M:0,D:1,U:2}[v]);states.append(v)
        else:raise ValueError()
    v=D if D in states else M if all(x==M for x in states) else U
    if o['verdict']!=v or rc!={M:0,D:1,U:2}[v]:raise ValueError()
    return o

def child():
    saved=os.dup(1)
    try:
        with open(os.devnull,'wb') as sink:os.dup2(sink.fileno(),1);os.dup2(sink.fileno(),2)
        try:
            sys.path.insert(0,str(pathlib.Path(a.__file__).resolve().parent));import intake206 as backend
            o,rc=review(sys.stdin.buffer.read(c.MAX_REQUEST+1),backend)
        except (Exception,KeyboardInterrupt):o,rc=base('INTERNAL_ERROR'),3
        data=encoded(o)+b'\n'
        while data:
            n=os.write(saved,data)
            if n<=0:return 3
            data=data[n:]
        return rc
    finally:os.close(saved)

def main():
    if sys.argv[1:]==['--child']:return child()
    if sys.argv[1:] or not supported():o,rc=base('INVALID_REQUEST'),2
    else:
        try:
            raw,rc=launcher.run_child([sys.executable,'-I','-B',str(pathlib.Path(__file__).resolve()),'--child']);o=validate(raw,rc)
        except (Exception,KeyboardInterrupt):o,rc=base('INTERNAL_ERROR'),3
    print(encoded(o).decode('ascii'));return rc
if __name__=='__main__':raise SystemExit(main())
