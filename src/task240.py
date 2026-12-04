"""Offline review of pinned expected changes and all declared CI links."""
import json, os, pathlib, re, sys
import git239 as g
import plan236 as p
from risu_evidence208 import artifact227 as a, cli207 as c, launcher
M,D,U=p.M,p.D,p.U
RC={M:0,D:1,U:2}; PLAN='risu.task-plan.v1'; REQUEST='risu.task-request.v1'; REPORT='risu.task-review.v1'; RECORD='risu.task-observation.v1'
AC={'UNSUPPORTED_FILE','INPUT_LIMIT','CHANGED_DURING_READ','ACQUISITION_FAILED'}
HELP='''Usage: risu-probe-evidence review [--format json|text | --record] < request.json
Review expected Git changes and required CI artifact evidence together.
Use --record to save a private observation for a later review (no previous input).
Exit: 0 MATCH, 1 DIFFER, 2 UNKNOWN/invalid, 3 internal failure.
'''
def require(ok):
    if not ok:raise ValueError()
def reduce(v):return D if D in v else M if v and all(x==M for x in v) else U
def pin(x):
    a.exact(x,('file','sha256'));require(a.leaf(x['file']) and a.digest(x['sha256']))
def parse(raw,record=False):
    q=c.decode(raw);c.fields(q,('schema','offline','plan','repo','commit','bindings','previous'),('schema','offline','plan','repo','commit','bindings'))
    require(q['schema']==REQUEST and q['offline'] is True and not (record and 'previous' in q));pin(q['plan'])
    require(q['repo'] is None or a.leaf(q['repo']) and len(q['repo'])<=128)
    require(q['commit'] is None or type(q['commit']) is str and re.fullmatch(r'(?:[a-f0-9]{40}|[a-f0-9]{64})',q['commit']))
    _,bindings=p.envelope(p.encoded(dict(schema=p.REQUEST,offline=True,plan=q['plan'],bindings=q['bindings'])))
    names=[q['plan']['file']]+([q['repo']] if q['repo'] else [])+[v for b in bindings.values() for k,v in b.items() if k!='slot']
    if 'previous' in q:pin(q['previous']);names.append(q['previous']['file'])
    require(len(set(map(a.canon,names)))==len(names))
    return q,bindings
def parse_plan(raw,q):
    x=c.decode(raw);a.exact(x,('schema','git','artifacts'));require(x['schema']==PLAN)
    g.parse(dict(repo=q['repo'],commit=q['commit'],expected=x['git']))
    require(type(x['artifacts']) is list and 1<=len(x['artifacts'])<=4)
    for r in x['artifacts']:p.requirement(r)
    # One required member per artifact identity. Refuse conflicting or repeated artifact IDs.
    require(len({r['target']['artifact_id'] for r in x['artifacts']})==len(x['artifacts']))
    return x

def current_base(status):
    return dict(status=status,plan_acquisition='NOT_REQUESTED',plan_pin=U,git=None,required_artifacts=0,artifacts=[],verdict=U)
def prior_base(status='NOT_REQUESTED'):
    return dict(status=status,acquisition='NOT_REQUESTED',pin=U,plan_agreement=U,previous=[],transitions=[],verdict=U)
def base(status):
    return dict(schema=REPORT,status=status,current=current_base(status),previous=prior_base(),verdict=U,authentication=U,actual_generation=U,effect=U,live_consistency=U,retry_authorized=False)
def states(cur):
    if cur['status']!='REVIEWED':return []
    return [cur['git']['review']['verdict']]+[v for s in cur['artifacts'] for v in (s['artifact_verdict'],s['declared_commit'])]
def finish(cur):
    cur['verdict']=reduce([cur['plan_pin'],*states(cur)]) if cur['status']=='REVIEWED' else D if cur['status']=='PLAN_PIN_DIFFER' else U
    return cur

def current(q,b,backend,root):
    o=current_base('PLAN_UNAVAILABLE');pb,o['plan_acquisition']=a.acquire(root,q['plan']['file'],c.MAX_REQUEST)
    if pb is None:return o
    o['plan_pin']=M if p.h(pb)==q['plan']['sha256'] else D
    if o['plan_pin']==D:o['status']='PLAN_PIN_DIFFER';return finish(o)
    try:
        x=parse_plan(pb,q);require(all(n<=len(x['artifacts']) for n in b))
        requests={n:a.request(p.compose(x['artifacts'][n-1],v)) for n,v in b.items()}
    except (ValueError,c.BadRequest,TypeError,KeyError):o['status']='INVALID_PLAN_OR_BINDINGS';return finish(o)
    o.update(status='REVIEWED',git=g.validate(g.review(q['repo'],q['commit'],x['git'])),required_artifacts=len(x['artifacts']))
    for n,r in enumerate(x['artifacts'],1):
        row=dict(slot=n,report=None,artifact_verdict=U,declared_commit=U)
        if n in requests:
            ar=a.review(requests[n],backend);a.validate(p.encoded(ar),RC[ar['verdict']]);row.update(report=ar,artifact_verdict=ar['verdict'])
            if ar['receipt_digest']==M and ar['record_identity']==M and q['commit'] is not None:
                # Reacquire exactly the pinned receipt, not merely a same-name file.
                rb,_=a.acquire(root,b[n]['receipt_file'],a.RECEIPT_LIMIT)
                if rb is not None and p.h(rb)==r['receipt_sha256']:
                    head=c.decode(rb)['workflow_run'].get('head_sha')
                    if g.g.oid(head,x['git']['format']):row['declared_commit']=M if head==q['commit'] else D
        o['artifacts'].append(row)
    return finish(o)

def validate_current(o):
    a.exact(o,current_base(''));st=o['status'];require(type(o['required_artifacts']) is int and type(o['artifacts']) is list)
    if st in ('INVALID_REQUEST','INTERNAL_ERROR'):require(o==current_base(st));return o
    if st=='PLAN_UNAVAILABLE':require(o['plan_acquisition'] in AC and o['plan_pin']==U)
    else:
        require(st in ('PLAN_PIN_DIFFER','INVALID_PLAN_OR_BINDINGS','REVIEWED') and o['plan_acquisition']=='ACQUIRED_BYTES' and o['plan_pin']==(D if st=='PLAN_PIN_DIFFER' else M))
    if st!='REVIEWED':require(o['git'] is None and o['required_artifacts']==0 and not o['artifacts'])
    else:
        g.validate(o['git']);require(1<=o['required_artifacts']<=4 and len(o['artifacts'])==o['required_artifacts'])
        for n,s in enumerate(o['artifacts'],1):
            a.exact(s,('slot','report','artifact_verdict','declared_commit'));require(type(s['slot']) is int and s['slot']==n and s['declared_commit'] in RC and s['artifact_verdict'] in RC)
            r=s['report']
            if r is None:require(s['artifact_verdict']==s['declared_commit']==U)
            else:
                a.validate(p.encoded(r),RC[s['artifact_verdict']]);require(r['status']=='REVIEWED' and r['verdict']==s['artifact_verdict'])
                if s['declared_commit']!=U:require(r['receipt_digest']==r['record_identity']==M)
    require(finish(dict(o))==o);return o

def record_validate(x):
    a.exact(x,('schema','plan_sha256','current'));require(x['schema']==RECORD);cur=validate_current(x['current'])
    require(a.digest(x['plan_sha256']) if cur['status']=='REVIEWED' else x['plan_sha256'] is None);return x

def prior(q,cur,root):
    if 'previous' not in q:return prior_base()
    z=prior_base('UNAVAILABLE');b,z['acquisition']=a.acquire(root,q['previous']['file'],c.MAX_REQUEST)
    if b is None:return z
    z['pin']=M if p.h(b)==q['previous']['sha256'] else D
    if z['pin']==D:z.update(status='PIN_DIFFER',verdict=D);return z
    try:old=record_validate(c.decode(b))
    except Exception:z['status']='INVALID_RECORD';return z
    if old['plan_sha256'] is None:z['status']='NO_REVIEWED_PLAN';return z
    z['plan_agreement']=M if old['plan_sha256']==q['plan']['sha256'] else D
    if z['plan_agreement']==D:z.update(status='OTHER_PLAN',verdict=D);return z
    if cur['status']!='REVIEWED':z['status']='CURRENT_PLAN_UNAVAILABLE';return z
    prev,now=states(old['current']),states(cur)
    if len(prev)!=len(now) or old['current']['git']['review']['required_changes']!=cur['git']['review']['required_changes']:z['status']='SHAPE_DIFFER';return z
    z.update(status='COMPARABLE',previous=prev,transitions=[dict(component=i,previous=v,current=w) for i,(v,w) in enumerate(zip(prev,now),1)],verdict=M)
    return z

def validate_prior(z,cur):
    a.exact(z,prior_base());st=z['status'];ac=z['acquisition'];pp=z['pin'];pa=z['plan_agreement']
    if st=='NOT_REQUESTED':require(z==prior_base());return
    if st=='UNAVAILABLE':require(ac in AC and (pp,pa)==(U,U))
    else:
        pairs={'PIN_DIFFER':(D,U),'INVALID_RECORD':(M,U),'NO_REVIEWED_PLAN':(M,U),'OTHER_PLAN':(M,D),'CURRENT_PLAN_UNAVAILABLE':(M,M),'SHAPE_DIFFER':(M,M),'COMPARABLE':(M,M)}
        require(st in pairs and ac=='ACQUIRED_BYTES' and (pp,pa)==pairs[st])
    if st=='COMPARABLE':
        now=states(cur);prev=z['previous'];require(bool(now) and type(prev) is list and len(prev)==len(now) and all(v in RC for v in prev))
        require(z['transitions']==[dict(component=i,previous=v,current=w) for i,(v,w) in enumerate(zip(prev,now),1)] and all(type(t['component']) is int for t in z['transitions']))
    else:require(z['previous']==z['transitions']==[])
    if st=='CURRENT_PLAN_UNAVAILABLE':require(cur['status']!='REVIEWED')
    if st=='SHAPE_DIFFER':require(cur['status']=='REVIEWED')
    require(z['verdict']==(M if st=='COMPARABLE' else D if st in ('PIN_DIFFER','OTHER_PLAN') else U))
def validate(raw,rc,record=False):
    x=c.decode(raw)
    if record:
        record_validate(x);cur=x['current'];require(rc==(3 if cur['status']=='INTERNAL_ERROR' else RC[cur['verdict']]));return x
    a.exact(x,base(''));z=base(x['status']);cur=validate_current(x['current'])
    for k in ('schema','authentication','actual_generation','effect','live_consistency','retry_authorized'):require(type(x[k]) is type(z[k]) and x[k]==z[k])
    if x['status'] in ('INVALID_REQUEST','INTERNAL_ERROR'):require(x==z and rc==(2 if x['status']=='INVALID_REQUEST' else 3));return x
    require(x['status']=='REVIEWED' and cur['status'] not in ('INVALID_REQUEST','INTERNAL_ERROR'));validate_prior(x['previous'],cur)
    v=reduce([cur['verdict']]+([x['previous']['verdict']] if x['previous']['status']!='NOT_REQUESTED' else []));require(x['verdict']==v and rc==RC[v]);return x

def failure(st,record):return dict(schema=RECORD,plan_sha256=None,current=current_base(st)) if record else base(st)
def run(raw,backend,record=False):
    try:q,b=parse(raw,record)
    except (ValueError,c.BadRequest,TypeError,KeyError):return failure('INVALID_REQUEST',record),2
    root=os.open('.',os.O_RDONLY|os.O_DIRECTORY)
    try:
        cur=current(q,b,backend,root)
        if record:return dict(schema=RECORD,plan_sha256=q['plan']['sha256'] if cur['status']=='REVIEWED' else None,current=cur),RC[cur['verdict']]
        z=base('REVIEWED');z['current']=cur;z['previous']=prior(q,cur,root);z['verdict']=reduce([cur['verdict']]+([z['previous']['verdict']] if 'previous' in q else []));return z,RC[z['verdict']]
    finally:os.close(root)
def child(record):
    saved=os.dup(1)
    try:
        with open(os.devnull,'wb') as sink:os.dup2(sink.fileno(),1);os.dup2(sink.fileno(),2)
        try:
            sys.path.insert(0,str(pathlib.Path(a.__file__).resolve().parent));import intake206 as backend
            x,rc=run(sys.stdin.buffer.read(c.MAX_REQUEST+1),backend,record)
        except (Exception,KeyboardInterrupt):x,rc=failure('INTERNAL_ERROR',record),3
        data=p.encoded(x)+b'\n'
        while data:
            n=os.write(saved,data)
            if n<=0:return 3
            data=data[n:]
        return rc
    finally:os.close(saved)
def text(x):
    cur=x['current'];lines=['Task review: '+x['verdict'],'Current evidence: '+cur['verdict']]
    if cur['status']!='REVIEWED':lines.append('Plan: '+cur['status'])
    else:
        gg=cur['git']['review'];lines.append('Git changes: '+gg['verdict']+' ('+gg['status']+')')
        if gg['status']=='REVIEWED':
            lines.append('  Changed paths: '+gg['delta_paths']+' | expected '+str(gg['required_changes'])+' | observed '+str(gg['observed_changes']))
            for r in gg['changes']:
                if any(v not in (M,'NOT_APPLICABLE') for side in ('before','after') for v in r[side].values()):lines.append('  Change '+str(r['slot'])+': '+', '.join(side+' '+k+' '+v for side in ('before','after') for k,v in r[side].items() if v not in (M,'NOT_APPLICABLE')))
        for s in cur['artifacts']:
            lines.append('Artifact '+str(s['slot'])+': '+s['artifact_verdict']+' | declared commit: '+s['declared_commit'])
            if s['report'] is None:lines.append('  Supply the required artifact binding.')
            else:
                r=s['report'];lines.append('  Record: '+r['record_identity']+' | ZIP: '+r['archive_bytes']+' | member: '+r['member_presence']+' | copy: '+r['member_byte_equality']+' | format: '+r['sqlite_format'])
                if s['artifact_verdict']!=M:
                    lines.extend('  '+i['code'] for i in a.explanation(r)['items'])
            if s['declared_commit']==D:lines.append('  Declared commit differs from the selected commit.')
            elif s['declared_commit']==U:lines.append('  Check the pinned record for a full commit ID.')
    z=x['previous']
    if z['status']!='NOT_REQUESTED':
        lines.append('Previous observation: '+z['status'])
        for t in z['transitions']:
            if t['previous']!=t['current']:
                i=t['component'];label='Git changes' if i==1 else 'Artifact '+str(i//2)+(' evidence' if i%2==0 else ' declared commit')
                lines.append('  '+label+': '+t['previous']+' -> '+t['current'])
    return '\n'.join(lines)
def main(args):
    if args in (['--help'],['-h']):print(HELP,end='');return 0
    record=args==['--record'];text_mode=args==['--format','text']
    if args not in ([],['--format','json'],['--format','text'],['--record']):x,rc=failure('INVALID_REQUEST',False),2
    else:
        try:
            from risu_beta_cli import supported
            if not supported():x,rc=failure('INVALID_REQUEST',record),2
            else:
                raw,rc=launcher.run_child([sys.executable,'-I','-B','-m','task240','--child-record' if record else '--child']);x=validate(raw,rc,record)
        except (Exception,KeyboardInterrupt):x,rc=failure('INTERNAL_ERROR',record),3
    print(text(x) if text_mode else p.encoded(x).decode('ascii'));return rc
if __name__=='__main__':
    if sys.argv[1:] in (['--child'],['--child-record']):raise SystemExit(child(sys.argv[1:] == ['--child-record']))
    raise SystemExit(main(sys.argv[1:]))
