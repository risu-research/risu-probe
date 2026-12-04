"""Offline, single-acquisition artifact review. No trust inference or raw output."""
import os,sys,stat,hashlib,json,re,io,zipfile,unicodedata
from pathlib import Path
from . import cli207 as c
from .launcher import run_child
U='UNKNOWN'; M='MATCH'; D='DIFFER'; C='CHECKED_SUBSET'
ST={U,M,D}; LIMIT=8*1024**2; RECEIPT_LIMIT=32768
ACQ=c.ACQUIRE; FMT=c.FORMATS|{'SIDECAR_PRESENT'}
ACQ_KEYS=('receipt_acquisition','archive_acquisition','comparison_acquisition')
STATE_KEYS=('receipt_digest','record_identity','declared_digest','archive_bytes','member_presence','member_byte_equality','archive_member_binding','verdict')
UNKNOWN_KEYS=('record_independence','authentication','actual_generation','effect','live_consistency','attempt_binding','job_binding')
HELP='''Usage: risu-probe artifact-review [--format json|text] [--explain] < request.json
Offline review of one ZIP and one exact named SQLite member against a saved GitHub artifact record.
Supply record and archive SHA-256 separately; the caller-supplied record is NOT authenticated or independently verified.
No network or extraction. Optional standalone comparison; without it full verdict is UNKNOWN.
All files must be distinct regular local leaves in a trusted working directory. Linux only; 8 MiB per evidence file.
Exit 0: limited record, byte and format agreement; 1: disagreement; 2: unknown/invalid; 3: internal failure.
WAL and sidecar semantics unsupported. No actual-generation, effect or provenance claims.
--explain gives fixed next checks; --format text gives a human-readable report. No automatic actions.
'''
def base(status='INVALID_REQUEST'):
    return {'schema':'risu.artifact-review.v1','status':status,'question':'SUPPLIED_RECORD_AND_NAMED_MEMBER_OFFLINE_SUBSET','record_source':'CALLER_SUPPLIED_UNAUTHENTICATED',**dict.fromkeys(ACQ_KEYS,'NOT_REQUESTED'),**dict.fromkeys(STATE_KEYS,U),'archive_format':U,'sqlite_format':U,**dict.fromkeys(UNKNOWN_KEYS,U),'retry_authorized':False}
def sha(b):return hashlib.sha256(b).hexdigest()
def digest(v):return type(v) is str and re.fullmatch('[a-f0-9]{64}',v) is not None
def integer(v):return type(v) is int and 0<v<2**63
def leaf(v):return type(v) is str and re.fullmatch('[A-Za-z0-9][A-Za-z0-9._-]{0,199}',v) is not None
def canon(s):return unicodedata.normalize('NFC',s).casefold()
def member_name(v):return type(v) is str and 0<len(v)<=512 and not any(x in v for x in ('\\',':','\x00')) and all(p not in ('','.','..') for p in v.split('/')) and all(32<=ord(x)!=127 and not 0xd800<=ord(x)<=0xdfff for x in v)
def exact(d,keys):c.fields(d,keys,keys)
def request(d):
    exact(d,('offline','target','receipt','archive','member'))
    if d['offline'] is not True:raise c.BadRequest()
    t=d['target'];exact(t,('repository_id','run_id','artifact_id'))
    if not all(integer(v) for v in t.values()):raise c.BadRequest()
    names=[]
    for k in ('receipt','archive'):
        p=d[k];exact(p,('file','sha256'))
        if not leaf(p['file']) or not digest(p['sha256']):raise c.BadRequest()
        names.append(p['file'])
    m=d['member'];c.fields(m,('path','comparison_file'),('path',))
    if not member_name(m['path']):raise c.BadRequest()
    if 'comparison_file' in m:
        if not leaf(m['comparison_file']):raise c.BadRequest()
        names.append(m['comparison_file'])
    if len({canon(n) for n in names})!=len(names):raise c.BadRequest()
    return d

def signature(s):return (s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
def acquire(root,name,limit,*,sqlite=False):
    fd=None
    def side():
        if sqlite:
            for suffix in ('-wal','-shm','-journal'):
                try:os.stat(name+suffix,dir_fd=root,follow_symlinks=False)
                except FileNotFoundError:continue
                return True
        return False
    try:
        if side():return None,'SIDECAR_PRESENT'
        a=os.stat(name,dir_fd=root,follow_symlinks=False)
        if not stat.S_ISREG(a.st_mode) or a.st_nlink!=1:return None,'UNSUPPORTED_FILE'
        if a.st_size>limit:return None,'INPUT_LIMIT'
        fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=root)
        b=os.fstat(fd)
        if signature(a)!=signature(b):return None,'CHANGED_DURING_READ'
        buf=bytearray()
        while True:
            part=os.read(fd,min(65536,limit+1-len(buf)))
            if not part:break
            buf.extend(part)
            if len(buf)>limit:return None,'INPUT_LIMIT'
        if signature(b)!=signature(os.fstat(fd)) or signature(b)!=signature(os.stat(name,dir_fd=root,follow_symlinks=False)) or len(buf)!=b.st_size:return None,'CHANGED_DURING_READ'
        if side():return None,'SIDECAR_PRESENT'
        return bytes(buf),'ACQUIRED_BYTES'
    except (OSError,ValueError,TypeError):return None,'ACQUISITION_FAILED'
    finally:
        if fd is not None:os.close(fd)

def receipt(blob):
    # Accept GitHub artifact object, ignore unrelated metadata, reject duplicate keys.
    r=c.decode(blob)
    if type(r) is not dict or type(r.get('workflow_run')) is not dict:raise c.BadRequest()
    w=r['workflow_run']; ident={'artifact_id':r.get('id'),'run_id':w.get('id'),'repository_id':w.get('repository_id')}
    size=r.get('size_in_bytes'); dg=r.get('digest')
    if not all(integer(v) for v in ident.values()) or type(size) is not int or not 0<size<2**63 or type(dg) is not str or not dg.startswith('sha256:') or not digest(dg[7:]):raise c.BadRequest()
    return ident,size,dg[7:]

def conclusions(o):
    prerequisites=[o[k] for k in ('receipt_digest','record_identity','declared_digest','archive_bytes')]
    binding=D if D in prerequisites else M if prerequisites==[M]*4 and o['archive_format']==C and o['member_presence']==M else U
    joint=D if binding==D or o['member_byte_equality']==D else M if binding==M and o['member_byte_equality']==M and o['sqlite_format']==C else U
    return binding,joint

def review(d,backend):
    o=base('REVIEWED')
    def finish():
        o['archive_member_binding'],o['verdict']=conclusions(o);return o
    root=os.open('.',os.O_RDONLY|os.O_DIRECTORY)
    try:
        rb,o['receipt_acquisition']=acquire(root,d['receipt']['file'],RECEIPT_LIMIT)
        if rb is None:return finish()
        o['receipt_digest']=M if sha(rb)==d['receipt']['sha256'] else D
        if o['receipt_digest']!=M:return finish()
        try:ident,size,dg=receipt(rb)
        except c.BadRequest:return finish()
        o['record_identity']=M if ident==d['target'] else D
        o['declared_digest']=M if d['archive']['sha256']==dg else D
        ab,o['archive_acquisition']=acquire(root,d['archive']['file'],LIMIT)
        if ab is not None:o['archive_bytes']=M if len(ab)==size and sha(ab)==dg else D
        if any(o[k]!=M for k in ('record_identity','declared_digest','archive_bytes')):return finish()
        o['archive_format']=backend.inspect_bytes(ab,'zip')
        if o['archive_format']!=C:return finish()
        m=d['member']; name=m['path']
        try:
            with zipfile.ZipFile(io.BytesIO(ab)) as z:
                names=z.namelist()
                if names.count(name)!=1:return finish()
                i=z.getinfo(name)
                if i.file_size>LIMIT:return finish()
                with z.open(i) as f:mb=f.read(LIMIT+1)
                if len(mb)!=i.file_size or len(mb)>LIMIT:return finish()
                o['member_presence']=M
                side=any(canon(name+s) in {canon(n) for n in names} for s in ('-wal','-shm','-journal'))
                o['sqlite_format']='SIDECAR_PRESENT' if side else backend.inspect_bytes(mb,'sqlite',offline=True)
        except (OSError,ValueError,zipfile.BadZipFile,RuntimeError,EOFError,NotImplementedError):return finish()
        if 'comparison_file' in m:
            cb,o['comparison_acquisition']=acquire(root,m['comparison_file'],LIMIT,sqlite=True)
            if cb is not None:o['member_byte_equality']=M if cb==mb else D
        return finish()
    finally:os.close(root)

def validate(raw,rc):
    if type(rc) is not int:raise ValueError()
    o=c.decode(raw); b=base()
    if type(o) is not dict or set(o)!=set(b):raise ValueError()
    status=c.token(o['status'],{'REVIEWED','INVALID_REQUEST','INTERNAL_ERROR'})
    if status!='REVIEWED':
        if o!=base(status) or rc!=(2 if status=='INVALID_REQUEST' else 3):raise ValueError()
        return o
    for k in ('schema','question','record_source',*UNKNOWN_KEYS):
        if o[k]!=b[k]:raise ValueError()
    if o['retry_authorized'] is not False:raise ValueError()
    if type(rc) is not int:raise ValueError()
    acquired='ACQUIRED_BYTES'; skipped='NOT_REQUESTED'
    file_states={acquired,'UNSUPPORTED_FILE','INPUT_LIMIT','CHANGED_DURING_READ','ACQUISITION_FAILED'}
    c.token(o['receipt_acquisition'],file_states)
    c.token(o['archive_acquisition'],file_states|{skipped})
    c.token(o['comparison_acquisition'],file_states|{skipped,'SIDECAR_PRESENT'})
    for k in STATE_KEYS:c.token(o[k],ST)
    zip_states={C,'UNSUPPORTED_ZIP','ZIP_LIMIT','INVALID_ZIP','PARSER_FAILED'}
    sql_states={C,'INVALID_SQLITE','WAL_UNSUPPORTED','SQLITE_SCHEMA_UNSUPPORTED','SQLITE_LIMIT','PARSER_FAILED','SIDECAR_PRESENT'}
    c.token(o['archive_format'],zip_states|{U});c.token(o['sqlite_format'],sql_states|{U})
    if (o['receipt_digest']!=U)!=(o['receipt_acquisition']==acquired):raise ValueError()
    parsed=o['record_identity']!=U
    if parsed and o['receipt_digest']!=M:raise ValueError()
    if parsed!=(o['declared_digest']!=U) or parsed!=(o['archive_acquisition']!=skipped):raise ValueError()
    if (o['archive_bytes']!=U)!=(o['archive_acquisition']==acquired):raise ValueError()
    record_ok=all(o[k]==M for k in ('receipt_digest','record_identity','declared_digest','archive_bytes'))
    if record_ok!=(o['archive_format']!=U):raise ValueError()
    if o['member_presence'] not in (M,U) or o['member_presence']==M and o['archive_format']!=C:raise ValueError()
    present=o['member_presence']==M
    if present!=(o['sqlite_format']!=U):raise ValueError()
    if o['comparison_acquisition']!=skipped and not present:raise ValueError()
    if (o['member_byte_equality']!=U)!=(o['comparison_acquisition']==acquired):raise ValueError()
    if conclusions(o)!=(o['archive_member_binding'],o['verdict']) or rc!={M:0,D:1,U:2}[o['verdict']]:raise ValueError()
    return o

def explanation(o):
    items=[]
    def add(code,step):items.append({'code':code,'next_step':step})
    if o['status']=='INVALID_REQUEST':add('INVALID_REQUEST','Check the documented stdin JSON shape and command options; do not put private values on argv.')
    elif o['status']=='INTERNAL_ERROR':add('SUPERVISION_OR_INTERNAL_FAILURE','Check local environment and limits; no validated result was returned.')
    else:
        for role in ('receipt','archive','comparison'):
            state=o[role+'_acquisition']
            if state not in ('ACQUIRED_BYTES','NOT_REQUESTED'):
                step={'ACQUISITION_FAILED':'Check that the required private local file exists and is readable.','UNSUPPORTED_FILE':'Use a distinct regular local file without links.','INPUT_LIMIT':'Check the documented size limit; retain the original, do not truncate.','CHANGED_DURING_READ':'Retain the original and obtain a stable offline copy.','SIDECAR_PRESENT':'Preserve the database and sidecars; obtain a separately prepared consistent offline snapshot.'}[state]
                add(role.upper()+'_'+state,step)
        for field in ('receipt_digest','record_identity','declared_digest','archive_bytes','member_byte_equality'):
            if o[field]==D:add({'member_byte_equality':'MEMBER_BYTES_DIFFER'}.get(field,field.upper()+'_DIFFER'),'Compare against the original independently selected record or evidence; do not rewrite expected values to force a match.')
        if o['receipt_digest']==M and o['record_identity']==U:add('RECORD_NOT_ESTABLISHED','Check saved record shape and required fields; retain original record bytes.')
        if o['archive_format'] not in (U,C):add(o['archive_format'],'Check the documented ZIP subset and limits; retain the original archive.')
        if o['archive_format']==C and o['member_presence']==U:add('MEMBER_NOT_ESTABLISHED','Check the exact archive member path, size and supported intake; absence is not established by this result alone.')
        if o['member_presence']==M:
            if o['sqlite_format'] not in (U,C):add(o['sqlite_format'],'Check supported SQLite format, schema and limits; preserve original bytes and sidecars.')
            if o['comparison_acquisition']=='NOT_REQUESTED':add('COMPARISON_NOT_SUPPLIED','Supply separately retained comparison bytes if available; an extract from the same ZIP does not establish independent origin.')
        if o['verdict']==M:add('LIMITED_MATCH','Use only as evidence of the stated record, byte and restricted format agreement; not execution certification.')
        if not items:add('INCOMPLETE_REVIEW','Review the scoped statuses; no further conclusion is established.')
    return {'schema':'risu.artifact-explanation.v1','items':items,'automatic_action_authorized':False}

def render(o,fmt,explain):
    e=explanation(o) if explain else None
    if fmt=='json':return json.dumps({**o,**({'explanation':e} if e else {})},sort_keys=True,separators=(',',':'))+'\n'
    lines=['RISU offline artifact review','Verdict: '+o['verdict'],'Status: '+o['status'],'Scope: supplied record, named member and offline format subset']
    lines.extend(k.replace('_',' ').capitalize()+': '+o[k] for k in (*ACQ_KEYS,*STATE_KEYS[:-1],'archive_format','sqlite_format','record_source',*UNKNOWN_KEYS))
    lines.extend(['Retry authorized: false','MATCH is limited; no authentication, actual execution or effect is certified.'])
    if e:
        lines.append('Suggested checks (not automatic actions):')
        lines.extend(i['code']+': '+i['next_step'] for i in e['items'])
    return '\n'.join(lines)+'\n'

def main(args):
    if args in (['--help'],['-h']):print(HELP,end='');return 0
    fmt='json';explain=False;seen=set();invalid=False;i=0
    while i<len(args):
        a=args[i];i+=1
        if a=='--explain' and a not in seen:explain=True;seen.add(a)
        elif a=='--format' and a not in seen and i<len(args) and args[i] in ('json','text'):
            fmt=args[i];i+=1;seen.add(a)
        else:invalid=True
    if invalid:o=base();rc=2
    else:
        try:
            raw,rc=run_child([sys.executable,'-I','-B','-m','risu_evidence208.artifact227']);o=validate(raw,rc)
        except (Exception,KeyboardInterrupt):o=base('INTERNAL_ERROR');rc=3
    try:print(render(o,fmt,explain),end='',flush=True)
    except (OSError,UnicodeError):return 3
    return rc

def child():
    # Same supervisor and private fixed vocabulary as existing CLI; no raw exceptions.
    saved=os.dup(1)
    try:
        with open(os.devnull,'wb') as sink:os.dup2(sink.fileno(),1);os.dup2(sink.fileno(),2)
        try:
            if len(sys.argv)!=1:raise c.BadRequest()
            d=request(c.decode(sys.stdin.buffer.read(c.MAX_REQUEST+1)))
            sys.path.insert(0,str(Path(__file__).resolve().parent));import intake206 as backend
            o=review(d,backend);rc={M:0,D:1,U:2}[o['verdict']]
        except c.BadRequest:o=base();rc=2
        except (Exception,KeyboardInterrupt):o=base('INTERNAL_ERROR');rc=3
        data=(json.dumps(o,sort_keys=True,separators=(',',':'))+'\n').encode('ascii')
        while data:
            n=os.write(saved,data)
            if n<=0:return 3
            data=data[n:]
        return rc
    except OSError:return 3
    finally:os.close(saved)
if __name__=='__main__':raise SystemExit(child())
