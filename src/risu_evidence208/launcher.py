"""Bounded Linux supervisor for the unchanged B207 child."""
import json, os, pathlib, selectors, signal, subprocess, sys, time, threading
from . import cli207 as contract

MAX_OUTPUT=16384
TIMEOUT=25.0
HELP='''RISU evidence review (experimental, Linux only)
Usage: risu-evidence review [--format json|text] [--explain] < request.json
       risu-evidence --help
Reviews two required offline evidence files: ZIP and SQLite.
MATCH covers bytes, declared linkage and a restricted format subset only.
Actual generation, authentication, effect and live consistency remain UNKNOWN.
No raw export, no network, no retry authorization. Exit: 0 MATCH, 1 DIFFER,
2 UNKNOWN/invalid request, 3 internal failure. Use trusted local inputs.
'''

CLEANUP_TIMEOUT=2.0
CANCEL_SIGNALS={signal.SIGINT, signal.SIGTERM, signal.SIGHUP}

class SupervisionError(RuntimeError): pass

def _cancel(signum, frame):
    raise SupervisionError('cancelled')

def _leader_exited(pid):
    # Observe without reaping: retain PID ownership until group cleanup.
    return os.waitid(os.P_PID,pid,os.WEXITED|os.WNOHANG|os.WNOWAIT) is not None

def run_child(cmd, *, timeout=TIMEOUT, limit=MAX_OUTPUT):
    if sys.platform!='linux':raise SupervisionError('unsupported platform')
    p=None;handlers={};old_mask=None
    main_thread=threading.current_thread() is threading.main_thread()
    deadline=time.monotonic()+timeout
    try:
        if main_thread:
            old_mask=signal.pthread_sigmask(signal.SIG_BLOCK,CANCEL_SIGNALS)
            for sig in CANCEL_SIGNALS:
                handlers[sig]=signal.signal(sig,_cancel)
        shim=str(pathlib.Path(__file__).resolve().with_name('_bounded_start.py'))
        p=subprocess.Popen([sys.executable,'-I','-B',shim,*cmd],stdin=None,
                           stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                           env={'PATH':'/usr/bin:/bin','LC_ALL':'C'},start_new_session=True)
        if old_mask is not None:
            signal.pthread_sigmask(signal.SIG_SETMASK,old_mask)
        out=bytearray()
        with selectors.DefaultSelector() as sel:
            sel.register(p.stdout,selectors.EVENT_READ)
            while True:
                remaining=deadline-time.monotonic()
                if remaining<=0 or not sel.select(remaining):raise TimeoutError()
                part=os.read(p.stdout.fileno(),min(4096,limit+1-len(out)))
                if not part:break
                out.extend(part)
                if len(out)>limit:raise SupervisionError('output limit')
        # EOF is not proof of exit. Wait without reaping, under the same deadline.
        while not _leader_exited(p.pid):
            remaining=deadline-time.monotonic()
            if remaining<=0:raise TimeoutError()
            time.sleep(min(.01,remaining))
        # Save natural return code before cleanup, which kills remaining group members.
        observed=os.waitid(os.P_PID,p.pid,os.WEXITED|os.WNOWAIT)
        rc=observed.si_status if observed.si_code==os.CLD_EXITED else -observed.si_status
        return bytes(out),rc
    finally:
        # Block cancellation while we clean up; never reap leader before killpg.
        if main_thread:
            signal.pthread_sigmask(signal.SIG_BLOCK,CANCEL_SIGNALS)
        try:
            if p is not None:
                try:
                    try:os.killpg(p.pid,signal.SIGKILL)
                    except ProcessLookupError:pass
                finally:
                    try:p.wait(timeout=CLEANUP_TIMEOUT)
                    finally:p.stdout.close()
        finally:
            if main_thread:
                # A queued cancellation should still fail closed, after cleanup.
                try:
                    if old_mask is not None:signal.pthread_sigmask(signal.SIG_SETMASK,old_mask)
                finally:
                    for sig,handler in handlers.items():signal.signal(sig,handler)

def validate(raw,rc):
    if type(raw) is not bytes or len(raw)>MAX_OUTPUT:raise ValueError()
    d=contract.decode(raw)
    if type(d) is not dict or set(d)!=set(contract.base()):raise ValueError()
    status=contract.token(d['status'],{'REVIEWED','INVALID_REQUEST','INTERNAL_ERROR'})
    if d['schema']!='risu.private-review.v0' or d['question']!=contract.base()['question']:raise ValueError()
    for k in ('actual_generation','authentication','effect','live_consistency'):
        if d[k]!='UNKNOWN':raise ValueError()
    if d['retry_authorized'] is not False:raise ValueError()
    if status!='REVIEWED':
        if d!=contract.base(status) or rc!=(2 if status=='INVALID_REQUEST' else 3):raise ValueError()
        return d
    v=contract.token(d['verdict'],contract.STATES)
    if rc!={'MATCH':0,'DIFFER':1,'UNKNOWN':2}[v]:raise ValueError()
    contract.token(d['opaque_verdict'],contract.STATES)
    contract.token(d['scope'],set(contract.FIELDS)|{'INVALID'})
    contract.issues(d['issues'])
    if type(d['roles']) is not dict or set(d['roles'])!=set(contract.ROLES):raise ValueError()
    for r in d['roles'].values():
        if type(r) is not dict or set(r)!={'acquisition','format','digest','declared_linkage','issues'}:raise ValueError()
        contract.token(r['acquisition'],contract.ACQUIRE);contract.token(r['format'],contract.FORMATS)
        contract.token(r['digest'],contract.STATES);contract.token(r['declared_linkage'],contract.STATES);contract.issues(r['issues'])
    if v=='MATCH' and (d['scope'] not in contract.FIELDS or d['opaque_verdict']!='MATCH' or d['issues'] or any(r['acquisition']!='ACQUIRED_BYTES' or r['format']!='CHECKED_SUBSET' or r['digest']!='MATCH' or r['declared_linkage']!='MATCH' or r['issues'] for r in d['roles'].values())):raise ValueError()
    return d

def render(d,fmt,explain=False):
    if explain:
        from risu_explain import explain_evidence
        d={**d,'explanation':explain_evidence(d)}
    if fmt=='json':return json.dumps(d,sort_keys=True,separators=(',',':'))+'\n'
    lines=['RISU evidence review: '+d['verdict'],'Status: '+d['status'],'Scope: '+d['scope'],'Opaque bytes/declaration: '+d['opaque_verdict']]
    for name,r in d['roles'].items():lines.append(name+': '+r['acquisition']+' / '+r['format']+' / digest '+r['digest']+' / declared linkage '+r['declared_linkage']+' / '+(', '.join(r['issues']) or 'NO_ROLE_ISSUES'))
    lines.extend(['Issues: '+(', '.join(d['issues']) or 'NONE'),'Actual generation / authentication / effect / live consistency: UNKNOWN','Retry authorized: false','MATCH is limited to bytes, declared linkage and an offline format subset.'])
    if explain:
        from risu_explain import append_text
        lines.append(append_text(d['explanation']).rstrip('\n'))
    return '\n'.join(lines)+'\n'

def main(argv=None):
    args=list(sys.argv[1:] if argv is None else argv)
    if args==['--help'] or args==['review','--help']:
        print(HELP,end='');return 0
    explain=args.count('--explain')==1
    # Do not erase an option which occupied the value position of --format.
    if explain and args.index('--explain')>0 and args[args.index('--explain')-1]=='--format':
        explain=False
    if explain:args.remove('--explain')
    fmt='text' if args==['review','--format','text'] else 'json'
    if args not in (['review'],['review','--format','json'],['review','--format','text']):
        d=contract.base();rc=2
    elif sys.platform!='linux':
        d=contract.base('INTERNAL_ERROR');rc=3
    else:
        try:
            cmd=[sys.executable,'-I','-B',str(pathlib.Path(__file__).resolve().with_name('cli207.py'))]
            raw,rc=run_child(cmd);d=validate(raw,rc)
        except (Exception,KeyboardInterrupt):d=contract.base('INTERNAL_ERROR');rc=3
    try:sys.stdout.write(render(d,fmt,explain));sys.stdout.flush()
    except (OSError,UnicodeError):return 3
    return rc
