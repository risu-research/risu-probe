"""Run the bundled beta on generated Git and SQLite evidence."""
import hashlib,json,os,pathlib,platform,shutil,sqlite3,subprocess,sys,tempfile,zipfile
HERE=pathlib.Path(__file__).resolve().parent
WHEEL='risu_probe_evidence-0.2.0b1-py3-none-any.whl'
PIN='22e19d1fa088a8bd16c9098201b87cb2b036dbae2dd40c81aadc0aefa2d1c785'
H=lambda b:hashlib.sha256(b).hexdigest(); E=lambda x:json.dumps(x,sort_keys=True,separators=(',',':')).encode()
GIT_ENV={'PATH':'/usr/bin:/bin','LC_ALL':'C','GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':'/dev/null','GIT_AUTHOR_NAME':'Demo','GIT_COMMITTER_NAME':'Demo','GIT_AUTHOR_EMAIL':'demo@example.invalid','GIT_COMMITTER_EMAIL':'demo@example.invalid','GIT_AUTHOR_DATE':'2026-01-01T00:00:00+00:00','GIT_COMMITTER_DATE':'2026-01-01T00:00:00+00:00'}
def call(args,**kw):return subprocess.run(args,capture_output=True,check=True,timeout=20,**kw).stdout
def git(repo,*args,stdin=None):return call(['/usr/bin/git',*args],cwd=repo,env=GIT_ENV,input=stdin).strip().decode('ascii')
def write(d,n,x):b=E(x);(d/n).write_bytes(b);return dict(file=n,sha256=H(b))
def demo(details):
    wheel=HERE/WHEEL
    if not wheel.is_file() or H(wheel.read_bytes())!=PIN:raise ValueError('Bundled wheel missing or changed.')
    if sys.platform!='linux' or platform.python_implementation()!='CPython' or sys.version_info[:2]!=(3,13) or not os.access('/usr/bin/git',os.X_OK) or not hasattr(sqlite3.Connection,'deserialize'):raise ValueError('Requires Linux, CPython 3.13 with SQLite, and /usr/bin/git.')
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix='risu-demo-') as td:
        d=pathlib.Path(td);v=d/'venv';env={'PATH':'/usr/bin:/bin','LC_ALL':'C','HOME':td,'PIP_NO_INDEX':'1','PIP_CONFIG_FILE':os.devnull,'PIP_DISABLE_PIP_VERSION_CHECK':'1'}
        call([sys.executable,'-I','-m','venv',str(v)],env=env);call([str(v/'bin/python'),'-I','-m','pip','install','--no-index','--no-deps',str(wheel)],env=env)
        cli=v/'bin/risu-probe-evidence';doctor=json.loads(call([str(cli),'doctor'],env=env));assert doctor['version']=='0.2.0b1' and doctor['task_review_ready'] is True
        repo=d/'repo';repo.mkdir();git(repo,'init','-q','--object-format=sha1','--initial-branch=main');git(repo,'config','core.filemode','true');old=b'return a - b\n';new=b'return a + b\n';(repo/'calc.txt').write_bytes(old);(repo/'calc.txt').chmod(0o644);git(repo,'add','calc.txt');git(repo,'commit','-qm','before');parent=git(repo,'rev-parse','HEAD')
        # Define expected change before creating the candidate commit.
        expected=dict(format='sha1',parent=parent,changes=[dict(path='calc.txt',before=dict(mode='100644',sha256=H(old)),after=dict(mode='100644',sha256=H(new)))])
        (repo/'calc.txt').write_bytes(new);git(repo,'add','calc.txt');git(repo,'commit','-qm','expected change');commit=git(repo,'rev-parse','HEAD');tree=git(repo,'rev-parse',commit+'^{tree}');other=git(repo,'commit-tree',tree,'-p',parent,stdin=b'different commit, same change\n');assert other!=commit
        db=d/'copy.db';con=sqlite3.connect(db);con.execute('create table demo(n integer)');con.execute('insert into demo values(1)');con.commit();con.close();raw=db.read_bytes()
        with zipfile.ZipFile(d/'artifact.zip','w',compression=zipfile.ZIP_DEFLATED) as z:z.writestr('data.db',raw)
        ab=(d/'artifact.zip').read_bytes();rp=write(d,'receipt.json',dict(id=303,size_in_bytes=len(ab),digest='sha256:'+H(ab),workflow_run=dict(id=202,repository_id=101,head_sha=commit)))
        pin=write(d,'plan.json',dict(schema='risu.task-plan.v1',git=expected,artifacts=[dict(target=dict(repository_id=101,run_id=202,artifact_id=303),receipt_sha256=rp['sha256'],archive_sha256=H(ab),member_path='data.db')]))
        q=dict(schema='risu.task-request.v1',offline=True,plan=pin,repo='repo',commit=commit,bindings=[dict(slot=1,receipt_file='receipt.json',archive_file='artifact.zip',comparison_file='copy.db')])
        def run(q,opts=()):
            r=subprocess.run([str(cli),'review',*opts],cwd=d,env=env,input=E(q),capture_output=True,timeout=30);assert not r.stderr;return r.returncode,json.loads(r.stdout),r.stdout
        rc,o,rb=run(q,['--record']);assert rc==0 and o['current']['verdict']=='MATCH';(d/'previous.json').write_bytes(rb);q['previous']=dict(file='previous.json',sha256=H(rb));rows=[]
        for label,selected,remove,expected_result in [('Original',commit,False,(0,'MATCH','MATCH','MATCH','MATCH')),('Other commit',other,False,(1,'MATCH','MATCH','DIFFER','DIFFER')),('Missing copy',commit,True,(2,'MATCH','UNKNOWN','MATCH','UNKNOWN')),('Restored copy',commit,False,(0,'MATCH','MATCH','MATCH','MATCH'))]:
            if remove:db.unlink()
            elif not db.exists():db.write_bytes(raw)
            rc,o,_=run({**q,'commit':selected});c=o['current'];a=c['artifacts'][0];observed=(rc,c['git']['review']['verdict'],a['artifact_verdict'],a['declared_commit'],o['verdict']);assert observed==expected_result and o['previous']['status']=='COMPARABLE' and o['authentication']=='UNKNOWN' and o['retry_authorized'] is False;rows.append((label,observed,o))
        print('RISU Probe Evidence 0.2.0b1 | local synthetic demo\n')
        print(f'{"Case":<16} {"Git":<9} {"CI":<9} {"Commit":<9} {"Result":<9} Exit')
        for label,(rc,g,a,l,vv),_ in rows:print(f'{label:<16} {g:<9} {a:<9} {l:<9} {vv:<9} {rc}')
        print('\nThe same Git change can belong to a different commit.\nA missing copy changes the current result, despite an earlier MATCH.')
        if details:print('\n'+json.dumps({label:o for label,_,o in rows},sort_keys=True,indent=2))
def main():
    if sys.argv[1:] in (['--help'],['-h']):print('Usage: python3.13 demo.py [--details]');return 0
    if sys.argv[1:] not in ([],['--details']):print('Usage: python3.13 demo.py [--details]',file=sys.stderr);return 2
    try:demo(sys.argv[1:]==['--details']);return 0
    except ValueError as e:print(str(e),file=sys.stderr);return 2
    except (Exception,KeyboardInterrupt):print('Demo could not complete. Check Git, SQLite, venv and the bundled wheel.',file=sys.stderr);return 3
if __name__=='__main__':raise SystemExit(main())
