"""Bounded read-only Git object observation for ordinary trusted local repositories."""
import hashlib, os, re, stat, subprocess
M,D,U='MATCH','DIFFER','UNKNOWN'
NA='NOT_APPLICABLE'
LIMIT=2*1024**2; TOTAL=16*1024**2; MAX_OBJECTS=1024; MAX_ENTRIES=16384; MAX_DEPTH=32
GIT='/usr/bin/git'
class Refused(Exception): pass
class Missing(Refused): pass
class Limit(Refused): pass
class Invalid(Refused): pass

def oid(x,fmt):return type(x) is str and re.fullmatch('[0-9a-f]{'+str({'sha1':40,'sha256':64}[fmt])+'}',x) is not None

def reduce(s):return D if D in s else M if s and all(x in (M,NA) for x in s) else U

def base(status='NOT_REQUESTED'):
    return dict(status=status,format_agreement=U,parent=U,delta_paths=U,required_changes=0,observed_changes=None,changes=[],verdict=U)

def finish(o):
    o['verdict']=reduce([o['format_agreement'],o['parent'],o['delta_paths'],*[x for row in o['changes'] for side in ('before','after') for x in row[side].values()]])
    return o

def has(fd,name):
    try:os.stat(name,dir_fd=fd,follow_symlinks=False);return True
    except FileNotFoundError:return False

def opendir(name,fd=None):return os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd)

class Store:
    def __init__(self,repo):self.repo=repo;self.fds=[];self.proc=None;self.cache={};self.total=0;self.entries=0;self.broken=False
    def __enter__(self):
        try:
            root=opendir(self.repo);self.fds.append(root)
            gd=opendir('.git',root);self.fds.append(gd)
            for n in ('shallow','commondir','gitdir'):
                if has(gd,n):raise Refused()
            obj=opendir('objects',gd);self.fds.append(obj)
            info=opendir('info',obj);self.fds.append(info)
            if any(has(info,n) for n in ('alternates','http-alternates')):raise Refused()
            pack=opendir('pack',obj);self.fds.append(pack)
            with os.scandir(pack) as it:
                for i,e in enumerate(it):
                    if i>=4096:raise Limit()
                    if e.name.endswith('.promisor') or e.is_symlink():raise Refused()
            self.env={'PATH':'/usr/bin:/bin','LC_ALL':'C','GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':'/dev/null','GIT_NO_LAZY_FETCH':'1','GIT_OPTIONAL_LOCKS':'0','GIT_TERMINAL_PROMPT':'0','GIT_NO_REPLACE_OBJECTS':'1','GIT_PROTOCOL_FROM_USER':'0','GIT_ALLOW_PROTOCOL':''}
            self.cmd=[GIT,'--no-replace-objects','--git-dir=/proc/self/fd/'+str(gd)]
            self.gd=gd
            # A bounded outer supervisor also covers Git children. No worktree operation.
            r=subprocess.run(self.cmd+['rev-parse','--show-object-format'],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env=self.env,pass_fds=(gd,),timeout=3)
            if r.returncode or r.stdout not in (b'sha1\n',b'sha256\n'):raise Refused()
            self.fmt=r.stdout.strip().decode('ascii');self.n=hashlib.new(self.fmt).digest_size
            self.proc=subprocess.Popen(self.cmd+['cat-file','--batch'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env=self.env,pass_fds=(gd,))
            return self
        except BaseException:self.__exit__(None,None,None);raise
    def __exit__(self,*_):
        if self.proc is not None:
            try:self.proc.kill();self.proc.wait(timeout=2)
            finally:self.proc.stdin.close();self.proc.stdout.close()
        for fd in reversed(self.fds):os.close(fd)
        self.fds=[]
    def get(self,id,typ):
        if self.broken:raise Invalid()
        if not oid(id,self.fmt):raise Invalid()
        if id in self.cache:
            t,b=self.cache[id]
            if t!=typ:raise Invalid()
            return b
        if len(self.cache)>=MAX_OBJECTS:raise Limit()
        self.broken=True
        self.proc.stdin.write(id.encode()+b'\n');self.proc.stdin.flush()
        line=self.proc.stdout.readline(256)
        if line==id.encode()+b' missing\n':self.broken=False;raise Missing()
        m=re.fullmatch(rb'([a-f0-9]+) (commit|tree|blob|tag) ([0-9]{1,12})\n',line)
        if m is None or m[1]!=id.encode() or m[2]!=typ:raise Invalid()
        n=int(m[3])
        if n>LIMIT or self.total+n>TOTAL:raise Limit()
        b=self.proc.stdout.read(n)
        if len(b)!=n or self.proc.stdout.read(1)!=b'\n':raise Invalid()
        if hashlib.new(self.fmt,typ+b' '+str(n).encode()+b'\0'+b).hexdigest()!=id:raise Invalid()
        self.cache[id]=(typ,b);self.total+=n;self.broken=False;return b
    def commit(self,id):
        b=self.get(id,b'commit');head,sep,_=b.partition(b'\n\n')
        if not sep:raise Invalid()
        rows=head.split(b'\n')
        if not rows or not rows[0].startswith(b'tree '):raise Invalid()
        tree=rows[0][5:].decode('ascii');parents=[]
        if not oid(tree,self.fmt):raise Invalid()
        i=1
        while i<len(rows) and rows[i].startswith(b'parent '):
            v=rows[i][7:].decode('ascii')
            if not oid(v,self.fmt):raise Invalid()
            parents.append(v);i+=1
        if i+1>=len(rows) or not rows[i].startswith(b'author ') or not rows[i+1].startswith(b'committer '):raise Invalid()
        if any(l.startswith((b'tree ',b'parent ',b'author ',b'committer ')) for l in rows[i+2:]):raise Invalid()
        return tree,parents
    def tree(self,id,prefix=b'',depth=0):
        if depth>MAX_DEPTH:raise Limit()
        b=self.get(id,b'tree');offset=0;out={};names=set();last=None
        if depth and not b:raise Invalid()
        while offset<len(b):
            space=b.find(b' ',offset);end=b.find(b'\0',space+1)
            if space<offset or end<space+1 or end+1+self.n>len(b):raise Invalid()
            mode=b[offset:space];name=b[space+1:end];child=b[end+1:end+1+self.n].hex();offset=end+1+self.n
            if not name or name in (b'.',b'..') or name.lower()==b'.git' or b'/' in name or name in names:raise Invalid()
            order=name+(b'/' if mode==b'40000' else b'\0')
            if last is not None and order<=last:raise Invalid()
            last=order
            names.add(name);self.entries+=1
            if self.entries>MAX_ENTRIES or len(prefix+name)>4096:raise Limit()
            if mode==b'40000':out.update(self.tree(child,prefix+name+b'/',depth+1))
            elif mode in (b'100644',b'100755',b'120000',b'160000'):out[prefix+name]=(mode.decode(),child)
            else:raise Invalid()
        return out

def side(store,expected,actual):
    if expected is None and actual is None:return dict(presence=M,mode=NA,bytes=NA)
    if (expected is None)!=(actual is None):return dict(presence=D,mode=U,bytes=U)
    mode,id=actual
    o=dict(presence=M,mode=M if mode==expected['mode'] else D,bytes=U)
    if mode in ('100644','100755'):
        try:o['bytes']=M if hashlib.sha256(store.get(id,b'blob')).hexdigest()==expected['sha256'] else D
        except (Refused,OSError,ValueError,subprocess.SubprocessError):pass
    return o

def review(repo,commit,req):
    o=base('UNAVAILABLE');o['required_changes']=len(req['changes'])
    if repo is None or commit is None:return finish(o)
    try:
        with Store(repo) as s:
            o['format_agreement']=M if s.fmt==req['format'] else D
            if s.fmt!=req['format']:o['status']='FORMAT_DIFFER';return finish(o)
            tree,parents=s.commit(commit)
            o['parent']=M if parents==[req['parent']] else D
            if o['parent']==D:o['status']='PARENT_DIFFER';return finish(o)
            oldtree,_=s.commit(req['parent']);before=s.tree(oldtree);after=s.tree(tree)
            delta={k for k in before.keys()|after.keys() if before.get(k)!=after.get(k)}
            wanted={x['path'].encode('ascii') for x in req['changes']}
            o['observed_changes']=len(delta);o['delta_paths']=M if delta==wanted else D
            for n,row in enumerate(req['changes'],1):
                k=row['path'].encode('ascii');o['changes'].append(dict(slot=n,before=side(s,row['before'],before.get(k)),after=side(s,row['after'],after.get(k))))
            o['status']='REVIEWED'
    except Limit:o['status']='LIMIT'
    except Invalid:o['status']='INVALID_OBJECT'
    except (Missing,FileNotFoundError):o['status']='UNAVAILABLE'
    except (Refused,OSError,ValueError,subprocess.SubprocessError):o['status']='UNSUPPORTED_OR_UNAVAILABLE'
    return finish(o)

def validate(o):
    if type(o) is not dict or set(o)!=set(base()):raise ValueError()
    if any(o[k] not in (M,D,U) for k in ('format_agreement','parent','delta_paths','verdict')):raise ValueError()
    n=o['required_changes'];rows=o['changes'];count=o['observed_changes'];st=o['status']
    if type(n) is not int or not 0<=n<=16 or type(rows) is not list:raise ValueError()
    if st=='NOT_REQUESTED':
        if o!=base():raise ValueError()
    elif st=='REVIEWED':
        if not 1<=n<=16 or len(rows)!=n or type(count) is not int or not 0<=count<=MAX_ENTRIES or o['format_agreement']!=M or o['parent']!=M or o['delta_paths'] not in (M,D) or (o['delta_paths']==M and count!=n):raise ValueError()
        for i,r in enumerate(rows,1):
            if type(r) is not dict or set(r)!= {'slot','before','after'} or type(r['slot']) is not int or r['slot']!=i:raise ValueError()
            for key in ('before','after'):
                x=r[key]
                if type(x) is not dict or set(x)!={'presence','mode','bytes'} or x['presence'] not in (M,D):raise ValueError()
                if x['presence']==D and (x['mode'],x['bytes'])!=(U,U):raise ValueError()
                if x['presence']==M and not ((x['mode'],x['bytes'])==(NA,NA) or x['mode'] in (M,D) and x['bytes'] in (M,D,U)):raise ValueError()
            if r['before']['mode']==NA and r['after']['mode']==NA:raise ValueError()
    else:
        if not 1<=n<=16 or rows or count is not None or o['delta_paths']!=U:raise ValueError()
        pair=(o['format_agreement'],o['parent'])
        if st=='FORMAT_DIFFER':
            if pair!=(D,U):raise ValueError()
        elif st=='PARENT_DIFFER':
            if pair!=(M,D):raise ValueError()
        elif st in ('UNAVAILABLE','LIMIT','INVALID_OBJECT','UNSUPPORTED_OR_UNAVAILABLE'):
            if pair not in ((U,U),(M,U),(M,M)):raise ValueError()
        else:raise ValueError()
    if finish(dict(o))['verdict']!=o['verdict']:raise ValueError()
    return o
