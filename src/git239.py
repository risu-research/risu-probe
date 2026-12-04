"""Changed-tree review. Equal directory references are opaque, never integrity-checked."""
import hashlib, os, re, subprocess
import git238 as g
M,D,U,NA=g.M,g.D,g.U,g.NA
SCOPE='CHANGED_TREE_REFERENCES_AND_REQUIRED_BLOBS'

class Store(g.Store):
    def __init__(self, repo):
        super().__init__(repo); self.parsed={}; self.skipped=0; self.visits=0
    def directory(self, id, prefix, depth):
        if depth>g.MAX_DEPTH or len(prefix)>4096: raise g.Limit()
        # Count every logical traversal, including cached tree uses.
        self.visits+=1
        if self.visits>g.MAX_ENTRIES: raise g.Limit()
        if id not in self.parsed:
            raw=self.get(id,b'tree'); pos=0; out={}; last=None
            while pos<len(raw):
                sp=raw.find(b' ',pos); end=raw.find(b'\0',sp+1)
                if sp<pos or end<sp+1 or end+1+self.n>len(raw): raise g.Invalid()
                mode=raw[pos:sp]; name=raw[sp+1:end]; child=raw[end+1:end+1+self.n].hex(); pos=end+1+self.n
                if not name or name in (b'.',b'..') or name.lower()==b'.git' or b'/' in name or name in out: raise g.Invalid()
                if mode not in (b'40000',b'100644',b'100755',b'120000',b'160000'): raise g.Invalid()
                order=name+(b'/' if mode==b'40000' else b'\0')
                if last is not None and order<=last: raise g.Invalid()
                last=order; out[name]=(mode.decode('ascii'),child)
                # Bound parsing itself, before accumulating arbitrarily many entries.
                if len(out)>g.MAX_ENTRIES: raise g.Limit()
            self.parsed[id]=out
        out=self.parsed[id]
        if depth and not out: raise g.Invalid()
        self.entries+=len(out)
        if self.entries>g.MAX_ENTRIES: raise g.Limit()
        if any(len(prefix+k)>4096 for k in out): raise g.Limit()
        return out
    def delta(self, old, new):
        before={}; after={}
        def expand(entry,path,depth,dest):
            if entry is None: return
            if entry[0]=='40000':
                for name,v in self.directory(entry[1],path+b'/',depth+1).items(): expand(v,path+b'/'+name,depth+1,dest)
            else: dest[path]=entry
        def walk(a,b,prefix,depth):
            # Root is always read, even when root references agree.
            aa=self.directory(a,prefix,depth); bb=self.directory(b,prefix,depth)
            for name in sorted(aa.keys()|bb.keys()):
                x,y=aa.get(name),bb.get(name); path=prefix+name
                if x==y:
                    if x[0]=='40000': self.skipped+=1
                    continue
                if x and y and x[0]==y[0]=='40000': walk(x[1],y[1],path+b'/',depth+1)
                else:
                    expand(x,path,depth,before); expand(y,path,depth,after)
        walk(old,new,b'',0)
        # Changed subtrees may include equal leaf paths only if their entries differ.
        return before,after
    def lookup(self,tree,path):
        prefix=b''; parts=path.split(b'/')
        for depth,name in enumerate(parts):
            entry=self.directory(tree,prefix,depth).get(name)
            if entry is None:return None
            if depth==len(parts)-1:return None if entry[0]=='40000' else entry
            if entry[0]!='40000':return None
            tree=entry[1];prefix+=name+b'/'
        raise g.Invalid()

def base():
    return dict(schema='risu.git-changed-tree-review.v1',scope=SCOPE,whole_tree_integrity=U,authentication=U,actual_generation=U,effect=U,live_consistency=U,retry_authorized=False,review=g.base('UNAVAILABLE'),observation=dict(objects_read=0,tree_objects_read=0,object_bytes=0,entries_examined=0,tree_visits=0,shared_directory_references=0))

def review(repo,commit,req):
    result=base();o=result['review'];o['required_changes']=len(req['changes']);s=None
    if repo is None or commit is None:return result
    try:
        with Store(repo) as s:
            o['format_agreement']=M if s.fmt==req['format'] else D
            if s.fmt!=req['format']:o['status']='FORMAT_DIFFER';return result
            tree,parents=s.commit(commit);o['parent']=M if parents==[req['parent']] else D
            if o['parent']==D:o['status']='PARENT_DIFFER';return result
            old,_=s.commit(req['parent']);before,after=s.delta(old,tree)
            delta={k for k in before.keys()|after.keys() if before.get(k)!=after.get(k)}
            wanted={x['path'].encode('ascii') for x in req['changes']}
            # Do not publish a partly completed delta or partial side list on a traversal failure.
            rows=[]
            for n,row in enumerate(req['changes'],1):
                k=row['path'].encode('ascii')
                if k in delta: a,b=before.get(k),after.get(k)
                else: a,b=s.lookup(old,k),s.lookup(tree,k)
                rows.append(dict(slot=n,before=g.side(s,row['before'],a),after=g.side(s,row['after'],b)))
            o.update(observed_changes=len(delta),delta_paths=M if delta==wanted else D,changes=rows,status='REVIEWED')
    except g.Limit:o['status']='LIMIT'
    except g.Invalid:o['status']='INVALID_OBJECT'
    except (g.Missing,FileNotFoundError):o['status']='UNAVAILABLE'
    except (g.Refused,OSError,ValueError,subprocess.SubprocessError):o['status']='UNSUPPORTED_OR_UNAVAILABLE'
    finally:
        if s is not None:
            result['observation']=dict(objects_read=len(s.cache),tree_objects_read=sum(t==b'tree' for t,b in s.cache.values()),object_bytes=s.total,entries_examined=min(s.entries,g.MAX_ENTRIES+1),tree_visits=min(s.visits,g.MAX_ENTRIES+1),shared_directory_references=s.skipped)
        g.finish(o)
    return result

def parse(q):
    if type(q) is not dict or set(q)!={'repo','commit','expected'}:raise ValueError()
    r,c,e=q['repo'],q['commit'],q['expected']
    if r is not None and (type(r) is not str or not re.fullmatch(r'[A-Za-z0-9._-]{1,128}',r) or r in ('.','..','.git')):raise ValueError()
    if type(e) is not dict or set(e)!={'format','parent','changes'} or e['format'] not in ('sha1','sha256'):raise ValueError()
    if not g.oid(e['parent'],e['format']) or c is not None and not g.oid(c,e['format']):raise ValueError()
    if type(e['changes']) is not list or not 1<=len(e['changes'])<=16:raise ValueError()
    paths=[]
    for x in e['changes']:
        if type(x) is not dict or set(x)!={'path','before','after'}:raise ValueError()
        p=x['path']
        if type(p) is not str or not re.fullmatch(r'[A-Za-z0-9._/-]{1,512}',p) or any(v.lower() in ('','.','..','.git') for v in p.split('/')):raise ValueError()
        paths.append(p)
        for v in (x['before'],x['after']):
            if v is not None and (type(v) is not dict or set(v)!={'mode','sha256'} or v['mode'] not in ('100644','100755') or type(v['sha256']) is not str or not re.fullmatch('[0-9a-f]{64}',v['sha256'])):raise ValueError()
        if x['before']==x['after']:raise ValueError()
    if paths!=sorted(set(paths)):raise ValueError()
    return q

def validate(o):
    z=base()
    if type(o) is not dict or set(o)!=set(z):raise ValueError()
    for k in z.keys()-{'review','observation'}:
        if type(o[k]) is not type(z[k]) or o[k]!=z[k]:raise ValueError()
    g.validate(o['review']);v=o['observation']
    if type(v) is not dict or set(v)!=set(z['observation']) or any(type(x) is not int or x<0 for x in v.values()):raise ValueError()
    if not (v['tree_objects_read']<=v['objects_read']<=g.MAX_OBJECTS and v['object_bytes']<=g.TOTAL and v['entries_examined']<=g.MAX_ENTRIES+1 and v['tree_visits']<=g.MAX_ENTRIES+1 and v['shared_directory_references']<=v['entries_examined']):raise ValueError()
    if o['review']['status']=='REVIEWED' and (v['tree_objects_read']<1 or v['objects_read']<2 or v['tree_visits']<2):raise ValueError()
    return o
