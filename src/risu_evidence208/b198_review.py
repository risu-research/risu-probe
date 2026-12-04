"""Exact-byte relations only; bounded ZIP reader, no extraction, no authentication."""
import hashlib, pathlib, re, stat, zipfile, json, argparse
U='UNKNOWN'
MAX_ARCHIVE=64*1024**2
MAX_MEMBER=32*1024**2
MAX_TOTAL=128*1024**2
MAX_ENTRIES=2048

def valid_digest(x):
    return isinstance(x,str) and re.fullmatch(r'sha256:[a-f0-9]{64}',x) is not None

def digest_stream(f,limit):
    h=hashlib.sha256(); total=0
    while chunk:=f.read(65536):
        total+=len(chunk)
        if total>limit: raise ValueError('byte limit')
        h.update(chunk)
    return 'sha256:'+h.hexdigest()

def compare(actual,expected):
    if not valid_digest(actual) or not valid_digest(expected): return U
    return 'MATCH' if actual==expected else 'DIFFER'

def safe_name(n):
    return bool(n) and not any(c in n for c in ('\\',':','\x00')) and all(p not in ('','.','..') for p in n.split('/'))

def inspect(path,expected_archive=None,member=None,expected_member=None,statement=None):
    out=dict(archive_digest=None,archive_relation=U,member_digest=None,member_relation=U,
             membership_in_matching_archive=U,statement_subject=U,authentication='NOT_PERFORMED',producer=U,reason=None)
    try:
        with open(path,'rb') as f:
            out['archive_digest']=digest_stream(f,MAX_ARCHIVE)
            out['archive_relation']=compare(out['archive_digest'],expected_archive)
            f.seek(0)
            with zipfile.ZipFile(f) as z:
                entries=z.infolist(); names=[i.filename for i in entries]
                if len(entries)>MAX_ENTRIES or sum(i.file_size for i in entries)>MAX_TOTAL or len(names)!=len(set(names)):
                    raise ValueError('unsupported inventory')
                for i in entries:
                    mode=stat.S_IFMT(i.external_attr>>16)
                    if i.orig_filename!=i.filename or not safe_name(i.filename) or i.is_dir() or mode not in (0,stat.S_IFREG) or i.flag_bits&1 or i.file_size>MAX_MEMBER:
                        raise ValueError('unsupported member')
                if member is not None:
                    if not safe_name(member) or member not in names: raise ValueError('member not uniquely available')
                    with z.open(member) as m: out['member_digest']=digest_stream(m,MAX_MEMBER)
                    out['member_relation']=compare(out['member_digest'],expected_member)
                    if out['archive_relation']=='MATCH':out['membership_in_matching_archive']='MATCH'
    except (OSError,ValueError,zipfile.BadZipFile,RuntimeError,NotImplementedError,EOFError,TypeError) as e:
        out['reason']=type(e).__name__+': '+str(e)
    # A v1 statement matches by digest, not by name. This is not signature or predicate verification.
    if isinstance(statement,dict) and statement.get('_type')=='https://in-toto.io/Statement/v1' and isinstance(statement.get('subject'),list):
        d=out['member_digest'] if member is not None else out['archive_digest']
        if valid_digest(d):
            hashes=[s['digest'].get('sha256') for s in statement['subject'] if isinstance(s,dict) and isinstance(s.get('digest'),dict)]
            valid=[x for x in hashes if valid_digest('sha256:'+x) ] if all(isinstance(x,str) for x in hashes) else []
            if valid:out['statement_subject']='DECLARED_MATCH' if d[7:] in valid else 'NO_MATCHING_SHA256_SUBJECT'
    return out

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('archive');p.add_argument('--archive-digest');p.add_argument('--member');p.add_argument('--member-digest');p.add_argument('--statement');a=p.parse_args()
    print(json.dumps(inspect(a.archive,a.archive_digest,a.member,a.member_digest,json.loads(pathlib.Path(a.statement).read_text()) if a.statement else None),indent=2))
