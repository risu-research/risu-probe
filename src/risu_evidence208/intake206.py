"""Bounded offline byte intake; not a live snapshot or provenance verifier."""
import os, stat, re, subprocess, sys, json
from pathlib import Path
from relation205 import check, verdict
from b198_review import MAX_ARCHIVE, MAX_MEMBER, MAX_TOTAL, MAX_ENTRIES
LIMIT = MAX_ARCHIVE

def signature(s):
    return (s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)

def acquire(root_fd, leaf, role, *, offline=False):
    """Trusted directory fd, simple leaf. No promise of atomic live state."""
    if role not in ('zip','sqlite') or type(leaf) is not str or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,199}',leaf):
        return None,'INVALID_INPUT'
    if role=='sqlite' and offline is not True: return None,'OFFLINE_REQUIRED'
    def sides():
        if role=='sqlite':
            for suffix in ('-wal','-shm','-journal'):
                try: os.stat(leaf+suffix,dir_fd=root_fd,follow_symlinks=False)
                except FileNotFoundError: continue
                return True
        return False
    fd=None
    try:
        if sides(): return None,'SIDECAR_PRESENT'
        a=os.stat(leaf,dir_fd=root_fd,follow_symlinks=False)
        if not stat.S_ISREG(a.st_mode) or a.st_nlink!=1: return None,'UNSUPPORTED_FILE'
        if a.st_size>LIMIT: return None,'INPUT_LIMIT'
        fd=os.open(leaf,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=root_fd)
        b=os.fstat(fd)
        if signature(a)!=signature(b): return None,'CHANGED_DURING_READ'
        buf=bytearray()
        while True:
            part=os.read(fd,min(65536,LIMIT+1-len(buf)))
            if not part: break
            buf.extend(part)
            if len(buf)>LIMIT: return None,'INPUT_LIMIT'
        c=os.fstat(fd);d=os.stat(leaf,dir_fd=root_fd,follow_symlinks=False)
        if signature(b)!=signature(c) or signature(c)!=signature(d) or len(buf)!=b.st_size:
            return None,'CHANGED_DURING_READ'
        if sides(): return None,'SIDECAR_PRESENT'
        return bytes(buf),'ACQUIRED_BYTES'
    except (OSError,TypeError,ValueError): return None,'ACQUISITION_FAILED'
    finally:
        if fd is not None: os.close(fd)

def inspect_bytes(blob, role, *, offline=False):
    if role not in ('zip','sqlite') or type(blob) is not bytes: return 'INVALID_INPUT'
    if len(blob)>LIMIT: return 'INPUT_LIMIT'
    if role=='sqlite' and offline is not True:return 'OFFLINE_REQUIRED'
    try:
        r=subprocess.run([sys.executable,'-I','-B',str(Path(__file__).resolve().with_name('worker206.py')),role],input=blob,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env={'PATH':'/usr/bin:/bin','LC_ALL':'C'},timeout=8,check=False)
        if r.returncode!=0: return 'PARSER_FAILED'
        code=r.stdout.decode('ascii').strip()
        return code if code in {'CHECKED_SUBSET','UNSUPPORTED_ZIP','ZIP_LIMIT','INVALID_ZIP','INVALID_SQLITE','WAL_UNSUPPORTED','SQLITE_SCHEMA_UNSUPPORTED','SQLITE_LIMIT','PARSER_FAILED'} else 'PARSER_FAILED'
    except (OSError,subprocess.SubprocessError,UnicodeError,ValueError):return 'PARSER_FAILED'

def combined(entries,target,level='run',*,offline=False):
    core=check(entries,target,level)
    formats={r:'UNKNOWN' for r in ('zip','sqlite')}
    # only uniquely present roles, never turn opaque match into format validation
    if type(entries) is list and len(entries)<=16:
        for role in formats:
            group=[e for e in entries if type(e) is dict and e.get('role')==role]
            if len(group)==1:
                formats[role]=inspect_bytes(group[0].get('blob'),role,offline=offline)
    return {'question':'BYTES_DECLARATIONS_AND_OFFLINE_FORMAT_SUBSET', 'opaque':core,
            'format_checks':formats,'verdict':verdict([core['verdict']]+['MATCH' if x=='CHECKED_SUBSET' else 'UNKNOWN' for x in formats.values()]),
            'live_consistency':'UNKNOWN','actual_generation':'UNKNOWN','authentication':'UNKNOWN','effect':'UNKNOWN','retry_authorized':False}
