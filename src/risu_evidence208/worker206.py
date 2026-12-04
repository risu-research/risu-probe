"""Isolated parser child; no arbitrary SQL, extraction, or raw diagnostic output."""
import io, os, sys, resource, zipfile, stat, sqlite3, unicodedata, struct, zlib
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from b198_review import safe_name, MAX_ARCHIVE, MAX_MEMBER, MAX_TOTAL, MAX_ENTRIES
RATIO=1000

def exact_member(blob,i,end):
    # Strict non-ZIP64 local header / descriptor subset. Central directory parsed by zipfile.
    off=i.header_offset
    sig,ver,flags,method,tm,dt,crc,cs,us,nl,xl=struct.unpack_from('<4s5H3I2H',blob,off)
    if sig!=b'PK\x03\x04' or flags!=i.flag_bits or method!=i.compress_type or flags & ~0x80e or ver>=45:
        return False
    start=off+30+nl+xl; stop=start+i.compress_size
    if start>stop or stop>end or off<0 or start>len(blob):return False
    name=blob[off+30:off+30+nl].decode('utf-8' if flags&2048 else 'cp437')
    if name!=i.orig_filename:return False
    expected=(i.CRC,i.compress_size,i.file_size)
    if flags&8:
        if any(a not in (0,b) for a,b in zip((crc,cs,us),expected)):return False
        d=blob[stop:end]
        if len(d)==16 and d[:4]==b'PK\x07\x08':d=d[4:]
        if len(d)!=12 or struct.unpack('<III',d)!=expected:return False
    elif (crc,cs,us)!=expected or stop!=end:return False
    # Validate the entire compressed stream rather than zipfile's size-truncated output.
    count=0;actual_crc=0
    def consume(x):
        nonlocal count,actual_crc
        count+=len(x);actual_crc=zlib.crc32(x,actual_crc)
        return count<=i.file_size and count<=MAX_MEMBER
    if method==zipfile.ZIP_STORED:
        if i.compress_size!=i.file_size:return False
        for pos in range(start,stop,65536):
            if not consume(blob[pos:min(pos+65536,stop)]):return False
    else:
        dec=zlib.decompressobj(-15)
        for pos in range(start,stop,65536):
            part=blob[pos:min(pos+65536,stop)]
            while part:
                if dec.eof:return False
                out=dec.decompress(part,65536)
                if not consume(out) or dec.unused_data:return False
                part=dec.unconsumed_tail
        # A max_length boundary can leave buffered output even when all input
        # was consumed. Drain in the same bounded chunks; no unbounded flush.
        while not dec.eof:
            out=dec.decompress(b'',65536)
            if not consume(out) or dec.unused_data or dec.unconsumed_tail:return False
            if not out and not dec.eof:return False
        if not dec.eof:return False
    return count==i.file_size and actual_crc==i.CRC

def strict_eocd(blob):
    # Single disk, non-ZIP64, no unclaimed suffix; comments with ambiguous
    # EOCD signatures are conservatively unsupported by this reader.
    off=blob.rfind(b'PK\x05\x06',max(0,len(blob)-65557))
    if off<0 or off+22>len(blob):return None
    sig,disk,central_disk,n_disk,n_total,size,start,comment=struct.unpack_from('<4s4H2IH',blob,off)
    if disk or central_disk or n_disk!=n_total or n_total==65535 or size==0xffffffff or start==0xffffffff:return None
    if off+22+comment!=len(blob) or start+size!=off:return None
    return start,n_total

def zipcheck(blob):
    try:
        with zipfile.ZipFile(io.BytesIO(blob)) as z:
            infos=z.infolist(); names=set(); total=0
            end=strict_eocd(blob)
            if end is None or end!=(z.start_dir,len(infos)) or any(i.volume!=0 for i in infos):return 'INVALID_ZIP'
            if len(infos)>MAX_ENTRIES or sum(i.file_size for i in infos)>MAX_TOTAL:return 'ZIP_LIMIT'
            if not infos:return 'UNSUPPORTED_ZIP'
            for i in infos:
                name=i.filename; key=unicodedata.normalize('NFC',name).casefold()
                if (i.orig_filename!=name or not safe_name(name) or any(ord(c)<32 or ord(c)==127 for c in name) or len(name)>512 or key in names or i.is_dir() or stat.S_IFMT(i.external_attr>>16) not in (0,stat.S_IFREG) or i.flag_bits&1 or i.compress_type not in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED)):
                    return 'UNSUPPORTED_ZIP'
                names.add(key)
                if i.file_size>MAX_MEMBER or i.file_size>RATIO*max(i.compress_size,1):return 'ZIP_LIMIT'
            # Reject file/directory prefix ambiguity as well.
            if any('/'.join(n.split('/')[:j]) in names for n in names for j in range(1,len(n.split('/')))):return 'UNSUPPORTED_ZIP'
            ordered=sorted(infos,key=lambda i:i.header_offset)
            if ordered[0].header_offset!=0 or len({i.header_offset for i in ordered})!=len(ordered):return 'INVALID_ZIP'
            for j,i in enumerate(ordered):
                end=ordered[j+1].header_offset if j+1<len(ordered) else z.start_dir
                if not exact_member(blob,i,end):return 'INVALID_ZIP'
                size=0
                with z.open(i) as f:
                    while chunk:=f.read(65536):
                        size+=len(chunk);total+=len(chunk)
                        if size>MAX_MEMBER or total>MAX_TOTAL:return 'ZIP_LIMIT'
                if size!=i.file_size:return 'INVALID_ZIP'
        return 'CHECKED_SUBSET'
    except (Exception,):return 'INVALID_ZIP'

def sqlitecheck(blob):
    if len(blob)<100 or blob[:16]!=b'SQLite format 3\0':return 'INVALID_SQLITE'
    if 2 in blob[18:20]:return 'WAL_UNSUPPORTED'
    if blob[18:20]!=b'\x01\x01':return 'INVALID_SQLITE'
    page=int.from_bytes(blob[16:18],'big');page=65536 if page==1 else page
    if page not in {2**i for i in range(9,17)} or len(blob)%page or int.from_bytes(blob[28:32],'big')!=len(blob)//page or blob[24:28]!=blob[92:96]:return 'INVALID_SQLITE'
    c=None
    try:
        c=sqlite3.connect(':memory:');c.enable_load_extension(False)
        c.deserialize(blob);c.execute('PRAGMA trusted_schema=OFF');c.execute('PRAGMA query_only=ON');c.execute('PRAGMA temp_store=MEMORY')
        c.setlimit(sqlite3.SQLITE_LIMIT_LENGTH,16*1024*1024);c.setlimit(sqlite3.SQLITE_LIMIT_SQL_LENGTH,65536);c.setlimit(sqlite3.SQLITE_LIMIT_ATTACHED,0)
        ticks=0
        def progress():
            nonlocal ticks
            ticks+=1;return ticks>5000
        c.set_progress_handler(progress,1000)
        # Narrow supported subset: ordinary tables and indexes only; no views/triggers/virtual tables.
        for typ,sql in c.execute('SELECT type,sql FROM sqlite_schema'):
            if typ not in ('table','index') or (sql is not None and (not isinstance(sql,str) or (typ=='table' and not sql.upper().startswith('CREATE TABLE ')))):return 'SQLITE_SCHEMA_UNSUPPORTED'
        rows=c.execute('PRAGMA integrity_check(1)').fetchall()
        return 'CHECKED_SUBSET' if rows==[('ok',)] else 'INVALID_SQLITE'
    except sqlite3.Error:return 'SQLITE_LIMIT' if 'ticks' in locals() and ticks>5000 else 'INVALID_SQLITE'
    except Exception:return 'PARSER_FAILED'
    finally:
        if c is not None:c.close()

if __name__=='__main__':
    try:
        # Never increase an inherited soft or hard limit (including stricter caller limits).
        for kind,ceiling in ((resource.RLIMIT_AS,768*1024**2),(resource.RLIMIT_CPU,3),(resource.RLIMIT_CORE,0),(resource.RLIMIT_FSIZE,0)):
            soft,hard=resource.getrlimit(kind)
            hard=ceiling if hard==resource.RLIM_INFINITY else min(hard,ceiling)
            soft=hard if soft==resource.RLIM_INFINITY else min(soft,hard)
            resource.setrlimit(kind,(soft,hard))
        buf=bytearray()
        while chunk:=sys.stdin.buffer.read(min(65536,MAX_ARCHIVE+1-len(buf))):
            buf.extend(chunk)
            if len(buf)>MAX_ARCHIVE:break
        blob=bytes(buf)
        print('PARSER_FAILED' if len(blob)>MAX_ARCHIVE else (zipcheck(blob) if sys.argv[1]=='zip' else sqlitecheck(blob)))
    except Exception:print('PARSER_FAILED')
