"""Publish only verified ciphertext sets. Never open a vault or age identity."""
import argparse
import fcntl
import hashlib
import os
from pathlib import Path
import re
import subprocess as sp
import tempfile

NAME = re.compile(r'rev[1-9][0-9]*-[0-9]{8}T[0-9]{6}Z-[a-zA-Z0-9]{8}')
BOB = re.compile(r'anb-401-bob-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}\.tar\.age')
FIXED = {'anb-401-operator.tar.age', 'offline/anb-401-offline.tar.age',
         'deployment.tar.age', 'bob-image.tar.age', 'anb-bob-prod.log.age'}
OLD = 'anb-bob-prod-previous-500.log.age'
REMOTE = re.compile(r'anb-401-full-(' + NAME.pattern + r')-([a-f0-9]{64})\.tar\.age')

def require(ok, reason):
    if not ok:
        raise ValueError(reason)

def sha(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f,'sha256').hexdigest()

def validate(d):
    require(NAME.fullmatch(d.name) and not d.is_symlink() and d.is_dir(), 'Invalid set directory')
    manifest = d/'SHA256SUMS'
    require(not manifest.is_symlink() and manifest.is_file() and manifest.stat().st_size < 4096, 'Missing manifest')
    fields = {}
    for row in manifest.read_text('ascii').splitlines():
        digest, name = row.split('  ', 1)
        name = name.removeprefix('./')
        require(name not in fields and re.fullmatch('[0-9a-f]{64}',digest), 'Bad manifest')
        fields[name] = digest
    bob = [n for n in fields if BOB.fullmatch(n)]
    require(len(bob)==1 and set(fields)-set(bob) in (FIXED, FIXED|{OLD}), 'Unexpected members')
    require(not (d/'offline').is_symlink() and (d/'offline').is_dir(), 'Unsafe offline directory')
    expected = set(fields)|{'SHA256SUMS','offline'}
    actual = {p.name for p in d.iterdir()} | {'offline/'+p.name for p in (d/'offline').iterdir()}
    require(actual==expected, 'Unexpected files in set')
    for name,digest in fields.items():
        p=d/name
        require(not p.is_symlink() and p.is_file(), 'Unsafe member')
        with p.open('rb') as f:
            require(f.readline(32)==b'age-encryption.org/v1\n', 'Expected binary age archive')
        require(sha(p)==digest, 'Checksum failed: '+name)
    return sorted(fields)+['SHA256SUMS']

def remote_hash(target):
    with sp.Popen(['rclone','cat','--',target],stdout=sp.PIPE) as p:
        result=hashlib.file_digest(p.stdout,'sha256').hexdigest()
        require(p.wait()==0, 'Remote read failed')
        return result

def upload(d,files,root):
    recipient=os.environ['ANB_AGE_RECIPIENT']
    require(recipient.startswith('age1pq1'), 'Expected PQ age recipient')
    root=root.rstrip('/')+'/AnB-401-full'
    prefix='anb-401-full-'+d.name+'-'
    def listing():
        rows=sp.check_output(['rclone','lsf','--files-only','--max-depth','1','--',root],text=True).splitlines()
        valid=[n for n in rows if REMOTE.fullmatch(n)]
        require(len(valid)==len(set(valid)), 'Duplicate remote names')
        return valid
    sp.run(['rclone','mkdir','--',root],check=True)
    matches=[n for n in listing() if n.startswith(prefix)]
    require(not matches, 'Existing remote version. Check integrity before retrying.')
    with tempfile.TemporaryDirectory(dir=d.parent) as tmp:
        archive=Path(tmp)/'full.tar.age'
        with sp.Popen(['tar','-cf','-','-C',str(d),*files],stdout=sp.PIPE,
                      env=dict(os.environ,COPYFILE_DISABLE='1')) as tar:
            with archive.open('xb') as out:
                sp.run(['age','-r',recipient],stdin=tar.stdout,stdout=out,check=True)
            require(tar.wait()==0,'Failed to package set')
        digest=sha(archive)
        name=prefix+digest+'.tar.age'
        target=root+'/'+name
        sp.run(['rclone','copyto','--checksum','--immutable','--',str(archive),target],check=True)
        require(remote_hash(target)==digest,'Remote checksum mismatch')
        print('Verified remote SHA-256:',target,flush=True)
    rows=listing()
    require(name in rows,'Remote version missing')
    return root,name,rows

def expired(rows,current):
    return sorted(set(rows)-{current},key=lambda n:(n.split("-")[4],n),reverse=True)[9:]

def publish(d,remote,expected=None):
    require(not d.parent.is_symlink(), 'Unsafe backup root')
    with open(d.parent/'.anb-full.lock','a',opener=lambda p,f:os.open(p,f|os.O_NOFOLLOW,0o600)) as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        files=validate(d)
        original=sha(d/"SHA256SUMS")
        if expected:
            require(sha(d/'SHA256SUMS')==expected,'Unexpected manifest digest')
        require(remote.strip() and remote.rstrip("/") not in ("", "gdrive:"), "Missing backup destination")
        root,name,rows=upload(d,files,remote)
        for old in expired(rows,name):
            sp.run(['rclone','deletefile','--drive-use-trash=true','--',root+'/'+old],check=True)
            print('Retired remote:',old)
        require(validate(d)==files and sha(d/"SHA256SUMS")==original,'Set changed during upload')
        for n in files:
            (d/n).unlink()
        (d/'offline').rmdir()
        d.rmdir()
        print('Removed verified local staging set:',d)

if __name__=='__main__':
    os.umask(0o077)
    ap=argparse.ArgumentParser()
    ap.add_argument('directory',type=Path)
    ap.add_argument('--remote',required=True)
    ap.add_argument('--manifest')
    args=ap.parse_args()
    try:
        publish(args.directory.absolute(),args.remote,args.manifest)
    except (ValueError,OSError,KeyError,sp.CalledProcessError) as e:
        raise SystemExit('Backup set processing stopped: '+str(e))
