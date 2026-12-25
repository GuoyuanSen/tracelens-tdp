"""Cold backup and verified restore of TraceLens Local or Team accounts. No remote API."""
import argparse
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import tempfile
import zipfile

SCHEMA = 'tracelens.workspace/1'
NAME = re.compile(r'(?:[a-z][a-z0-9_-]{0,31}/)?(?:cases\.sqlite3|config\.json)|\.review\.sqlite3')
MANIFEST = 'workspace-manifest.json'


def validate_file(path):
    if path.name == 'config.json':
        if not isinstance(json.loads(path.read_text(encoding='utf-8')),dict):
            raise ValueError('Invalid configuration')
        return
    with closing(sqlite3.connect(path.as_uri()+'?mode=ro',uri=True)) as db:
        db.execute('PRAGMA trusted_schema=OFF')
        expected='jobs' if path.name.startswith('.') else 'cases'
        if not db.execute("SELECT 1 FROM sqlite_master WHERE name=? AND type='table'",(expected,)).fetchone():
            raise ValueError('Wrong database type')
        if db.execute('PRAGMA quick_check').fetchone()!=('ok',):
            raise ValueError('SQLite consistency check failed')


def copy_and_hash(source, target):
    digest=hashlib.sha256()
    for block in iter(lambda:source.read(1024*1024),b''):
        digest.update(block)
        target.write(block)
    return digest.hexdigest()


def files(root):
    if root.is_symlink() or not root.is_dir():
        raise ValueError('Select a workspace directory')
    for p in sorted(root.rglob('*')):
        if p.is_symlink():
            raise ValueError('Refusing symbolic links in a workspace')
        if p.is_dir():
            continue
        name=p.relative_to(root).as_posix()
        if name.endswith(('-wal','-journal','-shm')):
            raise ValueError('Stop TraceLens and all MCP clients before backup')
        if not NAME.fullmatch(name):
            raise ValueError('Unexpected file. Select only the Local data or Team accounts directory')
        yield name,p


def validate_names(names):
    if not names or any(not NAME.fullmatch(k) for k in names):
        raise ValueError('Invalid workspace inventory')
    if not any(k.endswith('cases.sqlite3') for k in names):
        raise ValueError('No workspace database found')
    if 'cases.sqlite3' in names and any('/' in k for k in names):
        raise ValueError('Mixed Local and Team workspaces')
    for name in names:
        if name.endswith('config.json') and name[:-11]+'cases.sqlite3' not in names:
            raise ValueError('Orphaned configuration')


def backup(root,path):
    if root.is_symlink():
        raise ValueError('Workspace must be a directory')
    root=root.resolve()
    if root in path.resolve().parents:
        raise ValueError('Save the archive outside the workspace')
    items=dict(files(root))
    validate_names(items)
    def state():
        return {k:(p.stat().st_size,p.stat().st_mtime_ns) for k,p in files(root)}
    prior=state()
    hashes={}
    with tempfile.TemporaryDirectory(dir=str(path.parent)) as scratch:
        tmp=Path(scratch)/'snapshot.zip'
        with zipfile.ZipFile(tmp,'x',zipfile.ZIP_DEFLATED) as z:
            for name,p in items.items():
                validate_file(p)
                with p.open('rb') as src,z.open(name,'w',force_zip64=True) as dst:
                    hashes[name]=copy_and_hash(src,dst)
            z.writestr(MANIFEST,json.dumps(dict(schema=SCHEMA,files=hashes)))
        if state()!=prior:
            raise ValueError('Workspace changed. Stop services and try again')
        with tmp.open('rb') as src,path.open('xb') as dst:
            os.chmod(path,0o600)
            shutil.copyfileobj(src,dst)
    return len(hashes)


def restore(path,destination=None):
    if destination is not None and (destination.exists() or destination.is_symlink()):
        raise ValueError('Restore only to a new, unused directory')
    parent=str(destination.parent.resolve()) if destination is not None else None
    with tempfile.TemporaryDirectory(dir=parent) as scratch,zipfile.ZipFile(path) as z:
        if z.getinfo(MANIFEST).file_size>8*1024*1024:
            raise ValueError('Invalid manifest')
        doc=json.loads(z.read(MANIFEST))
        if not isinstance(doc,dict) or doc.get('schema')!=SCHEMA or not isinstance(doc.get('files'),dict):
            raise ValueError('Unknown backup format')
        hashes=doc['files']
        if sorted(z.namelist())!=sorted([MANIFEST,*hashes]):
            raise ValueError('The archive has duplicate or unknown entries')
        validate_names(hashes)
        root=Path(scratch).resolve()/'restored'
        root.mkdir(mode=0o700)
        for name,expected in hashes.items():
            out=root/name
            out.parent.mkdir(exist_ok=True,mode=0o700)
            with z.open(name) as src,out.open('xb') as dst:
                os.chmod(out,0o600)
                if copy_and_hash(src,dst)!=expected:
                    raise ValueError('File checksum mismatch')
            validate_file(out)
        if destination is not None:
            if destination.exists() or destination.is_symlink():
                raise ValueError('Destination already exists')
            root.rename(destination)
    return len(hashes)


def main():
    os.umask(0o077)
    parser=argparse.ArgumentParser(description='TraceLens offline workspace backup and restore')
    commands=parser.add_subparsers(dest='action',required=True)
    create=commands.add_parser('backup',help='Stop all services first. Protect these unencrypted archives.')
    create.add_argument('workspace',type=Path)
    create.add_argument('archive',type=Path)
    verify=commands.add_parser('verify')
    verify.add_argument('archive',type=Path)
    recover=commands.add_parser('restore')
    recover.add_argument('archive',type=Path)
    recover.add_argument('destination',type=Path)
    args=parser.parse_args()
    try:
        if args.action=='backup':
            backup(args.workspace,args.archive)
            count=restore(args.archive)
        else:
            count=restore(args.archive,getattr(args,'destination',None))
        print('TraceLens',args.action,'OK ·',count,'verified files')
    except (ValueError,KeyError,OSError,sqlite3.Error,zipfile.BadZipFile) as error:
        parser.error(str(error))


if __name__=='__main__':
    main()
