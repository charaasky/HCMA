#!/usr/bin/env python3
"""Back up and restore local files across the directory naming upgrade.

Run backup before checking out the renamed tree and restore afterwards. The
backup includes the entire old directory; restore copies only paths that were
not tracked by Git before the upgrade and never overwrites existing files.
"""
import argparse
import filecmp
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys


def repository():
    root = subprocess.check_output(['git', 'rev-parse', '--show-toplevel'], text=True).strip()
    return Path(root).resolve()


def outside_backup(root, value):
    path = Path(value).expanduser().absolute()
    if path.is_symlink():
        raise ValueError('The backup directory cannot be a symlink')
    path = path.resolve()
    if path == root or root in path.parents:
        raise ValueError('Choose a backup directory outside the repository')
    return path


def backup(root, target):
    legacy = root / 'arquitectura'
    legacy_tracked = subprocess.check_output(['git', 'ls-files', '-z', '--', 'arquitectura/'], cwd=root)
    old = legacy if legacy_tracked and legacy.is_dir() and not legacy.is_symlink() else root / 'architecture'
    if not old.is_dir() or old.is_symlink():
        raise ValueError('Backup must run before the upgrade, with the source directory in place')
    prefix = old.name + '/'
    if target.exists():
        raise ValueError('Backup destination already exists; choose a new directory')
    if subprocess.run(['git', 'diff', '--quiet', 'HEAD', '--', prefix], cwd=root).returncode:
        raise ValueError('Save or commit tracked changes under ' + prefix + ' before upgrading')
    tracked = subprocess.check_output(['git', 'ls-files', '-z', '--', prefix], cwd=root)
    names = [os.fsdecode(p)[len(prefix):] for p in tracked.split(b'\0') if p]
    target.mkdir(mode=0o700, parents=True)
    os.chmod(target, 0o700)
    try:
        shutil.copytree(old, target / 'tree', symlinks=True)
        head = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip()
        (target / 'tracked.json').write_text(json.dumps({'head': head, 'paths': names, 'root': old.name}, ensure_ascii=True), encoding='utf-8')
    except Exception:
        print('Backup incomplete; do not upgrade. Inspect or remove the backup directory.', file=sys.stderr)
        raise
    print('Backup complete:', target)


def local_files(tree, tracked):
    files = []
    directories = []
    def walk_error(error):
        raise error

    for directory, dirs, names in os.walk(tree, followlinks=False, onerror=walk_error):
        base = Path(directory)
        for name in list(dirs):
            if (base / name).is_symlink():
                dirs.remove(name)
                names.append(name)
            else:
                directories.append((base / name, (base / name).relative_to(tree)))
        for name in names:
            src = base / name
            rel = src.relative_to(tree)
            if rel.as_posix() not in tracked:
                files.append((src, rel))
    return files, directories


def prepare(root, source):
    tree = source / 'tree'
    metadata = json.loads((source / 'tracked.json').read_text(encoding='utf-8'))
    old_name = metadata.get('root', 'arquitectura')
    if old_name not in ('arquitectura', 'architecture'):
        raise ValueError('Invalid backup source directory')
    old = root / old_name
    if not old.is_dir() or old.is_symlink() or not tree.is_dir():
        raise ValueError('Prepare must run before checkout, after a successful backup')
    if subprocess.run(['git', 'diff', '--quiet', 'HEAD', '--', old_name + '/'], cwd=root).returncode:
        raise ValueError('Save or commit tracked changes under ' + old_name + ' before upgrading')
    head = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip()
    if head != metadata['head']:
        raise ValueError('Checkout changed since backup; create a new backup')
    tracked = set(metadata['paths'])
    live_files, _ = local_files(old, tracked)
    saved_files, _ = local_files(tree, tracked)
    if {rel for _, rel in live_files} != {rel for _, rel in saved_files}:
        raise ValueError('Local files changed since backup; create a new backup')
    for live, rel in live_files:
        saved = tree / rel
        if live.is_symlink() != saved.is_symlink():
            raise ValueError('Local file changed since backup: ' + str(rel))
        if live.is_symlink():
            same = os.readlink(live) == os.readlink(saved)
        else:
            same = filecmp.cmp(live, saved, shallow=False)
        if not same:
            raise ValueError('Local file changed since backup: ' + str(rel))
    staged = source / 'staged'
    if staged.exists():
        raise ValueError('Backup already prepared; inspect it before retrying')
    staged.mkdir(mode=0o700)
    for live, rel in live_files:
        dest = staged / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(live), str(dest))
    print('Moved', len(live_files), 'local files to the backup staging directory.')


def destination_path(rel):
    parts = list(rel.parts)
    if parts and parts[0] in ('consultas', 'montaje'):
        parts[0] = {'consultas':'review-notes', 'montaje':'setup'}[parts[0]]
    if len(parts) >= 2 and parts[:2] == ['gvisor', 'bundle-agente']:
        parts[1] = 'bundle-agent'
    return Path(*parts)


def restore(root, source):
    tree = source / 'tree'
    tracked_file = source / 'tracked.json'
    new = root / 'architecture'
    if not tree.is_dir() or not tracked_file.is_file() or not new.is_dir() or new.is_symlink():
        raise ValueError('Backup or renamed architecture directory is missing')
    tracked = set(json.loads(tracked_file.read_text(encoding='utf-8'))['paths'])
    original_files, original_dirs = local_files(tree, tracked)
    files = [(src, destination_path(rel)) for src, rel in original_files]
    directories = [(src, destination_path(rel)) for src, rel in original_dirs]
    if len({rel for _, rel in files}) != len(files):
        raise ValueError('Multiple backup files map to the same destination')
    # Check every target before writing, including symlinks in parent paths.
    for _, rel in files:
        dst = new / rel
        if os.path.lexists(dst):
            raise ValueError('Restore would overwrite an existing path: ' + str(dst))
        for parent in rel.parents:
            if parent == Path('.'):
                continue
            existing = new / parent
            if existing.is_symlink() or (existing.exists() and not existing.is_dir()):
                raise ValueError('Unsafe restore parent: ' + str(existing))
    for _, rel in directories:
        dst = new / rel
        if dst.is_symlink() or (dst.exists() and not dst.is_dir()):
            raise ValueError('Unsafe restore directory: ' + str(dst))
    created = []
    for src, rel in directories:
        dst = new / rel
        if not dst.exists():
            dst.mkdir(parents=True)
            created.append((src, dst))
    for src, rel in files:
        dst = new / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        if src.is_symlink():
            dst.symlink_to(os.readlink(src))
        else:
            shutil.copy2(src, dst)
    for src, dst in reversed(created):
        shutil.copystat(src, dst, follow_symlinks=False)
    # Git can leave empty directories from the old checkout. Remove only empty
    # directories; any remaining files or symlinks are left for manual review.
    def cleanup_error(error):
        raise error
    for old in (root / 'arquitectura', new / 'consultas', new / 'montaje', new / 'gvisor' / 'bundle-agente'):
        if old.is_dir() and not old.is_symlink():
            for directory, _, _ in os.walk(old, topdown=False, followlinks=False, onerror=cleanup_error):
                try:
                    os.rmdir(directory)
                except OSError:
                    pass
            if old.exists():
                print('Old directory still contains files; inspect it manually:', old, file=sys.stderr)
    print('Restored', len(files), 'untracked or ignored files. Keep the backup until verified.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('backup', 'prepare', 'restore'))
    parser.add_argument('backup_directory')
    args = parser.parse_args()
    try:
        root = repository()
        path = outside_backup(root, args.backup_directory)
        {'backup': backup, 'prepare': prepare, 'restore': restore}[args.action](root, path)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print('Upgrade error:', error, file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
