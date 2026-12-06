"""Read-only bundled project materialized into a persistent, verified user cache."""

import hashlib
import json
import os
import secrets
import shutil
import sys
import tarfile
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path, PurePosixPath

RESOURCE = Path(getattr(sys, '_MEIPASS', Path(__file__).resolve().parent))
CACHE = Path.home() / '.radar-projects'


def sha(path):
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1048576), b''):
            digest.update(chunk)
    return digest.hexdigest()


def metadata(directory=None):
    directory = Path(directory) if directory is not None else RESOURCE / 'project-bundle'
    value = json.loads((directory / 'manifest.json').read_text(encoding='utf-8'))
    expected = hashlib.sha256(
        json.dumps(value['files'], sort_keys=True, separators=(',', ':')).encode()
    ).hexdigest()
    if value['project'] != expected or value['file_count'] != len(value['files']):
        raise ValueError('内置项目清单校验失败')
    for name in value['files']:
        path = PurePosixPath(name)
        if path.is_absolute() or '..' in path.parts or '\\' in name or ':' in name or str(path) != name:
            raise ValueError('内置项目包含无效路径')
    if Path(value['archive']['name']).name != value['archive']['name']:
        raise ValueError('内置项目压缩包名称无效')
    return directory, value


@contextmanager
def cache_lock(directory, log):
    directory.mkdir(parents=True, exist_ok=True)
    with (directory / 'prepare.lock').open('a+b') as stream:
        if stream.tell() == 0:
            stream.write(b'0')
            stream.flush()
        started = 0
        while True:
            try:
                stream.seek(0)
                if os.name == 'nt':
                    import msvcrt
                    msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError:
                if time.monotonic() - started > 5:
                    log('正在等待另一个工具完成内置项目准备 …')
                    started = time.monotonic()
                time.sleep(0.2)
        try:
            yield
        finally:
            stream.seek(0)
            if os.name == 'nt':
                msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(stream, fcntl.LOCK_UN)


def atomic_json(path, value):
    temp = path.with_name(path.name + '.' + secrets.token_hex(4) + '.tmp')
    try:
        temp.write_text(json.dumps(value, separators=(',', ':')), encoding='utf-8')
        temp.replace(path)
    finally:
        temp.unlink(missing_ok=True)


def remove_owned(path, parent):
    resolved = path.resolve()
    base = parent.resolve()
    if resolved == base or not resolved.is_relative_to(base):
        raise RuntimeError('项目缓存清理路径越界')
    shutil.rmtree(resolved)


def cache_valid(root, value, log):
    marker = root / '.project-complete.json'
    try:
        saved = json.loads(marker.read_text(encoding='utf-8'))
        if (
            not isinstance(saved, dict)
            or saved.get('project') != value['project']
            or not isinstance(saved.get('files'), dict)
        ):
            return False
        stamps = saved['files']
        updated = False
        for i, (name, entry) in enumerate(value['files'].items(), 1):
            path = root / name
            if path.is_symlink() or not path.is_file():
                return False
            stat = path.stat()
            stamp = [stat.st_size, stat.st_mtime_ns]
            if stat.st_size != entry['size']:
                return False
            if stamps.get(name) != stamp:
                if sha(path) != entry['sha256']:
                    return False
                stamps[name] = stamp
                updated = True
            if i % 5000 == 0:
                log(f'核对内置项目缓存：{i}/{value["file_count"]}')
        if updated:
            atomic_json(marker, saved)
        return True
    except (OSError, ValueError, KeyError):
        return False


def ensure_project(log=lambda _: None, directory=None, cache=None):
    directory, value = metadata(directory)
    cache = Path(cache) if cache is not None else CACHE
    target = cache / value['project'][:24]
    with cache_lock(cache, log):
        if cache_valid(target, value, log):
            log('内置 RadarServer 项目已就绪，复用本地缓存')
            return target
        archive = directory / value['archive']['name']
        log('首次准备或修复内置项目，正在校验完整压缩包 …')
        if (
            not archive.is_file()
            or archive.stat().st_size != value['archive']['size']
            or sha(archive) != value['archive']['sha256']
        ):
            raise RuntimeError('内置 RadarServer 项目压缩包损坏')
        if shutil.disk_usage(cache).free < value['unpacked_size'] + 67108864:
            raise RuntimeError(
                '项目缓存所在磁盘空间不足，需要约 %.1f GB 可用空间'
                % (value['unpacked_size'] / 1073741824 + 0.1)
            )
        temp = Path(tempfile.mkdtemp(prefix='extract-', dir=cache))
        try:
            seen = set()
            stamps = {}
            with tarfile.open(archive, mode='r|gz') as package:
                for member in package:
                    if not member.isfile() or member.name not in value['files'] or member.name in seen:
                        raise RuntimeError('内置项目压缩包包含无效文件')
                    entry = value['files'][member.name]
                    if member.size != entry['size']:
                        raise RuntimeError('内置项目文件长度校验失败')
                    path = temp / member.name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    digest = hashlib.sha256()
                    with package.extractfile(member) as source, path.open('wb') as output:
                        while True:
                            data = source.read(1048576)
                            if not data:
                                break
                            output.write(data)
                            digest.update(data)
                    if digest.hexdigest() != entry['sha256']:
                        raise RuntimeError('内置项目文件 SHA256 校验失败：' + member.name)
                    seen.add(member.name)
                    stat = path.stat()
                    stamps[member.name] = [stat.st_size, stat.st_mtime_ns]
                    if len(seen) % 2000 == 0:
                        log(f'准备内置项目：{len(seen)}/{value["file_count"]}')
            if len(seen) != value['file_count']:
                raise RuntimeError('内置项目文件不完整')
            atomic_json(temp / '.project-complete.json', {'project': value['project'], 'files': stamps})
            if target.exists():
                quarantine = cache / ('old-' + value['project'][:24] + '-' + secrets.token_hex(4))
                if not (
                    target.resolve().is_relative_to(cache.resolve())
                    and quarantine.resolve().is_relative_to(cache.resolve())
                ):
                    raise RuntimeError('项目缓存路径越界')
                target.rename(quarantine)
                try:
                    remove_owned(quarantine, cache)
                except OSError:
                    log('旧缓存暂时被占用，已保留：' + str(quarantine))
            temp.rename(target)
            log('完整 RadarServer 项目已准备：%s 个文件' % len(seen))
            return target
        finally:
            if temp.exists():
                remove_owned(temp, cache)
