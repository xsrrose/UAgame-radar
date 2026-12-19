"""Exercise installer coexistence in disposable Linux BusyBox chroots."""
import argparse
import hashlib
import io
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile


def put(root, name, data, executable=False):
    path = root / name.lstrip('/')
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data.encode() if isinstance(data, str) else data)
    path.chmod(0o755 if executable else 0o644)


def prepare(root, assets):
    busybox = shutil.which('busybox')
    assert busybox, 'busybox required'
    put(root, '/bin/busybox', Path(busybox).read_bytes(), True)
    deps = subprocess.run(['ldd', busybox], capture_output=True, text=True)
    for word in deps.stdout.split():
        if word.startswith('/') and Path(word).is_file():
            put(root, word, Path(word).read_bytes(), True)
    for name in 'sh id tar sha256sum awk tr mktemp rm rmdir mkdir cp mv chmod grep head date dirname touch cat uname'.split():
        (root / 'bin' / name).symlink_to('/bin/busybox')
    for name in ['tmp', 'etc/config', 'usr/share/luci/menu.d', 'usr/lib/lua/luci/view']:
        (root / name).mkdir(parents=True, exist_ok=True)
    put(root, '/dev/null', b'')
    put(root, '/dev/urandom', os.urandom(1024))
    put(root, '/etc/openwrt_release', 'DISTRIB_ARCH=arm_cortex-a5_neon-vfpv4\n')
    put(root, '/sbin/procd', '#!/bin/sh\nexit 0\n', True)
    put(root, '/etc/rc.common', '#!/bin/sh\nprintf "%s %s\\n" "$1" "$2" >> /service-actions\n')
    put(root, '/etc/config/network', 'lan.ipaddr=192.168.10.188\n')
    put(root, '/proc/net/tcp', '0: 00000000:4648 00000000:0000 0A\n')
    put(root, '/proc/net/tcp6', b'')
    put(root, '/bin/uci', UCI, True)
    put(root, '/bin/curl', CURL, True)
    package = io.BytesIO()
    with tarfile.open(fileobj=package, mode='w:gz') as archive:
        files = {'collector': b'#!/bin/sh\nexit 0\n'}
        for name in ['arena-radar-router.init', 'arena-radar-router.htm', 'arena-radar-router-menu.json']:
            files[name] = (assets / name).read_bytes()
        for name, data in files.items():
            member = tarfile.TarInfo(name)
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
    data = package.getvalue()
    put(root, '/fixtures/package.tar.gz', data)
    put(root, '/fixtures/checksums.sha256', hashlib.sha256(data).hexdigest() + '  collector-arm_cortex-a5_neon-vfpv4.tar.gz\r\n')
    script = (assets / 'router-install.sh').read_text().replace('@@ORIGIN@@', 'https://aq.xinana.cn').replace('@@TOKEN@@', 'fixture')
    put(root, '/install.sh', script)


def install(root, success=True):
    result = subprocess.run(['chroot', str(root), '/bin/sh', '/install.sh'], text=True, capture_output=True, env={'PATH': '/bin:/sbin'})
    assert (result.returncode == 0) == success, (result.returncode, result.stdout, result.stderr)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--assets', type=Path, default=Path(__file__).resolve().parents[1] / 'deploy')
    parser.add_argument('--legacy-init', type=Path)
    args = parser.parse_args()
    assert os.geteuid() == 0, 'Linux root required; all writes stay in disposable chroots'
    with tempfile.TemporaryDirectory(prefix='arena-install-test-') as temporary:
        base = Path(temporary)
        root = base / 'foreign'
        root.mkdir()
        prepare(root, args.assets)
        foreign = {'/etc/init.d/valorant-capture': '#!/bin/sh /etc/rc.common\n# foreign-project\n', '/etc/config/valorant-capture': 'main=settings\nmain.server=https://other.example\n', '/usr/lib/valorant-capture/collector': 'foreign-binary', '/usr/share/luci/menu.d/zero-radar.json': '{"foreign-project":{}}', '/usr/lib/lua/luci/view/zero_radar/index.htm': 'foreign template'}
        for path, data in foreign.items():
            put(root, path, data, 'init.d' in path)
        install(root)
        (root / 'proc/net/tcp6').unlink()
        (root / 'tmp/luci-modulecache').mkdir()
        install(root)
        for path, data in foreign.items():
            assert (root / path.lstrip('/')).read_text() == data, path
        actions = (root / 'service-actions').read_text()
        assert '/etc/init.d/valorant-capture' not in actions
        assert 'main.ui_port=17993' in (root / 'etc/config/arena-radar-router').read_text()
        assert list((root / 'etc/arena-radar-router-backups').glob('*/usr/lib/valorant-capture/collector'))
        print('PASS foreign files/config/service preserved; CRLF checksums; occupied port fallback; repeat install')
        root = base / 'collision'
        root.mkdir()
        prepare(root, args.assets)
        put(root, '/etc/init.d/arena-radar-router', 'foreign namespaced service', True)
        install(root, success=False)
        assert (root / 'etc/init.d/arena-radar-router').read_text() == 'foreign namespaced service'
        assert not (root / 'service-actions').exists()
        print('PASS unknown ownership refuses overwrite')
        if args.legacy_init:
            root = base / 'legacy'
            root.mkdir()
            prepare(root, args.assets)
            put(root, '/etc/init.d/valorant-capture', args.legacy_init.read_bytes(), True)
            put(root, '/etc/config/valorant-capture', 'main=settings\nmain.server=https://aq.xinana.cn\nmain.device_ip=192.168.10.200\n')
            install(root)
            actions = (root / 'service-actions').read_text()
            assert '/etc/init.d/valorant-capture stop' in actions
            assert '/etc/init.d/valorant-capture disable' in actions
            assert 'main.device_ip=192.168.10.200' in (root / 'etc/config/arena-radar-router').read_text()
            print('PASS verified legacy migration retains device and backs up old files')


UCI = '''#!/bin/sh
[ "$1" != -q ] || shift
action=$1
arg=$2
config=${arg%%.*}
key=${arg#*.}
case "$action" in
 get)
  [ -f "/etc/config/$config" ] || exit 1
  awk -v key="$key" 'index($0,key "=")==1 { print substr($0,length(key)+2); found=1 } END { exit !found }' "/etc/config/$config";;
 set)
  key=${key%%=*}
  value=${arg#*=}
  touch "/etc/config/$config"
  awk -v key="$key" 'index($0,key "=")!=1' "/etc/config/$config" > /tmp/uci-edit
  printf '%s=%s\\n' "$key" "$value" >> /tmp/uci-edit
  mv /tmp/uci-edit "/etc/config/$config";;
 commit) exit 0;;
 *) exit 1;;
esac
'''

CURL = '''#!/bin/sh
dest=''
source=''
while [ $# -gt 0 ]; do
 case "$1" in
  -o) dest=$2; shift;;
  https://*/downloads/checksums.sha256*) source=/fixtures/checksums.sha256;;
  https://*/downloads/collector-*) source=/fixtures/package.tar.gz;;
 esac
 shift
done
[ -n "$source" ] && [ -n "$dest" ] || exit 1
cp "$source" "$dest"
'''


if __name__ == '__main__':
    main()
