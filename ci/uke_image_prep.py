#!/usr/bin/env python3
"""Prepare uke macOS build inputs on a Linux CI host.

Modes:
  prep     decrypt the AEA disk images in out/ipsw/<build> and build the three
           root policy hash tables into <tree>/scripts/policies/<build>/<name>/hashes.bin
  request  write the build-boot-runtime.py request used to make the owner trust bundle
"""
import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

WINDOWS = {
    'OS': ('141-22233-021.dmg', 'os_volume_uuid', 'os_image_sha256'),
    'SystemOS': ('141-22145-021.dmg', 'systemos_volume_uuid', 'systemos_image_sha256'),
    'App': ('141-22106-021.dmg', 'app_volume_uuid', 'app_image_sha256'),
}
TRUST = [
    '141-22233-021.dmg.aea.trustcache',
    '141-22145-021.dmg.aea.trustcache',
    '141-22106-021.dmg.trustcache',
]


def decrypt_aeas(ipsw_dir):
    images = sorted(ipsw_dir.glob('*.aea'))
    if not images:
        raise SystemExit(f'no .aea member found in {ipsw_dir}; fetch OS and Cryptex1,SystemOS first')
    for aea in sorted(ipsw_dir.glob('*.aea')):
        plain = aea.with_suffix('')
        if not plain.exists():
            print('decrypt', aea.name, flush=True)
            result = subprocess.run(['ipsw', 'fw', 'aea', str(aea), '-o', str(ipsw_dir)])
            if not plain.exists():
                keys = subprocess.run(['ipsw', 'fw', 'aea', '-k', str(aea)], capture_output=True, text=True)
                match = re.search(r'base64:[A-Za-z0-9+/=]+', keys.stdout)
                if not match:
                    raise SystemExit(f'cannot read key for {aea}: rc={result.returncode} {keys.stderr[-400:]}')
                subprocess.run(['ipsw', 'fw', 'aea', '-b', match.group(0), str(aea), '-o', str(ipsw_dir)],
                               check=True)
        if not plain.exists():
            raise SystemExit(f'decrypted file missing for {aea}')
        record_path = ipsw_dir / (aea.name + '.json')
        record = json.loads(record_path.read_text()) if record_path.is_file() else {}
        digest = hashlib.sha256()
        with plain.open('rb') as handle:
            for chunk in iter(lambda: handle.read(16 << 20), b''):
                digest.update(chunk)
        (plain.with_suffix(plain.suffix + '.json')).write_text(json.dumps({
            'member': record.get('member'),
            'aea_sha256': record.get('sha256'),
            'size': plain.stat().st_size,
            'sha256': digest.hexdigest(),
        }, indent=2) + '\n')
        print('plain', plain.name, plain.stat().st_size, digest.hexdigest(), flush=True)
        aea.unlink()


def root_hashes(core, device, ipsw_dir, tree):
    import tomllib
    sys.path.insert(0, str(core / 'scripts'))
    from unixnu.udif import Image

    board = tomllib.loads((device / 'board.toml').read_text())
    for name, (dmg, uuid_key, sha_key) in WINDOWS.items():
        image = Image(ipsw_dir / dmg)
        expected = board['root'][sha_key]
        header = (device / 'scripts/policies/26C5035r' / name / 'manifest.header.bin').read_bytes()
        expected_table = header[88:120].hex()
        out = tree / 'scripts/policies/26C5035r' / name / 'hashes.bin'
        out.parent.mkdir(parents=True, exist_ok=True)
        image_hash = hashlib.sha256()
        table_hash = hashlib.sha256()
        blocks = 0
        pending = bytearray()
        with out.open('wb') as table:
            for chunk in image.blocks():
                pending += chunk
                while len(pending) >= 4096:
                    block = bytes(pending[:4096])
                    del pending[:4096]
                    image_hash.update(block)
                    digest = hashlib.sha256(block).digest()
                    table_hash.update(digest)
                    table.write(digest)
                    blocks += 1
        if pending:
            raise SystemExit(f'{name}: raw image size {image.size} is not a multiple of 4096')
        print(name, image.size, blocks, image_hash.hexdigest(), table_hash.hexdigest(), flush=True)
        if image_hash.hexdigest() != expected:
            raise SystemExit(f'{name}: image sha differs: {image_hash.hexdigest()} expected {expected}')
        if table_hash.hexdigest() != expected_table:
            raise SystemExit(f'{name}: hash table differs from the signed header: '
                             f'{table_hash.hexdigest()} vs {expected_table}')
        print(f'{name}: {out} {out.stat().st_size} bytes OK', flush=True)


def runtime_request(core, device, ipsw_dir, work):
    work.mkdir(parents=True, exist_ok=True)
    request = {
        'output': str(work),
        'data_ramdisk': str(device / 'seed/data.dbr'),
        'init_data': False,
        'gpu_addon_enabled': False,
        'gpu_addon': None,
        'trust_cache': None,
        'trust_modules': [str(ipsw_dir / name) for name in TRUST],
        'os_image': str(ipsw_dir / WINDOWS['OS'][0]),
        'target': 'macos27',
        'build': '26C5035r',
        'device': str(device),
        'tree': str(work.parent / 'tree'),
        'boot_shims': False,
    }
    (work / 'request.json').write_text(json.dumps(request, indent=2) + '\n')
    print('wrote', work / 'request.json', flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--mode', choices=['prep', 'request'], required=True)
    parser.add_argument('--core', type=Path, required=True)
    parser.add_argument('--device', type=Path, required=True)
    parser.add_argument('--ipsw-dir', type=Path, required=True)
    parser.add_argument('--tree', type=Path, required=True)
    args = parser.parse_args()
    if args.mode == 'prep':
        decrypt_aeas(args.ipsw_dir)
        root_hashes(args.core, args.device, args.ipsw_dir, args.tree)
    else:
        runtime_request(args.core, args.device, args.ipsw_dir, args.tree.parent / 'runtime')


if __name__ == '__main__':
    main()
