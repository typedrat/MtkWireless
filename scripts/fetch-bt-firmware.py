#!/usr/bin/env -S python3 -I
"""Download and extract the MT7927 (MT6639) Bluetooth firmware.

    fetch-bt-firmware.py [--zip PATH] [--out DIR] [--keep-zip]

The image is not in linux-firmware and has no redistribution licence, so it
is fetched from ASUS's Windows driver package instead of being committed.
The package holds it inside `mtkwlan.dat`, a MediaTek firmware container:

    header   16 bytes   "MTK-", u16 entry count, u16 version,
                        u32 container size, u32 reserved
    entry    76 bytes   name[48] (NUL-padded), build time[16] (ASCII),
                        u32 offset, u32 size, u32 reserved
    payload             at offset, size bytes, after the entry table

All integers are little-endian. Both the package and the extracted image are
pinned by sha256; the parser still treats the container as hostile input.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import struct
import sys
import tempfile
import urllib.request
import zipfile
from dataclasses import dataclass
from pathlib import Path

DRIVER_URL = ('https://dlcdnets.asus.com/pub/ASUS/mb/08WIRELESS/'
              'DRV_WiFi_MTK_MT7925_MT7927_TP_W11_64_V5603998_20250709R.zip')
DRIVER_SHA256 = 'b377fffa28208bb1671a0eb219c84c62fba4cd6f92161b74e4b0909476307cc8'
CONTAINER = 'mtkwlan.dat'
FIRMWARE = 'BT_RAM_CODE_MT6639_2_1_hdr.bin'
FIRMWARE_SIZE = 688341
FIRMWARE_SHA256 = '669c5c99a0c59c85c1285d3d1b8b31915c2d31341a2244f4eddcbfd60ffbbc76'

# The pinned package is ~24 MB with a ~20 MB container; the caps only stop a
# hostile server or archive from filling the disk before a hash check fails.
MAX_DOWNLOAD = 64 << 20
MAX_CONTAINER = 64 << 20

MAGIC = b'MTK-'
HEADER = struct.Struct('<4sHHII')
ENTRY = struct.Struct('<48s16sIII')
CHUNK = 1 << 16

NOTICE = f"""\
This firmware is MediaTek's. It is taken from ASUS's Windows driver package
  {DRIVER_URL}
and has no redistribution licence: use it only with your own device, and do
not commit or share the extracted file.
"""


class ContainerError(Exception):
    pass


@dataclass(frozen=True)
class Entry:
    name: str
    built: str
    offset: int
    size: int


def check_name(raw: bytes) -> str:
    """Decode an entry name, refusing anything that is not a plain file name."""
    name, nul, padding = raw.partition(b'\0')
    if not nul:
        raise ContainerError('entry name is not NUL-terminated')
    if padding.strip(b'\0'):
        raise ContainerError(f'entry name {name!r} has data after its NUL')
    if not name:
        raise ContainerError('empty entry name')
    if any(c < 0x21 or c > 0x7e for c in name):
        raise ContainerError(f'entry name {name!r} is not printable ASCII')
    text = name.decode('ascii')
    if '/' in text or '\\' in text or text == '.' or '..' in text:
        raise ContainerError(f'entry name {text!r} is not a plain file name')
    return text


def read_index(f, size: int) -> list[Entry]:
    """Parse and validate the entry table of a container of `size` bytes."""
    if size < HEADER.size:
        raise ContainerError(f'container is {size} bytes, shorter than its header')
    f.seek(0)
    magic, count, _version, total, _reserved = HEADER.unpack(f.read(HEADER.size))
    if magic != MAGIC:
        raise ContainerError(f'bad magic {magic!r}')
    if total != size:
        raise ContainerError(f'header says {total} bytes, file has {size}')
    if count == 0:
        raise ContainerError('container has no entries')
    table_end = HEADER.size + count * ENTRY.size
    if table_end > size:
        raise ContainerError(f'{count} entries run past the end of the container')

    table = f.read(count * ENTRY.size)
    if len(table) != count * ENTRY.size:
        raise ContainerError('short read of the entry table')
    entries = []
    for i in range(count):
        raw_name, raw_built, offset, length, _ = ENTRY.unpack_from(table, i * ENTRY.size)
        name = check_name(raw_name)
        built = raw_built.rstrip(b'\0').decode('ascii', 'replace')
        if length == 0:
            raise ContainerError(f'{name}: empty payload')
        if offset < table_end or offset > size or length > size - offset:
            raise ContainerError(f'{name}: payload {offset:#x}+{length:#x} is outside '
                                 f'{table_end:#x}..{size:#x}')
        entries.append(Entry(name, built, offset, length))

    names = [e.name for e in entries]
    if len(set(names)) != len(names):
        raise ContainerError('duplicate entry names')
    by_offset = sorted(entries, key=lambda e: e.offset)
    for a, b in zip(by_offset, by_offset[1:]):
        if a.offset + a.size > b.offset:
            raise ContainerError(f'{a.name} overlaps {b.name}')
    return entries


def extract(f, entry: Entry, out_dir: Path, sha256: str) -> Path:
    """Copy one payload to `out_dir/entry.name`, replacing it only if the hash matches."""
    name = check_name(entry.name.encode('ascii') + b'\0')
    out_dir = out_dir.resolve()
    target = out_dir / name
    if target.parent != out_dir:
        raise ContainerError(f'{name} would land outside {out_dir}')

    fd, tmp = tempfile.mkstemp(prefix=f'.{name}.', dir=out_dir)
    try:
        digest = hashlib.sha256()
        with os.fdopen(fd, 'wb') as out:
            f.seek(entry.offset)
            left = entry.size
            while left:
                chunk = f.read(min(left, CHUNK))
                if not chunk:
                    raise ContainerError(f'{name}: container ended early')
                digest.update(chunk)
                out.write(chunk)
                left -= len(chunk)
            out.flush()
            os.fsync(out.fileno())
        if digest.hexdigest() != sha256:
            raise ContainerError(f'{name}: sha256 {digest.hexdigest()}, expected {sha256}')
        os.chmod(tmp, 0o644)
        os.replace(tmp, target)
    except BaseException:
        os.unlink(tmp)
        raise
    return target


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(CHUNK), b''):
            digest.update(chunk)
    return digest.hexdigest()


def download(url: str, dest: Path) -> None:
    # A plain browser token: the CDN serves it, and it carries nothing about
    # the machine or its user.
    request = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0'})
    with urllib.request.urlopen(request, timeout=60) as response, open(dest, 'wb') as out:
        done = 0
        for chunk in iter(lambda: response.read(CHUNK), b''):
            done += len(chunk)
            if done > MAX_DOWNLOAD:
                raise ContainerError(f'download exceeds {MAX_DOWNLOAD} bytes')
            out.write(chunk)
    print(f'downloaded {done} bytes')


def unpack_container(zip_path: Path, dest: Path) -> int:
    """Stream the container out of the zip; returns its size."""
    with zipfile.ZipFile(zip_path) as archive:
        try:
            info = archive.getinfo(CONTAINER)
        except KeyError:
            raise ContainerError(f'{CONTAINER} not in {zip_path}') from None
        if info.file_size > MAX_CONTAINER:
            raise ContainerError(f'{CONTAINER} is {info.file_size} bytes')
        with archive.open(info) as src, open(dest, 'wb') as out:
            # ZipExtFile checks the member's CRC once it reaches the end.
            shutil.copyfileobj(src, out, CHUNK)
    size = dest.stat().st_size
    if size != info.file_size:
        raise ContainerError(f'{CONTAINER}: unpacked {size} of {info.file_size} bytes')
    return size


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--zip', type=Path, help='use an already-downloaded driver zip')
    parser.add_argument('--out', type=Path, default=root / 'firmware/bt',
                        help='output directory (default: firmware/bt)')
    parser.add_argument('--keep-zip', action='store_true',
                        help='keep the downloaded zip and print where it is')
    args = parser.parse_args()

    print(NOTICE)
    args.out.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix='mtk-bt-firmware.'))
    keep = False
    try:
        zip_path = args.zip
        if zip_path is None:
            zip_path = work / DRIVER_URL.rsplit('/', 1)[1]
            print(f'downloading {DRIVER_URL}')
            download(DRIVER_URL, zip_path)
            keep = args.keep_zip
        actual = file_sha256(zip_path)
        if actual != DRIVER_SHA256:
            raise ContainerError(f'{zip_path}: sha256 {actual}, expected {DRIVER_SHA256}')

        container = work / CONTAINER
        size = unpack_container(zip_path, container)
        with open(container, 'rb') as f:
            entries = read_index(f, size)
            entry = next((e for e in entries if e.name == FIRMWARE), None)
            if entry is None:
                raise ContainerError(f'{FIRMWARE} not in {CONTAINER}')
            if entry.size != FIRMWARE_SIZE:
                raise ContainerError(f'{FIRMWARE} is {entry.size} bytes, expected {FIRMWARE_SIZE}')
            target = extract(f, entry, args.out, FIRMWARE_SHA256)
        print(f'wrote {target} ({entry.size} bytes, built {entry.built})')
        if keep:
            print(f'kept {zip_path}; reuse it with --zip')
        return 0
    except (ContainerError, OSError, zipfile.BadZipFile) as e:
        print(f'error: {e}', file=sys.stderr)
        return 1
    finally:
        if keep:
            (work / CONTAINER).unlink(missing_ok=True)
        else:
            shutil.rmtree(work, ignore_errors=True)


if __name__ == '__main__':
    sys.exit(main())
