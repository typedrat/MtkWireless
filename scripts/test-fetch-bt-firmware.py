#!/usr/bin/env -S python3 -I
"""Check the mtkwlan.dat parser of fetch-bt-firmware.py on synthetic containers."""
import hashlib
import importlib.util
import io
import struct
import sys
import tempfile
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    'fetch_bt_firmware', Path(__file__).resolve().parent / 'fetch-bt-firmware.py')
fetch = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = fetch
spec.loader.exec_module(fetch)


def container(entries, total=None, magic=b'MTK-', count=None, trailer=b'BIGM'):
    """Build a container from (name, payload) pairs, or (name, payload, offset, size)
    to override the table fields."""
    table_end = 16 + len(entries) * 76
    table, body, layout = b'', b'', []
    for item in entries:
        name, payload = item[0], item[1]
        offset = table_end + len(body)
        body += payload
        layout.append((name, offset, len(payload)) if len(item) == 2 else (name, item[2], item[3]))
    for name, offset, size in layout:
        table += struct.pack('<48s16sIII', name, b'20250606201235', offset, size, 0)
    data_len = table_end + len(body) + len(trailer)
    header = struct.pack('<4sHHII', magic, len(entries) if count is None else count, 1,
                         data_len if total is None else total, 0)
    return header + table + body + trailer


def index(data):
    return fetch.read_index(io.BytesIO(data), len(data))


class Parser(unittest.TestCase):
    def test_valid(self):
        data = container([(b'a.bin', b'AAAA'), (b'BT_RAM_CODE_MT6639_2_1_hdr.bin', b'firmware')])
        entries = index(data)
        self.assertEqual([e.name for e in entries], ['a.bin', 'BT_RAM_CODE_MT6639_2_1_hdr.bin'])
        bt = entries[1]
        self.assertEqual((bt.size, bt.built), (8, '20250606201235'))
        self.assertEqual(data[bt.offset:bt.offset + bt.size], b'firmware')

    def test_bad_header(self):
        for data in (b'', b'MTK-\x01\x00', container([(b'a', b'x')], magic=b'MTK+'),
                     container([(b'a', b'x')], total=1 << 20), container([], count=0)):
            with self.assertRaises(fetch.ContainerError):
                index(data)

    def test_truncated(self):
        data = container([(b'a', b'xxxx'), (b'b', b'yyyy')], trailer=b'')
        for cut in (10, 16, 16 + 76, 16 + 2 * 76 + 2, len(data) - 1):
            short = data[:cut]
            # Keep the size field consistent so the entry checks are what fails.
            if len(short) >= 16:
                short = short[:12] + struct.pack('<I', len(short)) + short[16:]
            with self.assertRaises(fetch.ContainerError, msg=f'cut at {cut}'):
                index(short)

    def test_count_past_end(self):
        with self.assertRaises(fetch.ContainerError):
            index(container([(b'a', b'x')], count=1000))

    def test_payload_bounds(self):
        end = 16 + 2 * 76
        for offset, size in ((end, 0x10000), (0xfffffff0, 0x20), (end, 0xffffffff),
                             (0, 4), (end - 4, 4), (end, 0)):
            data = container([(b'a', b'xxxx'), (b'b', b'yyyy', offset, size)])
            with self.assertRaises(fetch.ContainerError, msg=f'{offset:#x}+{size:#x}'):
                index(data)

    def test_overlap(self):
        end = 16 + 2 * 76
        for offset, size in ((end, 4), (end + 2, 4), (end + 3, 1)):
            data = container([(b'a', b'xxxx'), (b'b', b'yyyy', offset, size)])
            with self.assertRaises(fetch.ContainerError, msg=f'{offset:#x}+{size:#x}'):
                index(data)
        # Adjacent payloads share no byte.
        index(container([(b'a', b'xxxx'), (b'b', b'yyyy', end + 4, 4)]))

    def test_duplicate_names(self):
        with self.assertRaises(fetch.ContainerError):
            index(container([(b'a', b'x'), (b'a', b'y')]))

    def test_hostile_names(self):
        for name in (b'../evil', b'..', b'.', b'a/b', b'/etc/passwd', b'a\\b', b'',
                     b'a\0b', b'a b', b'caf\xc3\xa9', b'\x1b[2J', b'x' * 48):
            with self.assertRaises(fetch.ContainerError, msg=repr(name)):
                index(container([(name, b'x')]))


class Extract(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.out = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_writes_on_match(self):
        payload = bytes(range(256)) * 300
        data = container([(b'pad', b'p' * 7), (b'fw.bin', payload)])
        entry = index(data)[1]
        path = fetch.extract(io.BytesIO(data), entry, self.out, hashlib.sha256(payload).hexdigest())
        self.assertEqual(path, self.out.resolve() / 'fw.bin')
        self.assertEqual(path.read_bytes(), payload)
        self.assertEqual(sorted(p.name for p in self.out.iterdir()), ['fw.bin'])

    def test_mismatch_keeps_old_file(self):
        data = container([(b'fw.bin', b'new')])
        (self.out / 'fw.bin').write_bytes(b'old')
        with self.assertRaises(fetch.ContainerError):
            fetch.extract(io.BytesIO(data), index(data)[0], self.out, '0' * 64)
        self.assertEqual([p.name for p in self.out.iterdir()], ['fw.bin'])
        self.assertEqual((self.out / 'fw.bin').read_bytes(), b'old')

    def test_refuses_unchecked_entry(self):
        for name in ('../fw.bin', 'a/fw.bin', '..'):
            with self.assertRaises(fetch.ContainerError, msg=name):
                fetch.extract(io.BytesIO(b''), fetch.Entry(name, '', 0, 1), self.out, '0' * 64)
        self.assertEqual(list(self.out.iterdir()), [])


if __name__ == '__main__':
    unittest.main(verbosity=2)
