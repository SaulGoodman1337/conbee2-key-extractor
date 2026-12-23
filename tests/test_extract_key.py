"""Offline tests. They use made-up firmware and a made-up key, never real data."""
import contextlib
import io
import os
import pty
import random
import stat
import struct
import sys
import tempfile
import threading
import tty
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import extract_key as ek

KEY = bytes(range(0x10, 0x20))
KEY_OFFSET = 0x1234


def fake_firmware():
    rng = random.Random(1)
    plain = bytearray(rng.randbytes(0x9000 + 3))
    plain[ek.ZERO_BLOCK:ek.ZERO_BLOCK + 64] = bytes(64)
    end = len(plain) - len(plain) % 8
    body = b"".join(ek.xtea_encrypt_block(KEY, bytes(plain[i:i + 8])) for i in range(0, end, 8)) + plain[end:]
    return bytes(plain), ek.GCF_HEADER.pack(ek.GCF_MAGIC, 1, ek.APP_BASE, len(body), ek.crc8(plain)) + body


def fake_bootloader():
    data = bytearray(random.Random(2).randbytes(ek.BOOTLOADER_SIZE))
    data[KEY_OFFSET:KEY_OFFSET + 16] = KEY
    return bytes(data)


PLAIN, GCF = fake_firmware()
BOOTLOADER = fake_bootloader()


class FakeStick:
    """Answers version and read commands on a pseudo terminal."""

    def __init__(self, locked=False):
        self.locked = locked
        self.master, self.slave = pty.openpty()
        tty.setraw(self.slave)
        self.path = os.ttyname(self.slave)
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        buffer = b""
        while True:
            try:
                buffer += os.read(self.master, 512)
            except OSError:
                return
            while b"\xc0" in buffer:
                raw, buffer = buffer.split(b"\xc0", 1)
                frame = ek.decode_frame(raw)
                if frame:
                    noise = ek.encode_frame(bytes([0x07, 0, 0, 1, 2]))
                    os.write(self.master, noise + ek.encode_frame(self.answer(frame)))

    def answer(self, frame):
        head = frame[:2]
        if frame[0] == ek.CMD_VERSION:
            return head + struct.pack("<BHI", 0, 9, ek.FW_VERSION)
        if self.locked:
            return head + bytes([ek.STATUS_LOCKED, 0, 0])
        address, size = struct.unpack("<IB", frame[8:13])
        return head + struct.pack("<BHHBIB", 0, 13 + size, 6 + size, 2, address, size) + BOOTLOADER[address:address + size]


class CryptoTest(unittest.TestCase):
    def test_published_xtea_vector(self):
        key = bytes(range(16))
        plain, cipher = b"ABCDEFGH", bytes.fromhex("497df3d072612cb5")
        self.assertEqual(ek.xtea_encrypt_block(key, plain), cipher)
        self.assertEqual(ek.xtea_decrypt_block(key, cipher), plain)

    def test_partial_block_stays_plain(self):
        self.assertEqual(ek.decrypt_body(KEY, ek.parse_gcf(GCF)[1]), PLAIN)


class ContainerTest(unittest.TestCase):
    def test_patch_changes_only_the_block_and_the_checksum(self):
        patched = ek.patch_gcf(GCF)
        start = ek.GCF_HEADER.size + ek.PATCH_BLOCK
        changed = {i for i in range(len(GCF)) if GCF[i] != patched[i]}
        self.assertEqual(len(patched), len(GCF))
        self.assertLessEqual(changed, {13} | set(range(start, start + 8)))
        plain = ek.decrypt_body(KEY, ek.parse_gcf(patched)[1])
        self.assertEqual(plain[ek.PATCH_BLOCK:ek.PATCH_BLOCK + 8], bytes(8))

    def test_rejects_other_files(self):
        with self.assertRaises(ek.ExtractError):
            ek.check_firmware(GCF)
        for bad in (b"", b"x" * 100, GCF[:-1]):
            with self.assertRaises(ek.ExtractError):
                ek.parse_gcf(bad)


class KeyTest(unittest.TestCase):
    def test_finds_key(self):
        self.assertEqual(ek.find_key(BOOTLOADER, GCF), (KEY, KEY_OFFSET))

    def test_reports_missing_key(self):
        with self.assertRaises(ek.ExtractError):
            ek.find_key(bytes(256), GCF)


class SerialTest(unittest.TestCase):
    def test_frame_escaping(self):
        data = bytes([0xC0, 0xDB, 0xDC, 0xDD, 0xDB, 0xDC, 0])
        frame = ek.encode_frame(data)
        self.assertNotIn(0xC0, frame[1:-1])
        self.assertEqual(ek.decode_frame(frame[1:-1]), data)
        self.assertIsNone(ek.decode_frame(b"\x01\x02\x03\x04"))

    def test_reads_bootloader(self):
        stick = FakeStick()
        self.assertEqual(ek.query_version(stick.path), ek.FW_VERSION)
        self.assertEqual(ek.read_bootloader(stick.path), BOOTLOADER)

    def test_locked_bootloader(self):
        with self.assertRaisesRegex(ek.ExtractError, "refuses"):
            ek.read_bootloader(FakeStick(locked=True).path)


class FlowTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name
        self.log = os.path.join(self.dir, "log")
        self.firmware = self.file("fw.GCF", GCF)
        self.output = os.path.join(self.dir, "key")
        self.flasher = self.file("flasher", (
            "#!%s\nimport os, select, sys\n"
            "if select.select([0], [], [], 0.2)[0]:\n    sys.exit('stdin was closed')  # like the real GCFFlasher\n"
            "open(%r, 'a').write(os.path.basename(sys.argv[-1]) + '\\n')\n"
            "print('firmware successful written')\n" % (sys.executable, self.log)).encode())
        os.chmod(self.flasher, stat.S_IRWXU)
        for name, value in (("check_firmware", lambda data: data), ("PATCHED_CRC8", 0)):
            patcher = mock.patch.object(ek, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def file(self, name, data):
        path = os.path.join(self.dir, name)
        with open(path, "wb") as f:
            f.write(data)
        return path

    def run_main(self, stick, *extra):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = ek.main(["--device", stick.path, "--firmware", self.firmware, "--gcfflasher", self.flasher,
                            "--output", self.output, *extra])
        return code, out.getvalue()

    def flashed(self):
        if not os.path.exists(self.log):
            return []
        with open(self.log) as f:
            return f.read().split()

    def test_success(self):
        code, out = self.run_main(FakeStick(), "--yes")
        self.assertEqual(code, 0, out)
        with open(self.output, "rb") as f:
            self.assertEqual(f.read(), KEY)
        self.assertEqual(stat.S_IMODE(os.stat(self.output).st_mode), 0o600)
        self.assertEqual(self.flashed(), ["patched.GCF", "official.GCF"])
        self.assertNotIn(KEY.hex(), out)

    def test_restores_after_failure(self):
        code, out = self.run_main(FakeStick(locked=True), "--yes")
        self.assertEqual(code, 1, out)
        self.assertEqual(self.flashed(), ["patched.GCF", "official.GCF"])
        self.assertFalse(os.path.exists(self.output))

    def test_custom_restore_firmware(self):
        own = self.file("own.GCF", GCF)
        self.assertEqual(self.run_main(FakeStick(), "--yes", "--restore", own)[0], 0)
        self.assertEqual(self.flashed(), ["patched.GCF", "own.GCF"])

    def test_nothing_happens_without_consent(self):
        with mock.patch("builtins.input", return_value="no"):
            self.assertEqual(self.run_main(FakeStick())[0], 1)
        self.assertEqual(self.flashed(), [])

    def test_never_overwrites_a_key(self):
        self.file("key", b"old")
        self.assertEqual(self.run_main(FakeStick(), "--yes")[0], 1)
        self.assertEqual(self.flashed(), [])


if __name__ == "__main__":
    unittest.main()
