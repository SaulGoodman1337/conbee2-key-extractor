"""Offline tests for pack_firmware.py with a made-up key and image."""
import contextlib
import io
import os
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import extract_key as ek
import pack_firmware as pf

KEY = bytes(range(16))


def image(size=1003, stack=0x20008000, reset=0x5101):
    return struct.pack("<2I", stack, reset) + bytes(i * 7 & 0xFF for i in range(size - 8))


class PackTest(unittest.TestCase):
    def test_round_trip(self):
        plain = image()
        gcf = pf.pack(KEY, plain)
        crc, body = ek.parse_gcf(gcf)
        self.assertEqual(ek.decrypt_body(KEY, body), plain)
        self.assertEqual(crc, ek.crc8(plain))

    def test_rejects_unusable_images(self):
        for bad in (b"", b"\x7fELF" + bytes(100), image(stack=0), image(reset=0x101), image(reset=0x5100),
                    image(size=pf.APP_END - ek.APP_BASE + 1)):
            with self.assertRaises(ek.ExtractError):
                pf.pack(KEY, bad)
        with self.assertRaises(ek.ExtractError):
            pf.pack(KEY[:-1], image())

    def test_command_line_never_overwrites(self):
        with tempfile.TemporaryDirectory() as tmp:
            names = [os.path.join(tmp, n) for n in ("app.bin", "app.GCF", "key")]
            for name, data in ((names[0], image()), (names[2], KEY)):
                with open(name, "wb") as f:
                    f.write(data)
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                self.assertEqual(pf.main([names[0], names[1], "--key", names[2]]), 0)
                self.assertEqual(pf.main([names[0], names[1], "--key", names[2]]), 1)


if __name__ == "__main__":
    unittest.main()
