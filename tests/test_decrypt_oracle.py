"""Offline test of the oracle against a simulated bootloader."""
import contextlib
import io
import os
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ROOT, os.path.join(ROOT, "research"), os.path.join(ROOT, "tests")]
import decrypt_oracle as do
import extract_key as ek
from test_extract_key import GCF, KEY, PLAIN


class SimulatedStick:
    """Decrypts uploads like the bootloader and serves only the readable area."""
    flash = {}
    uploads = 0

    def __init__(self, *_):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *_):
        pass

    @classmethod
    def run_flasher(cls, _flasher, _device, path, retry_seconds):
        with open(path, "rb") as f:
            data = f.read()
        _, _, target, _, crc = ek.GCF_HEADER.unpack_from(data)
        plain = ek.decrypt_body(KEY, data[ek.GCF_HEADER.size:])
        valid = ek.crc8(plain) == crc
        cls.uploads += 1
        if valid:
            cls.flash.update((target + i, b) for i, b in enumerate(plain))
        text = "#%s CRC 0x%02X " % ("VALID" if valid else "INVALID", ek.crc8(plain))
        half = len(text) // 2
        return "".join("RXRAW:%s\n" % "".join(" %02X" % ord(c) for c in part) for part in (text[:half], text[half:]))

    def read_flash(self, address, size):
        assert address in do.READABLE and address + size <= do.READABLE.stop
        return bytes(self.flash.get(address + i, 0xFF) for i in range(size))


class OracleTest(unittest.TestCase):
    def setUp(self):
        SimulatedStick.flash, SimulatedStick.uploads = {}, 0
        for target, name, value in ((ek, "run_flasher", SimulatedStick.run_flasher), (ek, "Stick", SimulatedStick),
                                    (ek, "wait_for_firmware", lambda _: None)):
            patcher = mock.patch.object(target, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_decrypts_and_resumes(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = os.path.join(tmp, "oracle", "state.json")
            for expected in (True, False):
                before = SimulatedStick.uploads
                with mock.patch("builtins.input", return_value=""), contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(do.Oracle("dev", "flasher", GCF, state).run(), PLAIN)
                self.assertEqual(SimulatedStick.uploads > before, expected)

    def test_refuses_to_leave_the_readable_area(self):
        with self.assertRaises(ek.ExtractError):
            do.make_container([bytes(8)] * 2048, 0)

    def test_no_verdict(self):
        self.assertIsNone(do.parse_verdict("RXRAW: 47 45 54\n"))


if __name__ == "__main__":
    unittest.main()
