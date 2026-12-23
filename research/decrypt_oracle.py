#!/usr/bin/env python3
"""Decrypt the official firmware with your own stick, without knowing the key.

Usage:  python3 research/decrypt_oracle.py

You do NOT need this to extract the key. It documents how the patch used by
extract_key.py was found, and lets you reproduce it. It takes about 15 minutes
and flashes the stick more than 30 times.

The bootloader decrypts blocks of the official firmware into a flash area that
the unmodified firmware lets us read. See docs/TECHNICAL.md.
"""
import argparse
import json
import os
import re
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import extract_key as ek  # noqa: E402

TARGET = 0x5300                 # inside the readable area 0x5100-0x90FF
BLOCKS_PER_ROUND = 1920
READABLE = range(0x5100, 0x9100)
PATCH = os.path.join(ROOT, "research", "gcfflasher-show-bootloader-output.patch")


def split_blocks(data):
    return [data[i:i + 8] for i in range(0, len(data) - len(data) % 8, 8)]


def make_rounds(body):
    """Group all distinct encrypted blocks, except the known zero block."""
    zero = body[ek.ZERO_BLOCK:ek.ZERO_BLOCK + 8]
    unique = [b for b in dict.fromkeys(split_blocks(body)) if b != zero]
    return [unique[i:i + BLOCKS_PER_ROUND] for i in range(0, len(unique), BLOCKS_PER_ROUND)]


def make_container(blocks, crc):
    data = b"".join(blocks)
    if TARGET not in READABLE or TARGET + len(data) > READABLE.stop:
        raise ek.ExtractError("Refusing to write outside the readable area.")
    return ek.GCF_HEADER.pack(ek.GCF_MAGIC, 1, TARGET, len(data), crc) + data


def parse_verdict(output):
    """Return (accepted, crc) from the last bootloader message, or None."""
    raw = "".join(chr(int(byte, 16)) for line in re.findall(r"RXRAW:((?: [0-9A-F]{2})+)", output)
                  for byte in line.split())
    found = re.findall(r"#(VALID|INVALID) CRC 0x([0-9A-Fa-f]{2})", raw)
    return (found[-1][0] == "VALID", int(found[-1][1], 16)) if found else None


def assemble(body, codebook):
    end = len(body) - len(body) % 8
    return b"".join(codebook[b] for b in split_blocks(body)) + body[end:]


class Oracle:
    def __init__(self, device, flasher, firmware, state_path):
        self.device, self.flasher, self.firmware = device, flasher, firmware
        self.crc, self.body = ek.parse_gcf(firmware)
        self.rounds = make_rounds(self.body)
        self.state_path = state_path
        self.state = {"crc": {}, "plain": {}}
        if os.path.exists(state_path):
            with open(state_path) as f:
                self.state = json.load(f)

    def save(self):
        os.makedirs(os.path.dirname(self.state_path), exist_ok=True)
        with open(self.state_path + ".tmp", "w") as f:
            json.dump(self.state, f)
        os.replace(self.state_path + ".tmp", self.state_path)

    def upload(self, container):
        with tempfile.TemporaryDirectory(prefix="conbee2-") as tmp:
            path = os.path.join(tmp, "upload.GCF")
            with open(path, "wb") as f:
                f.write(container)
            return parse_verdict(ek.run_flasher(self.flasher, self.device, path, retry_seconds=5))

    def upload_valid(self, container, what):
        for _ in range(3):
            verdict = self.upload(container)
            if verdict and verdict[0]:
                return
        raise ek.ExtractError("The bootloader did not accept %s." % what)

    def learn_checksums(self):
        """Upload each round with checksum 0. The bootloader reports the real one."""
        missing = [n for n in range(len(self.rounds)) if str(n) not in self.state["crc"]]
        for n in missing:
            ek.say("Learning checksum %d of %d ..." % (n + 1, len(self.rounds)))
            for _ in range(3):
                verdict = self.upload(make_container(self.rounds[n], 0))
                if verdict:
                    break
            else:
                raise ek.ExtractError("No checksum received. Replug the stick and run the script again.")
            self.state["crc"][str(n)] = verdict[1]
            self.save()
        return bool(missing)

    def decrypt_round(self, n):
        blocks = self.rounds[n]
        self.upload_valid(self.firmware, "the official firmware")
        ek.wait_for_firmware(self.device)
        self.upload_valid(make_container(blocks, self.state["crc"][str(n)]), "round %d" % (n + 1))
        ek.wait_for_firmware(self.device)
        size = len(blocks) * 8
        data = bytearray()
        with ek.Stick(self.device) as stick:
            for address in range(TARGET, TARGET + size, ek.READ_SIZE):
                data += stick.read_flash(address, ek.READ_SIZE)
        if ek.crc8(data[:size]) != self.state["crc"][str(n)]:
            raise ek.ExtractError("Round %d was read back with a wrong checksum." % (n + 1))
        self.state["plain"][str(n)] = bytes(data[:size]).hex()
        self.save()

    def run(self):
        if self.learn_checksums():
            input("Unplug the stick, plug it in again, wait five seconds, then press Enter: ")
        for n in range(len(self.rounds)):
            if str(n) not in self.state["plain"]:
                ek.say("Decrypting round %d of %d ..." % (n + 1, len(self.rounds)))
                self.decrypt_round(n)
        codebook = {self.body[ek.ZERO_BLOCK:ek.ZERO_BLOCK + 8]: bytes(8)}
        for n, blocks in enumerate(self.rounds):
            codebook.update(zip(blocks, split_blocks(bytes.fromhex(self.state["plain"][str(n)]))))
        plain = assemble(self.body, codebook)
        if ek.crc8(plain) != self.crc:
            raise ek.ExtractError("The checksum of the decrypted firmware is wrong. Delete %s and start over."
                                  % self.state_path)
        return plain


def main(argv=None):
    parser = argparse.ArgumentParser(description="Decrypt the official firmware with your own ConBee II.")
    parser.add_argument("--device", help="serial port of the stick (default: detect)")
    parser.add_argument("--output", default="firmware_plain.bin", help="file to create (default: %(default)s)")
    parser.add_argument("--firmware", metavar="GCF", help="use a local copy of " + ek.FW_NAME)
    parser.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    args = parser.parse_args(argv)
    try:
        if os.path.exists(args.output):
            raise ek.ExtractError("%s already exists." % args.output)
        device = args.device or ek.find_device()
        ek.say("ConBee II: %s\nThis flashes the stick more than 30 times and takes about 15 minutes.\n"
               "You do not need it to extract the key. The result is manufacturer code: do not publish it." % device)
        if not args.yes and input('Type "yes" to continue: ').strip().lower() != "yes":
            ek.say("Cancelled. Nothing was changed.")
            return 1
        firmware = ek.load_firmware(args.firmware)
        flasher = ek.get_flasher(patch=PATCH)
        oracle = Oracle(device, flasher, firmware, os.path.join(ROOT, "build", "oracle", "state.json"))
        try:
            plain = oracle.run()
        finally:
            ek.say("Restoring the official firmware ...")
            try:
                oracle.upload_valid(firmware, "the official firmware")
            except ek.ExtractError as e:
                ek.say("WARNING: %s Replug the stick and flash it with GCFFlasher (see README)." % e)
        with open(args.output, "xb") as f:
            f.write(plain)
    except (ek.ExtractError, OSError) as e:
        print("Error: %s\nRun the script again to continue where it stopped." % e, file=sys.stderr)
        return 1
    except (KeyboardInterrupt, EOFError):
        print("\nStopped. Run the script again to continue.", file=sys.stderr)
        return 130
    ek.say("Done. The checksum matches. Saved to %s." % args.output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
