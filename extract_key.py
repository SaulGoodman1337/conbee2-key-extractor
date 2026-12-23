#!/usr/bin/env python3
"""Extract the bootloader key from your own ConBee II over USB.

Usage:  python3 extract_key.py

The script downloads the official firmware from the manufacturer, patches nine
bytes in a temporary copy, flashes it with GCFFlasher, reads the bootloader,
finds the key in it, and flashes the unmodified official firmware again.

It contains neither the key nor any manufacturer firmware.
See docs/TECHNICAL.md for how and why this works.
"""
import argparse
import glob
import hashlib
import os
import select
import shutil
import struct
import subprocess
import sys
import tempfile
import termios
import time
import urllib.request

# --- Official firmware this tool is built for -------------------------------
FW_VERSION = 0x28040700
FW_NAME = "deCONZ_ConBeeII_0x28040700.bin.GCF"
FW_URL = "https://deconz.dresden-elektronik.de/deconz-firmware/beta/" + FW_NAME
FW_SHA256 = "32341caf9e1f5b9353e98c07471c91e00ca14e4bb79ed9c0ae904fb92ff81393"

# --- GCFFlasher (BSD-3-Clause), built from a fixed commit -------------------
FLASHER_REPO = "https://github.com/dresden-elektronik/gcfflasher.git"
FLASHER_COMMIT = "25ccb7c9486449f6ff6d1d01f5552f8121750a6e"

# --- GCF container: magic, type, target address, size, CRC-8 of plaintext ---
GCF_HEADER = struct.Struct("<IBIIB")
GCF_MAGIC = 0xCAFEFEED
APP_BASE = 0x5000

# --- The patch: copy one encrypted all-zero block over the range check ------
ZERO_BLOCK = 0x5100 - APP_BASE   # image offset of a block known to be all zero
PATCH_BLOCK = 0xDB80 - APP_BASE  # image offset of the block to replace
PATCHED_CRC8 = 0xFE              # CRC-8 of the patched plaintext

BOOTLOADER_SIZE = 0x5000
READ_SIZE = 32


class ExtractError(Exception):
    """An expected failure with a message for the user."""


def say(text):
    print(text, flush=True)


# --- XTEA and CRC-8 ---------------------------------------------------------
MASK = 0xFFFFFFFF
DELTA = 0x9E3779B9


def xtea_encrypt_block(key, block):
    k = struct.unpack(">4I", key)
    v0, v1 = struct.unpack(">2I", block)
    s = 0
    for _ in range(32):
        v0 = (v0 + ((((v1 << 4) ^ (v1 >> 5)) + v1) ^ (s + k[s & 3]))) & MASK
        s = (s + DELTA) & MASK
        v1 = (v1 + ((((v0 << 4) ^ (v0 >> 5)) + v0) ^ (s + k[(s >> 11) & 3]))) & MASK
    return struct.pack(">2I", v0, v1)


def xtea_decrypt_block(key, block):
    k = struct.unpack(">4I", key)
    v0, v1 = struct.unpack(">2I", block)
    s = (DELTA * 32) & MASK
    for _ in range(32):
        v1 = (v1 - ((((v0 << 4) ^ (v0 >> 5)) + v0) ^ (s + k[(s >> 11) & 3]))) & MASK
        s = (s - DELTA) & MASK
        v0 = (v0 - ((((v1 << 4) ^ (v1 >> 5)) + v1) ^ (s + k[s & 3]))) & MASK
    return struct.pack(">2I", v0, v1)


def decrypt_body(key, body):
    """ECB over whole 8-byte blocks. A trailing partial block is plaintext."""
    end = len(body) - len(body) % 8
    blocks = (xtea_decrypt_block(key, body[i:i + 8]) for i in range(0, end, 8))
    return b"".join(blocks) + body[end:]


def encrypt_body(key, plain):
    end = len(plain) - len(plain) % 8
    blocks = (xtea_encrypt_block(key, plain[i:i + 8]) for i in range(0, end, 8))
    return b"".join(blocks) + plain[end:]


def crc8(data):
    crc = 0
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = ((crc << 1) ^ 0x31) & 0xFF if crc & 0x80 else (crc << 1) & 0xFF
    return crc


# --- Firmware container -----------------------------------------------------
def parse_gcf(gcf):
    if len(gcf) < GCF_HEADER.size:
        raise ExtractError("The firmware file is too short.")
    magic, kind, target, size, crc = GCF_HEADER.unpack_from(gcf)
    body = gcf[GCF_HEADER.size:]
    if magic != GCF_MAGIC or kind != 1 or target != APP_BASE or size != len(body):
        raise ExtractError("This is not a ConBee II application firmware file.")
    return crc, body


def patch_gcf(gcf):
    """Return a copy in which the block with the range check is all zero."""
    _, body = parse_gcf(gcf)
    body = bytearray(body)
    body[PATCH_BLOCK:PATCH_BLOCK + 8] = body[ZERO_BLOCK:ZERO_BLOCK + 8]
    header = GCF_HEADER.pack(GCF_MAGIC, 1, APP_BASE, len(body), PATCHED_CRC8)
    return header + bytes(body)


def check_firmware(data):
    if hashlib.sha256(data).hexdigest() != FW_SHA256:
        raise ExtractError("The firmware file has an unexpected SHA-256. Refusing to use it.")
    return data


def load_firmware(path):
    if path:
        with open(path, "rb") as f:
            return check_firmware(f.read())
    say("Downloading the official firmware from the manufacturer ...")
    try:
        with urllib.request.urlopen(FW_URL, timeout=60) as response:
            data = response.read()
    except OSError as e:
        raise ExtractError("Download failed (%s).\nDownload %s yourself and pass it with --firmware."
                           % (e, FW_URL))
    return check_firmware(data)


# --- Key search -------------------------------------------------------------
def find_key(bootloader, gcf):
    """Try every 16-byte window, then prove a hit against the whole firmware."""
    crc, body = parse_gcf(gcf)
    zero_cipher = body[ZERO_BLOCK:ZERO_BLOCK + 8]
    for offset in range(len(bootloader) - 15):
        key = bootloader[offset:offset + 16]
        if xtea_encrypt_block(key, bytes(8)) == zero_cipher and crc8(decrypt_body(key, body)) == crc:
            return key, offset
    raise ExtractError("No key found in the bootloader. It may be a version this tool does not know.")


# --- Serial protocol of the deCONZ firmware (SLIP framing) ------------------
END, ESC, ESC_END, ESC_ESC = 0xC0, 0xDB, 0xDC, 0xDD
CMD_VERSION, CMD_READ = 0x0D, 0x18
STATUS_OK, STATUS_LOCKED = 0x00, 0x09


def encode_frame(data):
    raw = data + struct.pack("<H", -sum(data) & 0xFFFF)
    raw = raw.replace(bytes([ESC]), bytes([ESC, ESC_ESC])).replace(bytes([END]), bytes([ESC, ESC_END]))
    return bytes([END]) + raw + bytes([END])


def decode_frame(raw):
    """Return the payload of one frame without its END bytes, or None."""
    data = raw.replace(bytes([ESC, ESC_END]), bytes([END])).replace(bytes([ESC, ESC_ESC]), bytes([ESC]))
    if len(data) < 3 or -sum(data[:-2]) & 0xFFFF != struct.unpack("<H", data[-2:])[0]:
        return None
    return data[:-2]


class Stick:
    def __init__(self, device):
        self.fd = os.open(device, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
        try:
            attr = termios.tcgetattr(self.fd)
            attr[0] = attr[1] = attr[3] = 0
            attr[2] = termios.CS8 | termios.CREAD | termios.CLOCAL
            attr[4] = attr[5] = termios.B115200
            termios.tcsetattr(self.fd, termios.TCSANOW, attr)
            termios.tcflush(self.fd, termios.TCIOFLUSH)
        except termios.error as e:
            os.close(self.fd)
            raise OSError(str(e))
        self.buffer = b""
        self.seq = 0

    def __enter__(self):
        return self

    def __exit__(self, *_):
        os.close(self.fd)

    def request(self, command, payload, timeout=1.0):
        """Send one command and return its response, or None on timeout."""
        self.seq = (self.seq + 1) & 0xFF
        os.write(self.fd, encode_frame(bytes([command, self.seq]) + payload))
        deadline = time.monotonic() + timeout
        while True:
            while bytes([END]) in self.buffer:
                raw, self.buffer = self.buffer.split(bytes([END]), 1)
                frame = decode_frame(raw)
                if frame and len(frame) > 2 and frame[0] == command and frame[1] == self.seq:
                    return frame
            left = deadline - time.monotonic()
            if left <= 0 or not select.select([self.fd], [], [], left)[0]:
                return None
            chunk = os.read(self.fd, 512)
            if not chunk:
                raise OSError("device disconnected")
            self.buffer += chunk

    def version(self):
        frame = self.request(CMD_VERSION, bytes([0, 9, 0, 0, 0, 0, 0]))
        return struct.unpack("<I", frame[5:9])[0] if frame and len(frame) >= 9 else None

    def read_flash(self, address, size):
        payload = struct.pack("<BHHBIB", 0, 13, 6, 2, address, size)
        for _ in range(3):
            frame = self.request(CMD_READ, payload)
            if frame:
                break
        else:
            raise ExtractError("The stick stopped answering at 0x%05x." % address)
        if frame[2] == STATUS_LOCKED:
            raise ExtractError("The firmware refuses to read 0x%05x. The patch is not active." % address)
        if frame[2] != STATUS_OK or len(frame) != 13 + size:
            raise ExtractError("Unexpected answer at 0x%05x (status 0x%02x)." % (address, frame[2]))
        if struct.unpack("<IB", frame[8:13]) != (address, size):
            raise ExtractError("The stick answered for a different address than 0x%05x." % address)
        return frame[13:]


def query_version(device):
    try:
        with Stick(device) as stick:
            return stick.version()
    except OSError:
        return None


def wait_for_firmware(device, seconds=30):
    """Wait until the deCONZ firmware answers. Ask for a replug once if needed."""
    for attempt in range(2):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            version = query_version(device)
            if version == FW_VERSION:
                return
            time.sleep(1)
        if attempt == 0:
            say("The stick does not answer yet. Please unplug it and plug it in again.")
            seconds *= 2
    raise ExtractError("The firmware did not start.")


def read_bootloader(device):
    data = bytearray()
    with Stick(device) as stick:
        for address in range(0, BOOTLOADER_SIZE, READ_SIZE):
            data += stick.read_flash(address, READ_SIZE)
    return bytes(data)


def find_device():
    found = sorted(glob.glob("/dev/cu.usbmodemDE*") + glob.glob("/dev/serial/by-id/*ConBee_II*"))
    if not found:
        raise ExtractError("No ConBee II found. Plug it in, or name its port with --device.")
    if len(found) > 1:
        raise ExtractError("Several sticks found. Choose one with --device:\n  " + "\n  ".join(found))
    return found[0]


# --- Flashing ---------------------------------------------------------------
def get_flasher(path=None, patch=None):
    """Return a GCFFlasher binary. Build it if needed, optionally with a patch."""
    if path:
        if not os.access(path, os.X_OK):
            raise ExtractError("%s is not an executable file." % path)
        return os.path.abspath(path)
    source = os.path.join(os.path.dirname(os.path.abspath(__file__)), "build",
                          "gcfflasher-patched" if patch else "gcfflasher")
    binary = os.path.join(source, "build", "GCFFlasher")
    if os.path.exists(binary):
        return binary
    missing = [tool for tool in ("git", "cmake", "cc") if not shutil.which(tool)]
    if missing:
        raise ExtractError("Please install first: %s (see README), or pass --gcfflasher." % ", ".join(missing))
    say("Building GCFFlasher (only needed once) ...")
    shutil.rmtree(source, ignore_errors=True)
    commands = [["git", "clone", "--quiet", FLASHER_REPO, source],
                ["git", "-C", source, "checkout", "--quiet", FLASHER_COMMIT]]
    if patch:
        commands.append(["git", "-C", source, "apply", os.path.abspath(patch)])
    commands += [["cmake", "-S", source, "-B", os.path.join(source, "build")],
                 ["cmake", "--build", os.path.join(source, "build")]]
    for command in commands:
        result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        if result.returncode:
            raise ExtractError("Building GCFFlasher failed:\n" + result.stdout.decode(errors="replace"))
    return binary


def run_flasher(flasher, device, path, retry_seconds=60):
    """Run GCFFlasher once and return its output."""
    # An open pipe as stdin keeps GCFFlasher from seeing end of file.
    stdin, keep_open = os.pipe()
    try:
        process = subprocess.Popen([flasher, "-t", str(retry_seconds), "-d", device, "-f", path], stdin=stdin,
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        try:
            output = process.communicate(timeout=150)[0]
        except subprocess.TimeoutExpired:
            process.kill()
            output = process.communicate()[0]
        except BaseException:
            process.kill()
            process.wait()
            raise
    finally:
        os.close(stdin)
        os.close(keep_open)
    return output.decode(errors="replace")


def flash(flasher, device, path, attempts=3):
    """Flash one file. GCFFlasher always exits with 0, so check its output."""
    output = ""
    for attempt in range(attempts):
        if attempt:
            say("  Retrying ...")
            time.sleep(5)
        output = run_flasher(flasher, device, path)
        if "successful written" in output:
            return
    raise ExtractError("Flashing failed. Last output of GCFFlasher:\n" + output[-800:])


# --- Main flow --------------------------------------------------------------
def save_key(path, key):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(key)


def extract(device, flasher, firmware, restore_path=None):
    """Flash the patched copy, read the bootloader, always restore afterwards."""
    with tempfile.TemporaryDirectory(prefix="conbee2-") as tmp:
        official = os.path.join(tmp, "official.GCF")
        patched = os.path.join(tmp, "patched.GCF")
        with open(official, "wb") as f:
            f.write(firmware)
        with open(patched, "wb") as f:
            f.write(patch_gcf(firmware))
        try:
            say("[1/4] Flashing the temporary firmware (do not unplug the stick) ...")
            flash(flasher, device, patched)
            say("[2/4] Reading the bootloader ...")
            wait_for_firmware(device)
            bootloader = read_bootloader(device)
        finally:
            say("[3/4] Restoring %s ..." % (restore_path or "the official firmware"))
            try:
                flash(flasher, device, restore_path or official)
            except ExtractError as e:
                say("WARNING: restoring failed. The bootloader is untouched, so the stick can be recovered:\n"
                    "flash an official firmware with GCFFlasher (see README).\n%s" % e)
    say("[4/4] Searching for the key ...")
    return find_key(bootloader, firmware)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Extract the bootloader key from your own ConBee II.")
    parser.add_argument("--device", help="serial port of the stick (default: detect)")
    parser.add_argument("--output", default="conbee2_key.bin", help="key file to create (default: %(default)s)")
    parser.add_argument("--restore", metavar="GCF", help="firmware to flash at the end (default: official deCONZ)")
    parser.add_argument("--firmware", metavar="GCF", help="use a local copy of " + FW_NAME)
    parser.add_argument("--gcfflasher", metavar="PATH", help="use this GCFFlasher instead of building one")
    parser.add_argument("--print-key", action="store_true", help="also show the key as hex")
    parser.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    args = parser.parse_args(argv)
    try:
        if os.path.exists(args.output):
            raise ExtractError("%s already exists. Move it away or choose another --output." % args.output)
        if not os.access(os.path.dirname(os.path.abspath(args.output)), os.W_OK):
            raise ExtractError("Cannot write to the folder of %s." % args.output)
        if args.restore:
            with open(args.restore, "rb") as f:
                parse_gcf(f.read())
        device = args.device or find_device()
        say("ConBee II: " + device)
        say("This replaces the firmware on the stick. Afterwards it runs %s.\n"
            "Only use it on a stick you own, and close every program that uses it."
            % (args.restore or "the official deCONZ firmware 0x%08x" % FW_VERSION))
        if not args.yes and input('Type "yes" to continue: ').strip().lower() != "yes":
            say("Cancelled. Nothing was changed.")
            return 1
        firmware = load_firmware(args.firmware)
        flasher = get_flasher(args.gcfflasher)
        key, offset = extract(device, flasher, firmware, args.restore)
        save_key(args.output, key)
    except (ExtractError, OSError) as e:
        print("Error: %s" % e, file=sys.stderr)
        return 1
    except (KeyboardInterrupt, EOFError):
        print("\nStopped.", file=sys.stderr)
        return 130
    say("Done. Key found at 0x%05x, verified, and saved to %s." % (offset, args.output))
    if args.print_key:
        say(key.hex())
    return 0


if __name__ == "__main__":
    sys.exit(main())
