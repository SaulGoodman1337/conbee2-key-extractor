#!/usr/bin/env python3
"""Pack your own ConBee II firmware so that the bootloader accepts it.

Usage:  python3 pack_firmware.py my-firmware.bin my-firmware.GCF

The input is a raw binary linked for flash address 0x5000. The key comes from
extract_key.py. This script only creates a file, it does not flash anything.
"""
import argparse
import os
import struct
import sys

import extract_key as ek

APP_END = 0x3EF00                     # settings and MAC address start here
RAM_START, RAM_END = 0x20000000, 0x20008000


def check_image(image):
    """Catch files that cannot be a ConBee II application."""
    if image[:4] == b"\x7fELF":
        raise ek.ExtractError("This is an ELF file. Convert it first: arm-none-eabi-objcopy -O binary in.elf out.bin")
    if len(image) < 8:
        raise ek.ExtractError("The firmware image is too short.")
    if ek.APP_BASE + len(image) > APP_END:
        raise ek.ExtractError("The image is too large: %d bytes, the limit is %d." % (len(image), APP_END - ek.APP_BASE))
    stack, reset = struct.unpack_from("<2I", image)
    if not RAM_START < stack <= RAM_END:
        raise ek.ExtractError("No valid vector table: the stack pointer is 0x%08x." % stack)
    if not reset & 1 or not ek.APP_BASE <= reset < ek.APP_BASE + len(image):
        raise ek.ExtractError("The reset handler is at 0x%08x. Link the firmware for address 0x5000." % reset)


def pack(key, image):
    if len(key) != 16:
        raise ek.ExtractError("The key must be exactly 16 bytes.")
    check_image(image)
    header = ek.GCF_HEADER.pack(ek.GCF_MAGIC, 1, ek.APP_BASE, len(image), ek.crc8(image))
    return header + ek.encrypt_body(key, image)


def read(path):
    with open(path, "rb") as f:
        return f.read()


def main(argv=None):
    parser = argparse.ArgumentParser(description="Pack your own ConBee II firmware into a GCF file.")
    parser.add_argument("image", help="raw firmware binary, linked for 0x5000")
    parser.add_argument("output", help="GCF file to create")
    parser.add_argument("--key", default="conbee2_key.bin", help="key file (default: %(default)s)")
    args = parser.parse_args(argv)
    try:
        if os.path.exists(args.output):
            raise ek.ExtractError("%s already exists." % args.output)
        gcf = pack(read(args.key), read(args.image))
        with open(args.output, "xb") as f:
            f.write(gcf)
    except (ek.ExtractError, OSError) as e:
        print("Error: %s" % e, file=sys.stderr)
        return 1
    print("Created %s (%d bytes)." % (args.output, len(gcf)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
