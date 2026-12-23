# Technical background

This document explains how the ConBee II protects its firmware, how the read lock was removed, and what the script does. It leaves out the key and any firmware contents.

## Flash layout

The ConBee II uses a Microchip SAM R21 microcontroller with 256 KB of flash.

| Range | Contents | Readable with unmodified firmware |
|---|---|---|
| `0x00000`-`0x04FFF` | Bootloader V2.07, contains the key | no |
| `0x05000`-`0x3EEFF` | Application firmware | only `0x05100`-`0x090FF` |
| `0x3EF00`-`0x3FFFF` | Settings and MAC address | yes |

## Firmware container (GCF)

A 14-byte little-endian header is followed by the firmware:

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | Magic `0xCAFEFEED` |
| 4 | 1 | Type (`1` for the ConBee II) |
| 5 | 4 | Target address (`0x5000`) |
| 9 | 4 | Size |
| 13 | 1 | CRC-8 of the **plaintext** (polynomial `0x31`, initial value 0) |

The body is encrypted with XTEA (32 rounds, 128-bit key, big-endian words) in ECB mode. There is no IV. If the size is not a multiple of eight, the last one to seven bytes are plaintext. GCFFlasher passes the body on unchanged, and the bootloader decrypts it.

## Weaknesses

1. **ECB mode.** Equal plaintext blocks give equal ciphertext blocks, so encrypted blocks can be copied to another position without knowing the key.
2. **No signature found.** The only integrity check observed is the CRC-8, which has 256 possible values.
3. **A known plaintext.** Flash `0x5100`-`0x90FF` is all zero in the official image. This reveals the ciphertext of a zero block.
4. **The bootloader reports the checksum.** After a failed upload it returns the CRC-8 it calculated, so the correct value can be learned with one attempt.
5. **Software on the chip can read the bootloader.** Only the range check in the application firmware prevents it.

## How the patch was found

This was done once during research. Users of the script do not need to repeat it.

1. Firmware from `0x26860700` on has a read command that GCFFlasher uses to dump the settings. It refuses to read the bootloader and the application code, but it does read `0x5100`-`0x90FF`.
2. The bootloader also accepts containers with a target address inside that range. Encrypted blocks from the official firmware were written there. The bootloader decrypted them, and the read command returned the plaintext.
3. Repeating this for all distinct blocks gave the plaintext of the firmware, still without the key.
4. That plaintext was used to locate the range check of the read command.

## The patch

The script changes nine bytes in a temporary copy of the file:

- **Eight bytes at flash address `0xDB80`.** This block is replaced by the encrypted zero block, copied from another position in the same file. It decrypts to four `0x0000` Thumb instructions (`movs r0, r0`), which have no relevant effect here. The range check is gone.
- **One byte in the header.** The CRC-8 becomes `0xFE` to match the changed plaintext.

Because of ECB, this works without the key, and the script needs no firmware bytes of its own. It checks the SHA-256 of the official file first, because the offsets are only valid for this version.

## Reading the bootloader

The firmware uses SLIP framing with a 16-bit checksum (two's complement of the byte sum, little-endian). Each request reads 32 bytes with command `0x18`:

| Field | Size | Value |
|---|---|---|
| Command | 1 | `0x18` |
| Sequence number | 1 | counter |
| Status | 1 | `0` |
| Frame length | 2 | `13` |
| Payload length | 2 | `6` |
| Type | 1 | `2` (read flash) |
| Address | 4 | flash address |
| Length | 1 | `32` |

A status of `0x09` in the answer means that the range is locked.

## Finding and verifying the key

The script treats each 16-byte window of the bootloader as a possible key:

1. Encrypt eight zero bytes and compare the result with the known zero block of the official firmware.
2. On a match, decrypt the whole official firmware in memory and compare its CRC-8 with the header.

The first test alone compares 64 bits, so a false match among about 20,000 windows is practically impossible. The decrypted firmware is never written to disk.

## Safety

- Both images have the target address `0x5000`. The script never sends a container that targets the bootloader or the settings.
- The original firmware is restored after success and after errors, including an interruption with Ctrl-C.
- The temporary firmware files are deleted at the end.
- An existing key file is never overwritten.
