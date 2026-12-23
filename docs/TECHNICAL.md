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

This was done once during research. Users of `extract_key.py` do not need to repeat it. `research/decrypt_oracle.py` automates steps 1 to 3.

1. Firmware from `0x26860700` on has a read command that GCFFlasher uses to dump the settings. It refuses to read the bootloader and the application code, but it does read `0x5100`-`0x90FF`.
2. The bootloader also accepts containers with a target address inside that range. Encrypted blocks from the official firmware were written there. The bootloader decrypted them, and the read command returned the plaintext.
3. Repeating this for all distinct blocks gave the plaintext of the firmware, still without the key.
4. That plaintext was used to locate the range check of the read command.

### The oracle in detail

The official image has 17,851 distinct encrypted blocks. One of them is the known zero block. The other 17,850 are processed in ten rounds of up to 1,920 blocks:

1. **Learn the checksums.** Each round is uploaded once to `0x5300` with checksum 0. The bootloader answers `#INVALID CRC 0x..` with the checksum it calculated. Stock GCFFlasher does not show this message, so `research/gcfflasher-show-bootloader-output.patch` makes it print all received bytes.
2. **Replug the stick** to leave the state after the rejected uploads.
3. **Decrypt.** For each round, the official firmware is flashed, the blocks are uploaded with the correct checksum, and the plaintext is read back from `0x5300`.
4. **Assemble.** The plaintext blocks are put in the order of the official image. The CRC-8 of the result must match the header.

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

The first test alone compares 64 bits, so a false match among about 20,000 windows is practically impossible. `extract_key.py` never writes the decrypted firmware to disk.

## Packing your own firmware

`pack_firmware.py` calculates the CRC-8 of the raw image, encrypts all whole blocks with the key, and adds the header. Repacking decrypted official images this way gives files identical to the originals.

Your firmware must meet these conditions:

- It is linked for flash address `0x5000` and starts with the vector table.
- It ends below `0x3EF00`, where the settings and the MAC address are stored.
- It clears the update flag at `0x4FFF` early at every start. Otherwise a later start erases the first page of your firmware, and the stick stays in the bootloader. See section 7 of the manufacturer's [hardware notes](https://github.com/dresden-elektronik/phoscon-rcp/blob/HEAD/docs/hardware_samr21.md).

The bootloader starts the application without checking its contents. If your firmware does not start, replug the stick and flash an official firmware within about five seconds.

## Safety

- `extract_key.py` only sends images with the target address `0x5000`, `decrypt_oracle.py` also writes to `0x5300`-`0x8EFF`. The scripts never send a container that targets the bootloader or the settings.
- The official firmware, or the one given with `--restore`, is flashed again after success and after errors, including an interruption with Ctrl-C.
- The temporary firmware files are deleted at the end.
- An existing key file is never overwritten.
