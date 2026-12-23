# ConBee II key extractor

Extract the bootloader key from **your own** ConBee II Zigbee stick over USB, with one command and without opening the case.

The ConBee II bootloader only accepts encrypted firmware. To run firmware you built yourself, such as an OpenThread RCP, you need the key stored in the stick. This tool reads it for you.

This repository contains **no key and no manufacturer firmware**. The official firmware is downloaded from the manufacturer when you run the script.

> [!WARNING]
> The script replaces the firmware on your stick. When it is done, the stick runs the official deCONZ beta firmware `0x28040700`. If you use other firmware, such as a Thread RCP, see [Restore other firmware](#restore-other-firmware).

## Quick start

You need macOS or Linux, Python 3.9 or newer, `git`, `cmake` and a C compiler.

| System | Install the requirements |
|---|---|
| macOS | `xcode-select --install` and `brew install cmake` |
| Debian, Ubuntu, Raspberry Pi OS | `sudo apt install git cmake build-essential python3` |

1. Close every program that uses the stick, for example deCONZ, Zigbee2MQTT, Home Assistant or ser2net.
2. Plug the stick directly into the computer, not into a USB hub.
3. In the folder of this repository, run:

```bash
python3 extract_key.py
```

The script asks before it changes anything. Do not unplug the stick unless the script asks you to.

The key is saved to `conbee2_key.bin` (16 bytes, readable only by you).

## Contents

| File | Purpose |
|---|---|
| `extract_key.py` | Extracts the key from your stick. This is the only script you need for that |
| `pack_firmware.py` | Encrypts your own firmware with the key so that the stick accepts it |
| `research/decrypt_oracle.py` | Shows how the method was found. Not needed for extracting the key |

## Flash your own firmware

You need a raw binary that is linked for flash address `0x5000`.

```bash
python3 pack_firmware.py my-firmware.bin my-firmware.GCF
```

Then flash it with the GCFFlasher that `extract_key.py` has built. Replace the port with your own:

```bash
./build/gcfflasher/build/GCFFlasher -t 60 -d /dev/ttyACM0 -f my-firmware.GCF
```

`pack_firmware.py` checks the size, the vector table and the start address. It cannot check whether your firmware works. Read [what your firmware must do](docs/TECHNICAL.md#packing-your-own-firmware) first.

## Options of extract_key.py

| Option | Purpose |
|---|---|
| `--device PORT` | Use this serial port instead of detecting the stick |
| `--output FILE` | Save the key to another file |
| `--restore FILE.GCF` | Flash this firmware at the end instead of official deCONZ |
| `--firmware FILE.GCF` | Use a local copy of the official firmware. Its SHA-256 is still checked |
| `--gcfflasher PATH` | Use an existing GCFFlasher instead of building one |
| `--print-key` | Also show the key as hex |
| `--yes` | Do not ask for confirmation |

### Restore other firmware

```bash
python3 extract_key.py --restore my-firmware.GCF
```

## If something goes wrong

The script never writes to the bootloader, so the stick can be flashed again. After any error it tries to restore the firmware by itself.

| Problem | What to do |
|---|---|
| No ConBee II found | Pass the port with `--device`. On Linux it is usually `/dev/ttyACM0` |
| Permission denied (Linux) | Add your user to the `dialout` group and log in again |
| Flashing fails | Close other programs, avoid USB hubs, unplug and replug the stick, run the script again |
| The current firmware ignores the reset command | Start the script, then replug the stick while it is flashing. The bootloader listens for about five seconds after power-up |
| The restore step failed | Flash the [official firmware](https://deconz.dresden-elektronik.de/deconz-firmware/) with the GCFFlasher in `build/gcfflasher/build/` |

On a Raspberry Pi 3, flashing has caused the USB controller, and with it the network, to hang. Use another computer if you can.

## Supported hardware

Only the **ConBee II**. The ConBee I, ConBee III, RaspBee and RaspBee II are not supported.

## How it works

1. Download the official firmware and check its SHA-256.
2. Change nine bytes in a temporary copy. This removes the range check from the firmware's own flash read command.
3. Flash the copy and read the bootloader with that command.
4. Flash the official firmware again.
5. Find the key in the bootloader and verify it against the official firmware.

The full explanation is in [docs/TECHNICAL.md](docs/TECHNICAL.md).

## Research tool

`research/decrypt_oracle.py` decrypts the official firmware with your own stick and without the key. This is how the nine-byte patch was found. It takes about 15 minutes, flashes the stick more than 30 times, and asks you to replug it once. If it stops, run it again and it continues.

```bash
python3 research/decrypt_oracle.py
```

The result is manufacturer code. Keep it to yourself.

## Please do not share

- Do not post your key, a bootloader dump or decrypted firmware in issues or pull requests. The key appears to be the same on every ConBee II.
- `.gitignore` excludes these files by default.

## Purpose and legal note

This project exists for interoperability: running independently developed firmware on hardware you own. Use it only on your own devices. Whether this is permitted depends on your country and on the license terms of the firmware. Check this yourself. Nothing here is legal advice.

This project is not affiliated with or endorsed by dresden elektronik. ConBee and deCONZ are names of their respective owner. Flashing is at your own risk.

## Tests

The tests need no hardware and use made-up data:

```bash
python3 -m unittest discover -s tests
```

## License

[MIT](LICENSE). [GCFFlasher](https://github.com/dresden-elektronik/gcfflasher) is a separate project under the BSD 3-Clause License. The script downloads and builds it, but it is not part of this repository.
