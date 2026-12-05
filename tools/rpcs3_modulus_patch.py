#!/usr/bin/env python3
"""Prints an RPCS3 patch that swaps GameSpy's login-certificate RSA modulus in a PS3 game for this server's.

    rpcs3_modulus_patch.py <EBOOT.elf> <GameSpyAuthSigning.modulus.txt> <PPU-hash> <game name> <serial> <version>

GameSpy SDK games check the certificate AuthService returns against GameSpy's public key, compiled in as a
256-hex-digit string followed by "010001" (see GameSpySettings.Auth.SigningKeyFile). The ELF must be the
decrypted EBOOT whose PPU hash RPCS3 logs ("PPU executable hash: PPU-..."). Every copy of the modulus is
patched, by virtual address, with a `utf8` entry of the same length.
Output goes to stdout: append it to RPCS3's patches/imported_patch.yml and enable it in the Patch Manager.
"""
import struct
import sys

# GameSpy's public login-certificate modulus (published by OpenSpy); the first 40 bytes identify it.
GAMESPY_MODULUS_PREFIX = b'BF05D63E93751AD4A59A4A7389CF0BE8A22CCDEE'


def segments(elf):
    phoff = struct.unpack('>Q', elf[0x20:0x28])[0]
    count = struct.unpack('>H', elf[0x38:0x3a])[0]
    for i in range(count):
        p_type, _, offset, vaddr, _, filesz, _, _ = struct.unpack('>IIQQQQQQ', elf[phoff + i * 56:phoff + i * 56 + 56])
        if p_type == 1 and filesz:
            yield offset, vaddr, filesz


def main():
    elf_path, modulus_path, ppu_hash, game, serial, version = sys.argv[1:7]
    elf = open(elf_path, 'rb').read()
    modulus = open(modulus_path).read().strip().upper()
    if len(modulus) != 256 or any(c not in '0123456789ABCDEF' for c in modulus):
        sys.exit(f'{modulus_path}: expected 256 hex digits (a 1024-bit modulus), got {len(modulus)} characters')
    addrs = []
    at = elf.find(GAMESPY_MODULUS_PREFIX)
    while at >= 0:
        text = elf[at:at + 257]
        if text[256:257] != b'\0' or not all(chr(c) in '0123456789ABCDEF' for c in text[:256]):
            sys.exit(f'GameSpy modulus at file offset {at:#x} is not a NUL-terminated 256-digit string')
        va = next((vaddr + at - offset for offset, vaddr, size in segments(elf) if offset <= at < offset + size), None)
        if va is None:
            sys.exit(f'file offset {at:#x} is not in a loadable segment')
        addrs.append(va)
        at = elf.find(GAMESPY_MODULUS_PREFIX, at + 1)
    if not addrs:
        sys.exit("GameSpy's modulus is not in this ELF (encrypted, or not a GameSpy SDK game?)")
    print(f'{ppu_hash}:')
    print('  "GameSpy: trust this server\'s login certificates (swap AuthService modulus)":')
    print('    Games:')
    print(f'      "{game}":')
    print(f'        {serial}: [ {version} ]')
    print('    Author: "Plugin.GameSpy"')
    print('    Notes: "Replaces GameSpy\'s public RSA modulus, which the game checks login certificates against, with the '
          'modulus of the server\'s Configs/GameSpyAuthSigning.pem. Regenerate if that key changes."')
    print('    Patch Version: 1.0')
    print('    Patch:')
    for va in addrs:
        print(f'      - [ utf8, 0x{va:08x}, "{modulus}" ]')


if __name__ == '__main__':
    main()
