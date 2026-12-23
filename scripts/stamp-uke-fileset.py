#!/usr/bin/env python3
"""Stamp com.apple.kernel's cpusubtype to the fileset collection's cpusubtype.

The DarwinBoot loader rejects a kernel collection whose MH_EXECUTE child
(com.apple.kernel) does not carry exactly the same cpusubtype as the outer
MH_FILESET header. The XnuPrelink emitter ORs MH_DYLIB_IN_CACHE into the child
flags but leaves the native kernel's ARM64e subtype alone, so the collection can
carry 0xc0000002 while com.apple.kernel carries 0x80000002. 0x40000000 is the
LLVM CPU_SUBTYPE_ARM64E_KERNEL_PTRAUTH_ABI_MASK; the loader compares the field
bit-for-bit and Apple's own collection keeps every child equal to the outer one.
"""
import struct
import sys
from pathlib import Path

MH_MAGIC_64 = 0xFEEDFACF
CPU_TYPE_ARM64 = 0x0100000C
MH_FILESET = 12
MH_EXECUTE = 2
LC_FILESET_ENTRY = 0x80000035
MH_DYLIB_IN_CACHE = 0x80000000


def u32(data, offset):
    return struct.unpack_from('<I', data, offset)[0]


def u64(data, offset):
    return struct.unpack_from('<Q', data, offset)[0]


def find_kernel_entry(data, outer_size):
    count = u32(data, 16)
    size = u32(data, 20)
    end = 32 + size
    offset = 32
    found = []
    for _ in range(count):
        if offset + 8 > end:
            raise ValueError('load command table extends past sizeofcmds')
        command = u32(data, offset)
        length = u32(data, offset + 4)
        if length < 8 or length & 7 or offset + length > end:
            raise ValueError(f'invalid load command at {offset:#x}')
        if command == LC_FILESET_ENTRY:
            if length < 40:
                raise ValueError('short LC_FILESET_ENTRY')
            name_at = u32(data, offset + 24)
            if name_at < 32 or name_at >= length:
                raise ValueError('fileset entry name offset out of range')
            name_end = data.find(b'\0', offset + name_at, offset + length)
            if name_end < 0:
                raise ValueError('fileset entry name has no terminator')
            name = data[offset + name_at:name_end].decode('utf-8')
            if name == 'com.apple.kernel':
                found.append((offset, u64(data, offset + 16)))
        offset += length
    if offset != end:
        raise ValueError('load command walk did not end at sizeofcmds')
    if len(found) != 1:
        raise ValueError(f'expected one com.apple.kernel entry, found {len(found)}')
    return found[0]


def main(path_text):
    path = Path(path_text)
    data = bytearray(path.read_bytes())
    if len(data) < 32 or u32(data, 0) != MH_MAGIC_64 or u32(data, 4) != CPU_TYPE_ARM64:
        raise ValueError('not an ARM64 Mach-O')
    if u32(data, 12) != MH_FILESET:
        raise ValueError(f'not an MH_FILESET: filetype {u32(data, 12)}')
    outer_sub = u32(data, 8)
    _, header = find_kernel_entry(data, len(data))
    if header + 32 > len(data):
        raise ValueError('kernel child header lies outside the image')
    if u32(data, header) != MH_MAGIC_64 or u32(data, header + 4) != CPU_TYPE_ARM64 or u32(data, header + 12) != MH_EXECUTE:
        raise ValueError('com.apple.kernel is not an ARM64 MH_EXECUTE')
    child_sub = u32(data, header + 8)
    flags = u32(data, header + 24)
    if not flags & MH_DYLIB_IN_CACHE:
        raise ValueError(f'com.apple.kernel lacks MH_DYLIB_IN_CACHE: flags {flags:#x}')
    if child_sub == outer_sub:
        print(f'cpusubtype already matches: outer {outer_sub:#x}, child {child_sub:#x}, header {header:#x}')
        return
    struct.pack_into('<I', data, header + 8, outer_sub)
    path.write_bytes(data)
    print(f'stamped com.apple.kernel cpusubtype: {child_sub:#x} -> {outer_sub:#x} at {header + 8:#x}')


if __name__ == '__main__':
    if len(sys.argv) != 2:
        raise SystemExit(f'usage: {sys.argv[0]} KERNEL.macho')
    main(sys.argv[1])
