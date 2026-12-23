#!/usr/bin/env python3
"""Turn on libLTO in the cctools/ld64 Linux cross toolchain.

The stock Linux toolchain is built with --disable-lto-support. XNU's full
kernel link and the fileset reference split LTO bitcode through ld64 and need
libLTO, so install LLVM's headers/libraries/llvm-config/libLTO and configure
cctools against that llvm-config.
"""
from __future__ import annotations

import sys
from pathlib import Path


def main() -> int:
    root = Path(sys.argv[1] if len(sys.argv) > 1 else "UniXNU")
    script = root / "scripts/linux/setup-toolchain.py"
    text = script.read_text(encoding="utf-8")
    if "install-llvm-libraries" in text and "--with-llvm-config=" in text:
        print(f"LTO support already enabled in {script}")
        return 0

    old_install = (
        "        run(['ninja', '-C', src / 'build', f'-j{jobs}', "
        "'install-clang', 'install-clang-resource-headers'])"
    )
    if old_install not in text:
        raise SystemExit(f"LLVM install line not found in {script}")
    new_install = old_install + (
        "\n        run(['ninja', '-C', src / 'build', f'-j{jobs}', "
        "'install-llvm-headers', 'install-llvm-libraries', "
        "'install-llvm-config', 'install-LTO'])"
    )
    text = text.replace(old_install, new_install, 1)

    old_flag = "'--disable-lto-support',"
    if old_flag not in text:
        raise SystemExit(f"cctools LTO-disabled flag not found in {script}")
    new_flag = "f'--with-llvm-config={clt.parent.parent / \"llvm/bin/llvm-config\"}',"
    text = text.replace(old_flag, new_flag, 1)

    script.write_text(text, encoding="utf-8")
    print(f"LTO support enabled in {script}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
