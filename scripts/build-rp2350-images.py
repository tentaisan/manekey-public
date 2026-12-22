#!/usr/bin/env python3
import argparse
import os
import shutil
import struct
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path


ARM = "thumbv8m.main-none-eabihf"
RISCV = "riscv32imac-unknown-none-elf"
FLASH_START = 0x10000000
ZERO_FLASH_END = 0x101A8000
# Exclusive ends match the starts of persistent media for the Composite layouts.
UF2_LAYOUTS = {
    ARM: ("rp2350-arm-s", 0xE48BFF59, 0x103A8000),
    RISCV: ("rp2350-riscv", 0xE48BFF5A, 0x10394000),
}
ARM_COMPOSITE = "rp-composite-mbedtls,up-bootsel-experimental"
RISCV_COMPOSITE = (
    "riscv-composite-physical-bootstrap,riscv-composite-fido-ed25519,"
    "riscv-composite-fido-mldsa"
)


@dataclass(frozen=True)
class Image:
    suffix: str
    features: str
    binary: str = "pico2-composite"
    elf_only: bool = False
    quiet: bool = False
    pmp_user: bool = False
    optimize_size: bool = False


IMAGES = {
    "pico2-arm": (
        Image("-direct", f"rp-composite-direct,{ARM_COMPOSITE}"),
        Image("-task", f"rp-composite-task,{ARM_COMPOSITE}"),
        Image("-dual", f"rp-composite-core,{ARM_COMPOSITE}"),
        Image(
            "-dual-bootstrap",
            "rp2350-composite-bootstrap-mldsa-experimental",
            optimize_size=True,
        ),
        Image("-tz-secure", f"rp-composite-tz-secure,{ARM_COMPOSITE}", elf_only=True),
        Image(
            "-tz-nonsecure",
            "rp-composite-tz-nonsecure",
            binary="pico2-composite-nonsecure",
            elf_only=True,
        ),
    ),
    "pico2w-arm": (
        Image("-direct", "rp2350-composite-direct-cyw43-bootstrap-mldsa-experimental"),
        Image("-task", "rp2350-composite-task-cyw43-bootstrap-mldsa-experimental"),
        Image("-dual", "rp2350-composite-cyw43-bootstrap-mldsa-experimental"),
        Image(
            "-tz-secure",
            "rp2350-composite-tz-bootstrap-mldsa-experimental,rp-composite-tz-ble-polling-experimental",
            elf_only=True,
        ),
        Image(
            "-tz-nonsecure",
            "rp-composite-tz-nonsecure-ble",
            binary="pico2w-composite-nonsecure",
            elf_only=True,
        ),
    ),
    "pico2-riscv": (
        Image("", RISCV_COMPOSITE, binary="riscv-composite"),
        Image(
            "-pmp",
            "riscv-pmp-composite-native-3ap-experimental",
            binary="riscv-pmp-product",
        ),
    ),
    "pico2w-riscv": (
        Image(
            "",
            f"{RISCV_COMPOSITE},riscv-composite-cyw43-experimental",
            binary="riscv-composite",
        ),
        Image(
            "-dual",
            f"{RISCV_COMPOSITE},riscv-composite-cyw43-dual-core-experimental",
            binary="riscv-composite",
            quiet=True,
        ),
        Image(
            "-pmp-monitor",
            "riscv-pmp-ble-monitor-3ap-fixed-live-experiment",
            binary="riscv-pmp-product",
            elf_only=True,
            quiet=True,
        ),
        Image(
            "-pmp-user",
            "riscv-pmp-ble-user-3ap-live-experiment",
            binary="riscv-pmp-ble-user",
            elf_only=True,
            quiet=True,
            pmp_user=True,
        ),
    ),
    "rp2350-zero": (Image("", "rp2350-zero-2m-composite"),),
}
INITIALIZATION = Image(
    "-initialize", f"rp-composite-core,{ARM_COMPOSITE},rp-composite-initialize"
)


def verify_uf2(path, family_id, flash_end):
    data = path.read_bytes()
    block_count, remainder = divmod(len(data), 512)
    if not block_count or remainder:
        raise SystemExit(f"{path.name} has an invalid UF2 file size")
    pages = set()
    for number, offset in enumerate(range(0, len(data), 512)):
        start, start2, flags, address, size, index, count, family = struct.unpack_from(
            "<8I", data, offset
        )
        end, = struct.unpack_from("<I", data, offset + 508)
        if (
            (start, start2, end) != (0x0A324655, 0x9E5D5157, 0x0AB16F30)
            or flags != 0x2000
            or family != family_id
            or (index, count) != (number, block_count)
            or size != 256
            or address % 256
            or address in pages
        ):
            raise SystemExit(f"{path.name} has an invalid UF2 block at index {number}")
        if not FLASH_START <= address < address + size <= flash_end:
            raise SystemExit(
                f"{path.name} writes to {address:#010x} outside application flash "
                f"[{FLASH_START:#010x}, {flash_end:#010x})"
            )
        pages.add(address)
    if FLASH_START not in pages:
        raise SystemExit(f"{path.name} has no UF2 block at the start of application flash")
    print(f"Verified {path.name} within application flash ending at {flash_end:#010x}")


def build(image, group, target, port, cargo_dir, output):
    name = f"{group}-3ap{image.suffix}"
    if group == "rp2350-zero":
        name = "rp2350-zero-2m-3ap"
    print(f"Building {name}", flush=True)
    env = os.environ | {"CARGO_TARGET_DIR": str(cargo_dir)}
    if group != "pico2-arm" or image.optimize_size:
        env["CARGO_PROFILE_RELEASE_OPT_LEVEL"] = "z"
    if image.quiet:
        env["DEFMT_LOG"] = "off"
    cargo = [
        "cargo", "+1.98.1", "build", "--release", "--locked",
        "--no-default-features", "--target", target,
        "--bin", image.binary, "--features", image.features,
    ]
    if image.pmp_user:
        # The split PMP user image uses its own memory layout and instruction settings.
        env["RUSTC_BOOTSTRAP"] = "1"
        env["RUSTFLAGS"] = "-C link-arg=--nmagic -C link-arg=-Tmemory.x -C target-feature=-c,-zca"
        cargo += ["-Z", "build-std=core,compiler_builtins"]
    subprocess.run(cargo, cwd=port, env=env, check=True)

    binary = cargo_dir / target / "release" / image.binary
    with tempfile.TemporaryDirectory(dir=output) as temporary:
        staging = Path(temporary)
        elf = staging / f"{name}.elf"
        shutil.copyfile(binary, elf)
        if not image.elf_only:
            family, family_id, flash_end = UF2_LAYOUTS[target]
            if group == "rp2350-zero":
                flash_end = ZERO_FLASH_END
            uf2 = elf.with_suffix(".uf2")
            subprocess.run(
                ["elf2uf2-rs", "convert", "--family", family, str(elf), str(uf2)],
                check=True,
            )
            verify_uf2(uf2, family_id, flash_end)
            uf2.replace(output / uf2.name)
        elf.replace(output / elf.name)


def main():
    parser = argparse.ArgumentParser(description="Build RP2350 three-application firmware images.")
    parser.add_argument("group", choices=IMAGES)
    parser.add_argument(
        "--include-initialization",
        action="store_true",
        help="also build the Pico 2 Arm image for empty-device provisioning",
    )
    args = parser.parse_args()
    images = IMAGES[args.group]
    if args.include_initialization:
        if args.group != "pico2-arm":
            parser.error("--include-initialization requires the pico2-arm group")
        images += (INITIALIZATION,)
    root = Path(__file__).resolve().parents[1]
    target = RISCV if args.group.endswith("-riscv") else ARM
    output = root / "target" / "rp2350-images" / args.group
    output.mkdir(parents=True, exist_ok=True)
    cargo_dir = Path(os.environ.get("CARGO_TARGET_DIR", output / "build")).resolve()
    for image in images:
        build(image, args.group, target, root / "ports" / "rp", cargo_dir, output)
    print(f"Images written to {output}")


if __name__ == "__main__":
    main()
