#!/usr/bin/env python3
"""Build the XIAO MG24 Direct, Task, or physical setup ELF."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from hashlib import file_digest
import os
from pathlib import Path
import shutil
from string import Template
import subprocess
import sys
import tomllib


PORT = Path(__file__).resolve().parent
CONFIG = PORT / "build_config"
GCC = "arm-none-eabi-gcc"
FEATURES = {
    "direct": "composite-ecc-hse-product-offline",
    "task": "composite-rtos-entry-offline,up-physical",
    "setup": "composite-ecc-setup-product-offline",
}
TARGET = "thumbv8m.main-none-eabihf"
BINARY = "mg24_psa_rng_ram"


def check_input(path, expected):
    with path.open("rb") as source:
        actual = file_digest(source, "sha256").hexdigest()
    if actual != expected:
        raise ValueError(f"build input digest mismatch: {path}")


def toolchain_library(cpu, name, spec=None):
    options = [*cpu, f"--specs={spec}"] if spec else cpu
    path = Path(subprocess.check_output(
        [GCC, *options, f"-print-file-name={name}"], text=True
    ).strip())
    if not path.is_file():
        raise ValueError(f"Arm GNU toolchain library unavailable: {name}")
    return path.resolve()


def prepare_inputs(args, plan, out):
    sdk = args.sdk.resolve()
    for entry in (CONFIG / "sdk-files.sha256").read_text().splitlines():
        digest, relative = entry.split("  ", 1)
        check_input(sdk / relative, digest)
    variables = {"port": PORT, "out": out, "sdk": sdk}
    for label, archive in plan["archive"].items():
        relative = Path(archive["path"])
        library = (args.archives.resolve() / relative.name) if args.archives else sdk / relative
        check_input(library, archive["sha256"])
        variables[label] = library
    board = out / "board"
    board.mkdir()
    for name, digest in plan["board"].items():
        header = args.board_include.resolve() / (name + ".h")
        check_input(header, digest)
        shutil.copyfile(header, board / header.name)
    overrides = out / "sdk-overrides"
    overrides.mkdir()
    for name, item in plan["patch"].items():
        source = overrides / name
        shutil.copyfile(sdk / item["source"], source)
        subprocess.run(
            ["patch", "--batch", "--forward", "--fuzz=0", "-p1", "-i", CONFIG / item["file"]],
            cwd=overrides, check=True,
        )
        with source.open("ab") as patched:
            patched.write(b"\n/* Modified by ManeKey for DMA-accessible RAM placement. */\n")
    return variables


def build_c(plan, profile, out, variables, jobs):
    selected = plan["profile"][profile]
    cpu = plan["cpu_flags"]
    objects = out / "objects"

    def resolved(options):
        return [Template(option).substitute(variables) for option in options]

    units = []
    for group in selected["compile"]:
        spec = plan["compile"][group]
        includes = plan["include"].get(spec.get("includes"), ())
        flags = resolved([*plan["c_flags"], *spec["flags"], "-I$port/build_config",
                          *(f"-I{path}" for path in includes)])
        for name, source in plan["source"][spec["sources"]].items():
            target = objects / name
            target.parent.mkdir(parents=True, exist_ok=True)
            units.append([GCC, *cpu, *flags, "-c", *resolved([source]), "-o", target])

    def compile_unit(command):
        subprocess.run(command, check=True)

    with ThreadPoolExecutor(max_workers=jobs) as pool:
        for _ in pool.map(compile_unit, units):
            pass

    for link in selected["link"]:
        spec = plan["link"][link]
        target = objects / spec["output"]
        target.parent.mkdir(parents=True, exist_ok=True)
        args = resolved(spec["args"])
        command = [GCC, *cpu, *args] if spec["tool"] == "gcc" else ["arm-none-eabi-ld", *args]
        subprocess.run([*command, "-o", target], check=True)
    return [objects / name for name in selected["link_objects"]]


def build_rust(args, out, libraries, objects):
    environment = os.environ.copy()
    environment.pop("CARGO_ENCODED_RUSTFLAGS", None)
    environment["RUSTFLAGS"] = ""
    environment["CC_thumbv8m_main_none_eabihf"] = GCC
    environment["CARGO_TARGET_DIR"] = str(out / "target")
    cargo = ["cargo"]
    if args.profile == "task":
        layout = PORT / "ble-task.ld"
        objects += ["--start-group", *libraries, "--end-group"]
    else:
        layout = PORT / "ble-composite.ld"
        environment["CARGO_PROFILE_RELEASE_OPT_LEVEL"] = "z"
        cargo += ["--config", 'profile.release.package.manekey-mg24.opt-level="s"']
        objects += libraries
    cargo += ["rustc", "--locked", "--release", "--target", TARGET,
              "--bin", BINARY, "--features", FEATURES[args.profile]]
    if args.offline:
        cargo.append("--offline")
    cargo += ["--", "-C", "linker=rust-lld", "-C", "link-arg=--nmagic", "-C", f"link-arg=-T{layout}"]
    for item in objects:
        cargo += ["-C", f"link-arg={item}"]
    subprocess.run(cargo, cwd=PORT, env=environment, check=True)
    print(out / "target" / TARGET / "release" / BINARY)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile", choices=FEATURES)
    parser.add_argument("--sdk", required=True, type=Path)
    parser.add_argument("--board-include", required=True, type=Path)
    parser.add_argument("--archives", type=Path, help="separately obtained SDK archives in a flat directory")
    parser.add_argument("--out", required=True, type=Path, help="new build directory")
    parser.add_argument("--offline", action="store_true", help="use Cargo's local dependency cache")
    parser.add_argument("--jobs", type=int, default=4, help="parallel C compiler processes")
    args = parser.parse_args()
    if args.jobs < 1:
        parser.error("--jobs must be positive")

    out = args.out.resolve()
    out.mkdir(parents=True)
    plan = tomllib.loads((CONFIG / "build.toml").read_text())
    variables = prepare_inputs(args, plan, out)
    cpu = plan["cpu_flags"]
    variables["libgcc"] = toolchain_library(cpu, "libgcc.a")
    if args.profile == "task":
        libraries = [
            variables[key] for key in ("bluetooth_host", "bluetooth_controller", "bgcommon", "rail")
        ]
        libraries += [
            toolchain_library(cpu, "libc_nano.a", "nano.specs"),
            toolchain_library(cpu, "libnosys.a", "nosys.specs"),
            variables["libgcc"],
        ]
    else:
        variables["libc"] = toolchain_library(cpu, "libc.a")
        libraries = [variables["libgcc"]]
    objects = build_c(plan, args.profile, out, variables, args.jobs)
    build_rust(args, out, libraries, objects)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
