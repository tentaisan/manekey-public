#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Register the initial PINs for an empty ManeKey OpenPGP Card."""

import argparse
from array import array
import getpass
import sys
import time
import warnings

import usb.core
import usb.util


STATUS = ("idle", "queued", "awaiting physical confirmation", "complete", "denied", "failed")
USB_TIMEOUT_MS = 5000


def status(device):
    response = device.ctrl_transfer(0xC0, 0x51, 2, 0, 2, timeout=USB_TIMEOUT_MS)
    if len(response) != 2 or response[0] != 1 or response[1] >= len(STATUS):
        raise ValueError("invalid OpenPGP setup response")
    return response[1]


def wipe(data):
    for index in range(len(data)):
        data[index] = 0


def read_pin(label, minimum):
    pin = getpass.getpass(f"{label}: ")
    if pin != getpass.getpass(f"Confirm {label}: "):
        raise ValueError(f"{label} entries differ")
    data = array("B", pin.encode("utf-8"))
    if not minimum <= len(data) <= 127:
        wipe(data)
        raise ValueError(f"{label} must be {minimum} to 127 bytes")
    return data


def initialize(device):
    if not sys.stdin.isatty():
        raise ValueError("PIN entry requires an interactive terminal")
    if status(device) in (1, 2):
        raise ValueError("an OpenPGP setup request is already pending")

    user_pin, admin_pin, payload = array("B"), array("B"), array("B")
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            user_pin = read_pin("User PIN", 6)
            admin_pin = read_pin("Admin PIN", 8)
        if user_pin == admin_pin:
            raise ValueError("use different User and Admin PINs")
        if status(device) in (1, 2):
            raise ValueError("an OpenPGP setup request is already pending")
        payload.extend((len(user_pin), len(admin_pin)))
        payload.extend(user_pin)
        payload.extend(admin_pin)
        sent = device.ctrl_transfer(0x40, 0x50, 0x0201, 0, payload, timeout=USB_TIMEOUT_MS)
        if sent != len(payload):
            raise ValueError("short OpenPGP setup request")
    finally:
        for buffer in (user_pin, admin_pin, payload):
            wipe(buffer)

    prompted = False
    deadline = time.monotonic() + 70
    while time.monotonic() < deadline:
        state = status(device)
        if state == 3:
            print("OpenPGP PIN setup complete.")
            return
        if state not in (1, 2):
            raise ValueError(f"OpenPGP PIN setup ended: {STATUS[state]}")
        if state == 2 and not prompted:
            print("Confirm on the device when it signals a pending request.", flush=True)
            prompted = True
        time.sleep(0.1)
    raise ValueError("OpenPGP setup confirmation timed out")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--initialize", action="store_true", help="set PINs after physical confirmation")
    args = parser.parse_args()

    devices = list(usb.core.find(find_all=True, idVendor=0xCAFE, idProduct=0x4014))
    if len(devices) != 1:
        raise ValueError("connect exactly one ManeKey Composite device (cafe:4014)")
    device = devices[0]
    try:
        if args.initialize:
            initialize(device)
        else:
            print(f"OpenPGP setup request: {STATUS[status(device)]}")
    finally:
        usb.util.dispose_resources(device)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, usb.core.USBError, getpass.GetPassWarning) as error:
        sys.exit(str(error))
