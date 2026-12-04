#!/usr/bin/env python3
"""Small adb/uiautomator helper for the Android emulator smoke test."""

import argparse
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

REMOTE_XML = "/sdcard/flare-window.xml"


def adb(*args, check=True):
    return subprocess.run(
        ["adb", *args],
        check=check,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


def dump(path):
    adb("shell", "uiautomator", "dump", REMOTE_XML, check=False)
    result = adb("exec-out", "cat", REMOTE_XML, check=False)
    if result.returncode != 0 or "<hierarchy" not in result.stdout:
        raise RuntimeError(result.stderr.strip() or "uiautomator dump failed")
    Path(path).write_text(result.stdout, encoding="utf-8")
    return ET.fromstring(result.stdout)


def matches(node, needles, contains):
    values = [node.attrib.get("text", ""), node.attrib.get("content-desc", "")]
    for value in values:
        folded_value = value.casefold()
        for needle in needles:
            folded_needle = needle.casefold()
            if (folded_needle in folded_value) if contains else (folded_value == folded_needle):
                return True
    return False


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)

    dump_parser = sub.add_parser("dump")
    dump_parser.add_argument("path", nargs="?", default="emulator-ui.xml")

    tap_parser = sub.add_parser("tap")
    tap_parser.add_argument("text", nargs="+")
    tap_parser.add_argument("--contains", action="store_true")

    has_parser = sub.add_parser("has-text")
    has_parser.add_argument("text", nargs="+")
    has_parser.add_argument("--contains", action="store_true")

    args = parser.parse_args()
    if args.command == "dump":
        dump(args.path)
        return 0

    root = dump("emulator-ui-current.xml")
    node = next((n for n in root.iter("node") if matches(n, args.text, args.contains)), None)
    if node is None:
        return 1
    if args.command == "has-text":
        print(node.attrib.get("text") or node.attrib.get("content-desc") or "")
        return 0

    numbers = [int(value) for value in re.findall(r"\d+", node.attrib["bounds"])]
    if len(numbers) != 4:
        return 1
    x = (numbers[0] + numbers[2]) // 2
    y = (numbers[1] + numbers[3]) // 2
    print(f"tap ({x}, {y}): {node.attrib.get('text') or node.attrib.get('content-desc')}")
    adb("shell", "input", "tap", str(x), str(y))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as error:
        print(f"android-emulator-ui: {error}", file=sys.stderr)
        sys.exit(2)
