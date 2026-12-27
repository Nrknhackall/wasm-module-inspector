"""Inspect WebAssembly module headers and section boundaries without execution."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

MAGIC = b"\x00asm"
SECTION_NAMES = {
    0: "custom",
    1: "type",
    2: "import",
    3: "function",
    4: "table",
    5: "memory",
    6: "global",
    7: "export",
    8: "start",
    9: "element",
    10: "code",
    11: "data",
    12: "data_count",
    13: "tag",
}
ORDER = {
    1: 1,
    2: 2,
    3: 3,
    4: 4,
    5: 5,
    13: 6,
    6: 7,
    7: 8,
    8: 9,
    9: 10,
    12: 11,
    10: 12,
    11: 13,
}


def uleb(data: bytes, offset: int) -> tuple[int, int]:
    value = 0
    for index in range(5):
        if offset >= len(data):
            raise ValueError("truncated unsigned LEB128 value")
        byte = data[offset]
        offset += 1
        if index == 4 and byte & 0xF0:
            raise ValueError("unsigned LEB128 value exceeds u32")
        value |= (byte & 0x7F) << (7 * index)
        if not byte & 0x80:
            return value, offset
    raise ValueError("unsigned LEB128 value exceeds five bytes")


def inspect(data: bytes) -> tuple[dict[str, object] | None, list[str]]:
    errors: list[str] = []
    if len(data) < 8:
        return None, ["module is shorter than the 8-byte preamble"]
    if data[:4] != MAGIC:
        return None, ["invalid WebAssembly magic; expected 00 61 73 6d"]
    version = int.from_bytes(data[4:8], "little")
    if version != 1:
        return {"version": version, "sections": []}, [f"unsupported binary version: {version}"]
    sections: list[dict[str, object]] = []
    seen: set[int] = set()
    previous_order = 0
    offset = 8
    while offset < len(data):
        section_offset = offset
        section_id = data[offset]
        offset += 1
        try:
            length, payload_start = uleb(data, offset)
        except ValueError as exc:
            errors.append(f"section at byte {section_offset}: {exc}")
            break
        end = payload_start + length
        if end > len(data):
            errors.append(f"section at byte {section_offset} declares {length} payload bytes beyond end of file")
            break
        name = SECTION_NAMES.get(section_id, f"unknown_{section_id}")
        if section_id not in SECTION_NAMES:
            errors.append(f"unknown section id {section_id} at byte {section_offset}")
        if section_id in SECTION_NAMES and section_id != 0:
            if section_id in seen:
                errors.append(f"duplicate {name} section at byte {section_offset}")
            seen.add(section_id)
            order = ORDER.get(section_id)
            if order is not None and order < previous_order:
                errors.append(f"{name} section appears out of order")
            if order is not None:
                previous_order = max(previous_order, order)
        item: dict[str, object] = {"id": section_id, "name": name, "offset": section_offset, "payloadBytes": length}
        if section_id == 0:
            try:
                name_size, name_start = uleb(data[:end], payload_start)
                name_end = name_start + name_size
                if name_end > end:
                    errors.append(f"custom section at byte {section_offset} has a truncated name")
                else:
                    item["customName"] = data[name_start:name_end].decode("utf-8")
            except (ValueError, UnicodeDecodeError) as exc:
                errors.append(f"custom section at byte {section_offset} has an invalid name: {exc}")
        sections.append(item)
        offset = end
    return {"version": version, "sections": sections, "fileBytes": len(data)}, errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Inspect WebAssembly magic/version and section boundaries; never executes modules.")
    parser.add_argument("file", type=Path)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        data = args.file.read_bytes()
    except OSError as exc:
        print(f"ERROR: cannot read module: {exc}", file=sys.stderr)
        return 2
    report, errors = inspect(data)
    if args.json:
        print(json.dumps({"module": report, "errors": errors, "validStructure": not errors}, ensure_ascii=False, indent=2))
    elif errors:
        for error in errors:
            print(f"ERROR: {error}")
    else:
        print(f"OK: WebAssembly v{report['version']} module with {len(report['sections'])} sections")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
