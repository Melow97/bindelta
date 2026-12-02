"""Read-only section comparison for ELF, PE and thin Mach-O files."""

import argparse
from collections import Counter
from dataclasses import asdict, dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
import stat
import struct
import sys
import urllib.error
import urllib.request

CHUNK = 1024 * 1024
MACH_MAGICS = {
    b"\xce\xfa\xed\xfe": ("<", 32), b"\xfe\xed\xfa\xce": (">", 32),
    b"\xcf\xfa\xed\xfe": ("<", 64), b"\xfe\xed\xfa\xcf": (">", 64),
}
FAT_MAGICS = {b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca", b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca"}


class FormatError(ValueError):
    """The input format is unsupported or structurally invalid."""


@dataclass(frozen=True)
class Section:
    name: str
    kind: int
    flags: int
    size: int
    file_size: int
    digest: str | None


class Binary:
    def __init__(self, stream, size):
        self.stream = stream
        self.size = size

    def check(self, offset, length):
        if offset < 0 or length < 0 or offset + length > self.size:
            raise FormatError("data range lies outside the file")

    def read(self, offset, length):
        self.check(offset, length)
        self.stream.seek(offset)
        data = self.stream.read(length)
        if len(data) != length:
            raise FormatError("file changed or ended while being read")
        return data

    def unpack(self, layout, offset):
        return struct.unpack(layout, self.read(offset, struct.calcsize(layout)))

    def digest(self, offset, length):
        self.check(offset, length)
        self.stream.seek(offset)
        result = sha256()
        while length:
            data = self.stream.read(min(CHUNK, length))
            if not data:
                raise FormatError("file changed or ended while being read")
            length -= len(data)
            result.update(data)
        return result.hexdigest()


def decode_name(raw):
    return raw.split(b"\0", 1)[0].decode("utf-8", errors="surrogateescape")


def elf(binary):
    ident = binary.read(0, 16)
    endian = {1: "<", 2: ">"}.get(ident[5])
    if ident[4] not in (1, 2) or endian is None or ident[6] != 1:
        raise FormatError("unsupported ELF class, byte order or version")
    wide = ident[4] == 2
    word = "Q" if wide else "I"
    header = binary.unpack(endian + "HHI" + word * 3 + "IHHHHHH", 16)
    machine, base, stride, count, string_index = header[1], header[5], *header[10:13]
    if base == 0:
        if count or string_index:
            raise FormatError("ELF section table is missing")
        return "ELF", 64 if wide else 32, machine, endian, []
    layout = endian + "II" + word * 4 + "II" + word * 2
    if stride != struct.calcsize(layout):
        raise FormatError("unexpected ELF section entry size")
    zero = binary.unpack(layout, base)
    count = count or zero[5]
    string_index = zero[6] if string_index == 0xFFFF else string_index
    binary.check(base, count * stride)
    if count < 1 or count > 262144 or string_index >= count:
        raise FormatError("invalid or oversized ELF section table")

    def headers():
        return (binary.unpack(layout, base + i * stride) for i in range(1, count))

    names = b""
    if string_index:
        strings = binary.unpack(layout, base + string_index * stride)
        if strings[1] != 3 or strings[5] > 16 * CHUNK:
            raise FormatError("invalid or oversized ELF section name table")
        names = binary.read(strings[4], strings[5])
    records = []
    for index, row in enumerate(headers(), 1):
        name_index, kind, flags, _, offset, size, *_ = row
        if kind == 0:
            continue
        if not name_index:
            name = f"<section {index}>"
        else:
            end = names.find(b"\0", name_index)
            if end < 0:
                raise FormatError("invalid ELF section name")
            name = decode_name(names[name_index:end])
        records.append((name, kind, flags, size, offset, 0 if kind == 8 else size))
    return "ELF", 64 if wide else 32, machine, endian, records


def pe(binary):
    offset, = binary.unpack("<I", 0x3C)
    if binary.read(offset, 4) != b"PE\0\0":
        raise FormatError("MZ file has no PE signature")
    machine, count, _, _, _, optional_size, _ = binary.unpack("<HHIIIHH", offset + 4)
    if optional_size < 2:
        raise FormatError("PE optional header is missing")
    magic, = binary.unpack("<H", offset + 24)
    bits = {0x10B: 32, 0x20B: 64}.get(magic)
    if bits is None:
        raise FormatError("unsupported PE optional header")
    start = offset + 24 + optional_size
    binary.check(start, count * 40)
    records = []
    for i in range(count):
        name, size, _, raw_size, raw_offset, _, _, _, _, flags = binary.unpack(
            "<8sIIIIIIHHI", start + i * 40
        )
        records.append((decode_name(name) or f"<section {i + 1}>", 0, flags,
                        size, raw_offset, raw_size))
    return "PE", bits, machine, "<", records


def macho(binary, magic):
    endian, bits = MACH_MAGICS[magic]
    wide = bits == 64
    machine, _, _, commands, command_bytes, _ = binary.unpack(endian + "6I", 4)
    offset = 32 if wide else 28
    stop = offset + command_bytes
    binary.check(offset, command_bytes)
    if commands > command_bytes // 8:
        raise FormatError("invalid Mach-O load command count")
    records = []
    for _ in range(commands):
        if offset + 8 > stop:
            raise FormatError("truncated Mach-O load command")
        cmd, length = binary.unpack(endian + "2I", offset)
        if length < 8 or length % 4 or offset + length > stop:
            raise FormatError("invalid Mach-O load command length")
        if cmd == (0x19 if wide else 1):
            segment_size, section_size = (72, 80) if wide else (56, 68)
            if length < segment_size:
                raise FormatError("truncated Mach-O segment")
            count, = binary.unpack(endian + "I", offset + segment_size - 8)
            if segment_size + count * section_size > length:
                raise FormatError("Mach-O sections exceed the segment command")
            for i in range(count):
                pos = offset + segment_size + i * section_size
                layout = "16s16sQQ8I" if wide else "16s16s9I"
                section, segment, _, size, raw_offset, _, _, _, flags, *_ = binary.unpack(
                    endian + layout, pos
                )
                kind = flags & 0xFF
                raw_size = 0 if kind in (1, 0x0C, 0x12) else size
                records.append((f"{decode_name(segment)},{decode_name(section)}", kind, flags,
                                size, raw_offset, raw_size))
        offset += length
    if offset != stop:
        raise FormatError("Mach-O load command sizes do not match header")
    return "Mach-O", bits, machine, endian, records


def inspect(path):
    if not stat.S_ISREG(path.stat().st_mode):
        raise FormatError("expected a regular file")
    with path.open("rb") as stream:
        metadata = os.fstat(stream.fileno())
        binary = Binary(stream, metadata.st_size)
        magic = binary.read(0, 4)
        if magic == b"\x7fELF":
            kind, bits, machine, endian, records = elf(binary)
        elif magic[:2] == b"MZ":
            kind, bits, machine, endian, records = pe(binary)
        elif magic in MACH_MAGICS:
            kind, bits, machine, endian, records = macho(binary, magic)
        elif magic in FAT_MAGICS:
            raise FormatError("universal Mach-O is unsupported; inspect a thin slice")
        else:
            raise FormatError("expected ELF, PE or thin Mach-O")

        spans = sorted((offset, length) for _, _, _, _, offset, length in records if length)
        previous_end = 0
        for offset, length in spans:
            binary.check(offset, length)
            if offset < previous_end:
                raise FormatError("file-backed sections overlap")
            previous_end = offset + length

        sections = [Section(name, section_kind, flags, size, length,
                            binary.digest(offset, length) if length else None)
                    for name, section_kind, flags, size, offset, length in records]
        digest = binary.digest(0, binary.size)
        final = os.fstat(stream.fileno())
        if (metadata.st_size, metadata.st_mtime_ns) != (final.st_size, final.st_mtime_ns):
            raise FormatError("file changed while being read")
        return {
            "format": kind, "bits": bits, "machine": machine,
            "byte_order": "little" if endian == "<" else "big",
            "bytes": binary.size, "sha256": digest,
            "sections": [asdict(section) for section in sections],
        }


def index_sections(sections):
    occurrences = Counter()
    result = {}
    for section in sections:
        name = section["name"]
        occurrences[name] += 1
        result[name, occurrences[name]] = section
    return result


def compare(before, after):
    left = index_sections(before["sections"])
    right = index_sections(after["sections"])
    changes = []
    for key in sorted(left.keys() | right.keys()):
        old, new = left.get(key), right.get(key)
        if old == new:
            continue
        status = "added" if old is None else "removed" if new is None else "changed"
        changes.append({"name": key[0], "occurrence": key[1],
                        "status": status, "before": old, "after": new})
    return {
        "identical": before["sha256"] == after["sha256"],
        "before": {k: v for k, v in before.items() if k != "sections"},
        "after": {k: v for k, v in after.items() if k != "sections"},
        "changes": changes,
    }


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def ai_summary(report, model, timeout):
    # Section names can be untrusted text. Pass ordinal IDs and numeric metadata only.
    changes = [{"id": i, "status": row["status"],
                "before_size": (row["before"] or {}).get("size"),
                "after_size": (row["after"] or {}).get("size")}
               for i, row in enumerate(report["changes"][:30], 1)]
    evidence = {"identical": report["identical"], "total": len(report["changes"]),
                "before_format": report["before"]["format"],
                "after_format": report["after"]["format"], "first_30_changes": changes}
    payload = {
        "model": model, "stream": False,
        "system": ("Write a short release investigation note based on the provided measurements. "
                   "State observations and suggest verification steps. Do not infer root cause, "
                   "runtime behaviour or security impact. Cite change IDs if relevant."),
        "prompt": json.dumps(evidence), "options": {"temperature": 0, "num_predict": 200},
    }
    request = urllib.request.Request("http://127.0.0.1:11434/api/generate",
                                     data=json.dumps(payload).encode(),
                                     headers={"Content-Type": "application/json"})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    with opener.open(request, timeout=timeout) as response:
        body = response.read(CHUNK + 1)
    if len(body) > CHUNK:
        raise ValueError("Ollama response too large")
    result = json.loads(body)
    if not isinstance(result, dict) or not isinstance(result.get("response"), str):
        raise ValueError("Ollama response did not contain text")
    return result["response"].strip()


def print_delta(data):
    before, after = data["before"], data["after"]
    print(f"{before['format']} {before['bits']}-bit / {before['bytes']} B"
          f"  ->  {after['format']} {after['bits']}-bit / {after['bytes']} B")
    if data["identical"]:
        print("Files are byte-identical.")
    elif not data["changes"]:
        print("File bytes differ. No named-section difference detected.")
    else:
        print(f"{len(data['changes'])} section differences")
    for row in data["changes"]:
        old, new = row["before"], row["after"]
        old_size = old["size"] if old else "–"
        new_size = new["size"] if new else "–"
        print(f"{row['status']:8} {ascii(row['name'])} #{row['occurrence']}  {old_size} -> {new_size} B")
    if data.get("ai_summary"):
        # Escape terminal control characters while keeping normal lines readable.
        note = "".join(c if c.isprintable() or c in "\n\t" else f"\\x{ord(c):02x}"
                       for c in data["ai_summary"])
        print("\nAI investigation note (review against the report)\n" + note)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    view = commands.add_parser("inspect", help="show file and section metadata")
    view.add_argument("file", type=Path)
    diff = commands.add_parser("diff", help="compare two builds")
    diff.add_argument("before", type=Path)
    diff.add_argument("after", type=Path)
    diff.add_argument("--check", action="store_true", help="return 1 if file bytes differ")
    diff.add_argument("--ollama-model", help="optionally draft a local AI triage note")
    for command in (view, diff):
        command.add_argument("--json", action="store_true", help="emit structured JSON")
    args = parser.parse_args(argv)
    try:
        if args.command == "inspect":
            data = inspect(args.file)
            if args.json:
                print(json.dumps(data, indent=2))
            else:
                print(f"{data['format']} {data['bits']}-bit, {data['byte_order']}-endian, "
                      f"machine {data['machine']}, {data['bytes']} bytes")
                for row in data["sections"]:
                    print(f"{ascii(row['name']):34} {row['size']:>8} B "
                          f"({row['file_size']} on disk)  {(row['digest'] or '—')[:12]}")
            return 0
        data = compare(inspect(args.before), inspect(args.after))
    except (OSError, FormatError) as error:
        print(f"bindelta: {error}", file=sys.stderr)
        return 2
    if args.ollama_model:
        try:
            data["ai_summary"] = ai_summary(data, args.ollama_model, timeout=20)
        except (OSError, ValueError, UnicodeError) as error:
            print(f"bindelta: AI note unavailable ({error})", file=sys.stderr)
    if args.json:
        print(json.dumps(data, indent=2))
    else:
        print_delta(data)
    return int(args.check and not data["identical"])


if __name__ == "__main__":
    raise SystemExit(main())
