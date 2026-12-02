import contextlib
from hashlib import sha256
import io
import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

import bindelta


def elf_image(bits=64, endian="<", extended=False):
    byte_order = 1 if endian == "<" else 2
    word = "Q" if bits == 64 else "I"
    hdr = endian + "HHI" + word * 3 + "IHHHHHH"
    sh = endian + "II" + word * 4 + "II" + word * 2
    stride = struct.calcsize(sh)
    base = 128
    index = 0xFFFF if extended else 3
    count = 0 if extended else 4
    ident = b"\x7fELF" + bytes([2 if bits == 64 else 1, byte_order, 1]) + bytes(9)
    header = struct.pack(hdr, 2, 62, 1, 0, 0, base, 0, 16 + struct.calcsize(hdr),
                         0, 0, stride, count, index)
    names = b"\0.text\0.bss\0.shstrtab\0"
    prefix = (ident + header).ljust(72, b"\0") + b"ABCD" + names
    entries = [
        (0, 0, 0, 0, 0, 4 if extended else 0, 3 if extended else 0, 0, 0, 0),
        (1, 1, 6, 0, 72, 4, 0, 0, 1, 0),
        (7, 8, 3, 0, 99999, 32, 0, 0, 16, 0),
        (12, 3, 0, 0, 76, len(names), 0, 0, 1, 0),
    ]
    return prefix.ljust(base, b"\0") + b"".join(struct.pack(sh, *entry) for entry in entries)


def pe_image(bits=64):
    start, body = 0x80, 0x200
    optional_size = 240 if bits == 64 else 224
    prefix = bytearray(body)
    prefix[:2] = b"MZ"
    struct.pack_into("<I", prefix, 0x3C, start)
    prefix[start:start + 4] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", prefix, start + 4,
                     0x8664 if bits == 64 else 0x14C, 1, 0, 0, 0, optional_size, 0)
    struct.pack_into("<H", prefix, start + 24, 0x20B if bits == 64 else 0x10B)
    struct.pack_into("<8sIIIIIIHHI", prefix, start + 24 + optional_size,
                     b".text", 3, 0, 4, body, 0, 0, 0, 0, 0x60000020)
    return bytes(prefix) + b"ABCD"


def macho_image(bits=64):
    wide = bits == 64
    header_size, segment_size, stride = (32, 72, 80) if wide else (28, 56, 68)
    length = segment_size + 2 * stride
    pre = bytearray(header_size + length)
    struct.pack_into("<7I", pre, 0, 0xFEEDFACF if wide else 0xFEEDFACE,
                     0x01000007 if wide else 7, 3, 1, 1, length, 0)
    struct.pack_into("<2I", pre, header_size, 0x19 if wide else 1, length)
    struct.pack_into("<I", pre, header_size + segment_size - 8, 2)
    layout = "<16s16sQQ8I" if wide else "<16s16s9I"
    for index, (name, size, offset, flags) in enumerate(
        [(b"__text", 4, len(pre), 0), (b"__bss", 64, 0, 1)]
    ):
        reserved = [0, 0, 0] if wide else [0, 0]
        struct.pack_into(layout, pre, header_size + segment_size + index * stride,
                         name, b"__TEXT", 0, size, offset, 0, 0, 0, flags, *reserved)
    return bytes(pre) + b"ABCD"


class BinaryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)

    def put(self, data, name="binary"):
        path = self.directory / name
        path.write_bytes(data)
        return path

    def test_elf_32_64_and_byte_orders(self):
        for bits in (32, 64):
            for endian in ("<", ">"):
                with self.subTest(bits=bits, endian=endian):
                    result = bindelta.inspect(self.put(elf_image(bits, endian, extended=True)))
                    self.assertEqual((result["format"], result["bits"]), ("ELF", bits))
                    text, bss, _ = result["sections"]
                    self.assertEqual(text["digest"], sha256(b"ABCD").hexdigest())
                    self.assertEqual((bss["name"], bss["size"], bss["digest"]), (".bss", 32, None))

    def test_pe32_and_pe32_plus(self):
        for bits in (32, 64):
            with self.subTest(bits=bits):
                result = bindelta.inspect(self.put(pe_image(bits)))
                self.assertEqual((result["format"], result["bits"]), ("PE", bits))
                section, = result["sections"]
                self.assertEqual((section["size"], section["file_size"]), (3, 4))

    def test_thin_macho_32_and_64(self):
        for bits in (32, 64):
            with self.subTest(bits=bits):
                result = bindelta.inspect(self.put(macho_image(bits)))
                self.assertEqual((result["format"], result["bits"]), ("Mach-O", bits))
                text, bss = result["sections"]
                self.assertEqual(text["name"], "__TEXT,__text")
                self.assertEqual((bss["size"], bss["file_size"]), (64, 0))

    def test_truncation_is_rejected(self):
        for sample in (elf_image(), pe_image(), macho_image()):
            with self.subTest(magic=sample[:4]):
                with self.assertRaises(bindelta.FormatError):
                    bindelta.inspect(self.put(sample[:-1]))

    def test_unsupported_format(self):
        for sample in (b"TEST", b"\xca\xfe\xba\xbe"):
            with self.assertRaises(bindelta.FormatError):
                bindelta.inspect(self.put(sample))

    def test_non_section_change_reported(self):
        sample = pe_image()
        before = bindelta.inspect(self.put(sample))
        after = bindelta.inspect(self.put(sample + b"overlay"))
        report = bindelta.compare(before, after)
        self.assertFalse(report["identical"])
        self.assertEqual(report["changes"], [])

    def test_duplicate_section_names_keep_separate_occurrences(self):
        sample = bindelta.inspect(self.put(pe_image()))
        row, = sample["sections"]
        left = {**sample, "sections": [row, {**row, "size": 21}]}
        right = {**sample, "sections": [{**row, "size": 22}]}
        changes = bindelta.compare(left, right)["changes"]
        self.assertEqual([(x["occurrence"], x["status"]) for x in changes], [(1, "changed"), (2, "removed")])

    def test_json_and_check_exit_code(self):
        sample = pe_image()
        before = self.put(sample, "before")
        after = self.put(sample[:-1] + b"Z", "after")
        with contextlib.redirect_stdout(io.StringIO()) as output:
            result = bindelta.main(["diff", str(before), str(after), "--json", "--check"])
        self.assertEqual(result, 1)
        self.assertEqual(json.loads(output.getvalue())["changes"][0]["name"], ".text")

    def test_ai_unavailable_keeps_exact_report(self):
        path = self.put(pe_image())
        with (patch("bindelta.ai_summary", side_effect=TimeoutError()),
              contextlib.redirect_stdout(io.StringIO()) as output,
              contextlib.redirect_stderr(io.StringIO()) as errors):
            result = bindelta.main(["diff", str(path), str(path), "--json", "--ollama-model", "test"])
        self.assertEqual(result, 0)
        self.assertTrue(json.loads(output.getvalue())["identical"])
        self.assertIn("AI note unavailable", errors.getvalue())

    def test_ai_uses_local_endpoint_and_omits_raw_names(self):
        before = bindelta.inspect(self.put(pe_image()))
        row, = before["sections"]
        after = {**before, "sections": [{**row, "name": "untrusted section name"}]}
        report = bindelta.compare(before, after)
        with patch("bindelta.urllib.request.build_opener") as factory:
            opener = factory.return_value
            opener.open.return_value.__enter__.return_value.read.return_value = b'{"response":"Compare build inputs."}'
            self.assertEqual(bindelta.ai_summary(report, "test-model", 5), "Compare build inputs.")
            request, = opener.open.call_args.args
            self.assertEqual(request.full_url, "http://127.0.0.1:11434/api/generate")
            self.assertNotIn("untrusted section name", request.data.decode())
            self.assertIn("first_30_changes", request.data.decode())


if __name__ == "__main__":
    unittest.main()
