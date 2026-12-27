import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from wasm_inspector import MAGIC, inspect, main, uleb


PREAMBLE = MAGIC + (1).to_bytes(4, "little")


def section(section_id, payload=b""):
    return bytes([section_id, len(payload)]) + payload


class WasmInspectorTests(unittest.TestCase):
    def test_uleb128_boundary_values(self):
        self.assertEqual(uleb(b"\x00", 0), (0, 1))
        self.assertEqual(uleb(b"\xff\xff\xff\xff\x0f", 0), (0xFFFFFFFF, 5))

    def test_uleb128_rejects_truncated_and_oversized_values(self):
        for encoded in (b"\x80", b"\x80\x80\x80\x80\x80", b"\xff\xff\xff\xff\x10"):
            with self.subTest(encoded=encoded.hex()):
                with self.assertRaises(ValueError):
                    uleb(encoded, 0)

    def test_truncated_section_length_reports_error(self):
        _, errors = inspect(PREAMBLE + b"\x01\x80")
        self.assertTrue(any("truncated unsigned LEB128" in error for error in errors))

    def test_empty_module(self):
        report, errors = inspect(PREAMBLE)
        self.assertEqual(errors, [])
        self.assertEqual(report["sections"], [])

    def test_custom_section_and_normal_section(self):
        payload = b"\x04nameDATA"
        report, errors = inspect(PREAMBLE + section(0, payload) + section(1, b"\x00"))
        self.assertEqual(errors, [])
        self.assertEqual(report["sections"][0]["customName"], "name")

    def test_magic_version_and_truncation(self):
        self.assertTrue(any("magic" in e for e in inspect(b"bad wasm" + bytes(8))[1]))
        self.assertTrue(any("version" in e for e in inspect(MAGIC + (2).to_bytes(4, "little"))[1]))
        self.assertTrue(any("beyond end" in e for e in inspect(PREAMBLE + b"\x01\x05x")[1]))

    def test_duplicate_and_out_of_order_sections(self):
        errors = inspect(PREAMBLE + section(1) + section(1) + section(2) + section(1))[1]
        self.assertTrue(any("duplicate type" in e for e in errors))
        self.assertTrue(any("out of order" in e for e in errors))

    def test_data_count_order_exception(self):
        self.assertEqual(inspect(PREAMBLE + section(12) + section(10) + section(11))[1], [])

    def test_tag_section_is_named_and_ordered(self):
        report, errors = inspect(PREAMBLE + section(5) + section(13) + section(6))
        self.assertEqual(errors, [])
        self.assertEqual(report["sections"][1]["name"], "tag")

    def test_duplicate_and_out_of_order_tag_sections(self):
        duplicate_errors = inspect(PREAMBLE + section(13) + section(13))[1]
        self.assertTrue(any("duplicate tag" in error for error in duplicate_errors))
        order_errors = inspect(PREAMBLE + section(13) + section(5))[1]
        self.assertTrue(any("memory section appears out of order" in error for error in order_errors))

    def test_unknown_section_ids_are_reported_as_errors(self):
        for section_id in (14, 255):
            with self.subTest(section_id=section_id):
                report, errors = inspect(PREAMBLE + section(section_id))
                self.assertEqual(report["sections"][0]["name"], f"unknown_{section_id}")
                self.assertTrue(any(f"unknown section id {section_id}" in error for error in errors))

    def test_cli_json_and_missing_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "module.wasm"
            path.write_bytes(PREAMBLE)
            with patch("sys.stdout") as output:
                self.assertEqual(main([str(path), "--json"]), 0)
                self.assertTrue(json.loads("".join(call.args[0] for call in output.write.call_args_list))["validStructure"])
            self.assertEqual(main([str(Path(tmp) / "missing.wasm")]), 2)


if __name__ == "__main__":
    unittest.main()
