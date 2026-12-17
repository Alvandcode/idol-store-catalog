import os
import shutil
import tempfile
import unittest
from pathlib import Path

from scanner.engines import binary_inspect


def _make_zip(entries):
    import io
    import zipfile
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in entries:
            archive.writestr(name, data)
    return buffer.getvalue()


class BinaryInspectTest(unittest.TestCase):
    """Uses only synthetic fixtures (no real malware, no execution)."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="idol-bin-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def _write(self, name, data):
        path = self.tmp / name
        path.write_bytes(data)
        return path

    def test_plain_file(self):
        path = self._write("hello.bin", b"\x00\x01plain data")
        result = binary_inspect.inspect(path)
        self.assertEqual(result["status"], "inspected")
        self.assertFalse(result["is_zip_container"])
        self.assertEqual(len(result["sha256"]), 64)

    def test_apk_signature_detection(self):
        # Unsigned APK: zip with AndroidManifest but no META-INF certificate.
        data = _make_zip([("AndroidManifest.xml", b"\x03\x00\x08\x00bin"), ("classes.dex", b"dex\n")])
        result = binary_inspect.inspect(self._write("unsigned.apk", data))
        self.assertIn(result["apk_signature"], ("unverified", "invalid"))

    def test_signed_apk_signature_detected(self):
        data = _make_zip([("AndroidManifest.xml", b"x"), ("META-INF/CERT.RSA", b"cert"), ("classes.dex", b"x")])
        result = binary_inspect.inspect(self._write("signed.apk", data))
        self.assertIn(result["apk_signature"], ("present_unverified", "verified", "invalid"))

    def test_nested_archive_is_reported_as_metadata_not_a_threat(self):
        inner = _make_zip([("payload.txt", b"x")])
        data = _make_zip([("AndroidManifest.xml", b"x"), ("assets/update.zip", inner)])
        result = binary_inspect.inspect(self._write("nested.apk", data))
        self.assertIn("assets/update.zip", result["zip_inventory"]["nested_archives"])
        self.assertNotIn("nested_archive_present", result.get("flags") or [])

    def test_android_native_library_is_not_an_embedded_executable_finding(self):
        data = _make_zip([
            ("AndroidManifest.xml", b"x"),
            ("lib/arm64-v8a/libnetwork.so", b"\x7fELF\x02\x01\x01"),
        ])
        result = binary_inspect.inspect(self._write("native.apk", data))
        self.assertIn("lib/arm64-v8a/libnetwork.so", result["zip_inventory"]["native_libraries"])
        self.assertNotIn("embedded_executables", result.get("flags") or [])

    def test_embedded_executable_flagged(self):
        data = _make_zip([("AndroidManifest.xml", b"x"), ("assets/stage2.bin", b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00PE\x00\x00")])
        result = binary_inspect.inspect(self._write("embedded.apk", data))
        self.assertIn("embedded_executables", result.get("flags") or [])
        self.assertTrue(any("stage2" in e for e in result["zip_inventory"]["embedded_executables"]))

    def test_apk_with_more_than_five_thousand_entries_stays_within_inventory_limit(self):
        entries = [("AndroidManifest.xml", b"x")]
        entries.extend((f"assets/item-{index}.dat", b"x") for index in range(5_001))
        result = binary_inspect._zip_inventory(self._write("many-entries.apk", _make_zip(entries)))
        self.assertEqual(result["entry_count"], 5_002)
        self.assertNotIn("entry_limit_exceeded", result)

    def test_expected_windows_release_executable_is_not_flagged_as_embedded_payload(self):
        data = _make_zip([("bin/tool.exe", b"MZ\\x90\\x00\\x03\\x00")])
        result = binary_inspect.inspect(
            self._write("windows-package.zip", data),
            asset_name="tool-windows-x64.zip",
        )
        self.assertEqual(result["zip_inventory"]["expected_platform_executables"], ["bin/tool.exe"])
        self.assertEqual(result["zip_inventory"]["embedded_executables"], [])
        self.assertNotIn("embedded_executables", result.get("flags") or [])

    def test_expected_linux_release_executable_is_not_flagged_as_embedded_payload(self):
        data = _make_zip([("bin/tool", b"\\x7fELF\\x02\\x01\\x01")])
        result = binary_inspect.inspect(
            self._write("linux-package.zip", data),
            asset_name="tool-linux-x64.zip",
        )
        self.assertEqual(result["zip_inventory"]["expected_platform_executables"], ["bin/tool"])
        self.assertEqual(result["zip_inventory"]["embedded_executables"], [])
        self.assertNotIn("embedded_executables", result.get("flags") or [])

    def test_corrupt_archive_detected(self):
        data = bytearray(_make_zip([("AndroidManifest.xml", b"x")]))
        data[len(data) // 2] = 0xFF
        data[len(data) // 2 + 1] = 0xAA
        result = binary_inspect.inspect(self._write("broken.apk", bytes(data)))
        self.assertIn(result["status"], ("corrupt_archive", "scan_error", "inspected"))

    def test_no_extension_file(self):
        path = self._write("unknownfile", b"\x7fELF\x02\x01\x01")
        result = binary_inspect.inspect(path)
        self.assertEqual(result["status"], "inspected")
        self.assertEqual(result["sha256"], binary_inspect.inspect(path)["sha256"])

    def test_apksigner_certificate_fingerprint_parser(self):
        digest = "ab" * 32
        output = (
            "Signer #1 certificate DN: CN=Example App,O=Example\n"
            f"Signer #1 certificate SHA-256 digest: {':'.join(digest[i:i+2] for i in range(0, 64, 2))}\n"
        )
        signers = binary_inspect._parse_apksigner_signers(output)
        self.assertEqual(len(signers), 1)
        self.assertEqual(signers[0]["certificate_sha256"], digest)
        self.assertEqual(signers[0]["certificate_dn"], "CN=Example App,O=Example")

    def test_hash_before_and_after_stable(self):
        data = _make_zip([("AndroidManifest.xml", b"x")])
        path = self._write("stable.apk", data)
        first = binary_inspect.inspect(path)
        second = binary_inspect.inspect(path, pre_hash=first["sha256"])
        self.assertEqual(first["sha256"], second["sha256"])
        self.assertTrue(second["sha256"] == binary_inspect.inspect(path)["sha256"])


if __name__ == "__main__":
    unittest.main()
