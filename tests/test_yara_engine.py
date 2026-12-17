import tempfile
import unittest
from pathlib import Path

from scanner.engines import yara


class YaraFileLimitTests(unittest.TestCase):
    def _sparse_file(self, root: Path, name: str, size: int) -> Path:
        path = root / name
        with path.open("wb") as handle:
            handle.truncate(size)
        return path

    def test_release_asset_over_old_100mb_limit_is_included(self):
        with tempfile.TemporaryDirectory(prefix="idol-yara-limit-") as tmp:
            root = Path(tmp)
            path = self._sparse_file(root, "large-release.apk", 150 * 1024 * 1024)
            files, skipped = yara._iter_files(path)
        self.assertEqual(files, [path])
        self.assertEqual(skipped, 0)

    def test_file_over_250mb_limit_is_skipped_explicitly(self):
        with tempfile.TemporaryDirectory(prefix="idol-yara-limit-") as tmp:
            root = Path(tmp)
            path = self._sparse_file(root, "oversized-release.bin", 251 * 1024 * 1024)
            files, skipped = yara._iter_files(path)
        self.assertEqual(files, [])
        self.assertEqual(skipped, 1)


if __name__ == "__main__":
    unittest.main()
