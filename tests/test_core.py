import tempfile
import unittest
from pathlib import Path

from classifier import CAUTION, KEEP, SAFE, classify_file, classify_results
from scanner import ScanItem, ScanResult, dir_size_and_scan, find_duplicates


class TestClassifier(unittest.TestCase):
    def test_system_files_are_keep(self) -> None:
        item = ScanItem(path=r"C:\pagefile.sys", size_bytes=8 * 1024**3, kind="file")
        res = classify_file(item)
        self.assertEqual(res.safety, KEEP)

    def test_temp_and_logs_are_safe(self) -> None:
        log_item = ScanItem(path=r"C:\Users\test\Desktop\Bootlog.pml", size_bytes=1024**3, kind="file")
        temp_item = ScanItem(path=r"C:\Users\test\AppData\Local\Temp\big.tmp", size_bytes=1024**3, kind="file")
        self.assertEqual(classify_file(log_item).safety, SAFE)
        self.assertEqual(classify_file(temp_item).safety, SAFE)

    def test_vhdx_and_models_are_caution(self) -> None:
        vhdx = ScanItem(path=r"C:\Users\test\docker_data.vhdx", size_bytes=10 * 1024**3, kind="file")
        gguf = ScanItem(path=r"C:\Users\test\Downloads\model.gguf", size_bytes=2 * 1024**3, kind="file")
        self.assertEqual(classify_file(vhdx).safety, CAUTION)
        self.assertEqual(classify_file(gguf).safety, CAUTION)

    def test_classify_results_groups_known_targets(self) -> None:
        scan = ScanResult(
            drive="C:\\",
            total_bytes=100,
            used_bytes=50,
            free_bytes=50,
            known_targets=[
                ScanItem(path=r"C:\Users\test\AppData\Local\Temp", size_bytes=1024**3, kind="dir", label="user_temp"),
                ScanItem(path=r"C:\Users\test\AppData\Local\Docker", size_bytes=2 * 1024**3, kind="dir", label="docker"),
            ],
        )
        grouped = classify_results(scan)
        self.assertEqual(len(grouped[SAFE]), 1)
        self.assertEqual(len(grouped[CAUTION]), 1)


class TestScanner(unittest.TestCase):
    def test_dir_size_and_duplicates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            payload_a = b"A" * (2 * 1024 * 1024)
            payload_b = b"B" * (2 * 1024 * 1024)
            (root / "file1.bin").write_bytes(payload_a)
            (root / "sub").mkdir()
            (root / "sub" / "file1_copy.bin").write_bytes(payload_a)
            (root / "unique.bin").write_bytes(payload_b)

            large: list[ScanItem] = []
            cache: dict[str, int] = {}
            total = dir_size_and_scan(str(root), 1024 * 1024, large, dir_cache=cache)
            self.assertEqual(total, 6 * 1024 * 1024)
            self.assertEqual(len(large), 3)

            dups = find_duplicates(str(root), min_mb=1)
            self.assertEqual(len(dups), 1)
            self.assertEqual(len(dups[0]), 2)


if __name__ == "__main__":
    unittest.main()
