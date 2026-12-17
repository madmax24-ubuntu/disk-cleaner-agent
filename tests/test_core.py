import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import agent
import deleter
import scanner
import win_tweaks
from classifier import CAUTION, KEEP, SAFE, classify_file, classify_results
from scanner import ScanItem, ScanResult, dir_size_and_scan, find_duplicates, get_allocated_size


class TestClassifier(unittest.TestCase):
    def test_system_files_and_critical_dirs_are_keep(self) -> None:
        for p in [
            r"C:\pagefile.sys",
            r"C:\hiberfil.sys",
            r"C:\Windows\System32\debug.log",
            r"C:\Program Files\App\cache.tmp",
            r"C:\Program Files (x86)\Game\crash.dmp",
            r"C:\ProgramData\Vendor\backup.bak",
        ]:
            res = classify_file(ScanItem(path=p, size_bytes=1024**3, kind="file"))
            self.assertEqual(res.safety, KEEP, msg=f"Expected KEEP for {p}")

    def test_extensions_outside_temp_are_caution(self) -> None:
        for ext in (".log", ".pml", ".dmp", ".tmp", ".bak", ".xyz"):
            p = rf"C:\Users\test\Desktop\file{ext}"
            res = classify_file(ScanItem(path=p, size_bytes=1024**3, kind="file"))
            self.assertEqual(res.safety, CAUTION, msg=f"Expected CAUTION for {p}")

    def test_temp_and_recycle_bin_are_safe(self) -> None:
        rb = ScanItem(path=r"D:\$Recycle.Bin\S-1-5-21\old.tmp", size_bytes=1024**3, kind="file")
        tmp = ScanItem(path=r"C:\Users\test\AppData\Local\Temp\big.tmp", size_bytes=1024**3, kind="file")
        self.assertEqual(classify_file(rb).safety, SAFE)
        self.assertEqual(classify_file(tmp).safety, SAFE)

    def test_vhdx_and_models_are_caution(self) -> None:
        vhdx = ScanItem(path=r"C:\Users\test\docker_data.vhdx", size_bytes=10 * 1024**3, kind="file")
        gguf = ScanItem(path=r"C:\Users\test\Downloads\model.gguf", size_bytes=2 * 1024**3, kind="file")
        st = ScanItem(path=r"C:\Users\test\Downloads\model.safetensors", size_bytes=2 * 1024**3, kind="file")
        self.assertEqual(classify_file(vhdx).safety, CAUTION)
        self.assertEqual(classify_file(gguf).safety, CAUTION)
        self.assertEqual(classify_file(st).safety, CAUTION)

    def test_dot_cache_is_caution(self) -> None:
        scan = ScanResult(
            drive="C:\\",
            total_bytes=100,
            used_bytes=50,
            free_bytes=50,
            known_targets=[
                ScanItem(path=r"C:\Users\test\.cache", size_bytes=1024**3, kind="dir", label="dot_cache"),
                ScanItem(path=r"C:\Users\test\AppData\Local\Temp", size_bytes=1024**3, kind="dir", label="user_temp"),
            ],
        )
        grouped = classify_results(scan)
        self.assertEqual(len(grouped[SAFE]), 1)
        self.assertEqual(len(grouped[CAUTION]), 1)
        self.assertEqual(grouped[CAUTION][0].category, "Пользовательский .cache")

    def test_nested_files_excluded_and_win_update_caution(self) -> None:
        scan = ScanResult(
            drive="C:\\",
            total_bytes=100,
            used_bytes=50,
            free_bytes=50,
            known_targets=[
                ScanItem(path=r"C:\Users\test\AppData\Local\Temp", size_bytes=8 * 1024**3, kind="dir", label="user_temp"),
                ScanItem(path=r"C:\$Recycle.Bin", size_bytes=2 * 1024**3, kind="dir", label="recycle_bin"),
                ScanItem(path=r"C:\Windows\SoftwareDistribution\Download", size_bytes=1024**3, kind="dir", label="win_update"),
            ],
            large_files=[
                ScanItem(path=r"C:\Users\test\AppData\Local\Temp\bigfile.tmp", size_bytes=3 * 1024**3, kind="file"),
                ScanItem(path=r"C:\$Recycle.Bin\S-1-5-21\deleted.gguf", size_bytes=1024**3, kind="file"),
                ScanItem(path=r"C:\Users\test\Desktop\outside.iso", size_bytes=1024**3, kind="file"),
            ],
        )
        grouped = classify_results(scan)
        safe_paths = {x.path for x in grouped[SAFE]}
        caution_paths = {x.path for x in grouped[CAUTION]}
        self.assertEqual(safe_paths, {r"C:\Users\test\AppData\Local\Temp", r"C:\$Recycle.Bin"})
        self.assertEqual(
            caution_paths,
            {r"C:\Windows\SoftwareDistribution\Download", r"C:\Users\test\Desktop\outside.iso"},
        )
        wu = [x for x in grouped[CAUTION] if "Download" in x.path][0]
        self.assertFalse(wu.auto_cleanable)


class TestDeleter(unittest.TestCase):
    def test_keep_and_protected_paths_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "test.bin"
            f.write_bytes(b"123")
            res_keep = deleter.delete_path(str(f), KEEP)
            self.assertEqual(res_keep.status, "blocked")
            self.assertTrue(f.exists())

        self.assertTrue(deleter.is_protected_path("C:\\"))
        self.assertTrue(deleter.is_protected_path(r"C:\Windows\System32\cmd.exe"))
        self.assertEqual(deleter.delete_path("C:\\", SAFE).status, "blocked")

    def test_recycle_bin_default_and_abort_handling(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "sample.bin"
            f.write_bytes(b"abc")

            with patch("deleter.send_to_recycle_bin") as mock_rb:
                res = deleter.delete_path(str(f), SAFE, permanent=False)
                self.assertEqual(res.status, "recycled")
                mock_rb.assert_called_once_with(os.path.normpath(str(f)))

            with patch("deleter.send_to_recycle_bin", side_effect=OSError("Операция отменена")):
                res_err = deleter.delete_path(str(f), CAUTION, permanent=False)
                self.assertEqual(res_err.status, "error")
                self.assertIn("отменена", res_err.error)

    def test_dir_requires_explicit_consent_and_permanent_delete(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sub = Path(tmp) / "folder"
            sub.mkdir()
            (sub / "a.txt").write_text("hi", encoding="utf-8")

            blocked = deleter.delete_path(str(sub), SAFE, permanent=True, allow_dir_delete=False)
            self.assertEqual(blocked.status, "blocked")
            self.assertTrue(sub.exists())

            deleted = deleter.delete_path(str(sub), SAFE, permanent=True, allow_dir_delete=True)
            self.assertEqual(deleted.status, "deleted")
            self.assertFalse(sub.exists())

    def test_temp_clears_contents_and_skips_locked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            temp_dir = Path(tmp) / "AppData" / "Local" / "Temp"
            temp_dir.mkdir(parents=True)
            f1 = temp_dir / "ok.tmp"
            f2 = temp_dir / "locked.tmp"
            f1.write_bytes(b"1")
            f2.write_bytes(b"2")

            def fake_rb(p: str) -> None:
                if p.endswith("locked.tmp"):
                    raise OSError("Файл занят")
                os.remove(p)

            with patch("deleter.send_to_recycle_bin", side_effect=fake_rb):
                res = deleter.delete_path(str(temp_dir), SAFE, permanent=False)
                self.assertEqual(res.status, "partial")
                self.assertEqual(res.deleted_count, 1)
                self.assertEqual(res.skipped_count, 1)
                self.assertTrue(temp_dir.exists())

    def test_temp_all_recycled_returns_recycled_status(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            temp_dir = Path(tmp) / "AppData" / "Local" / "Temp"
            temp_dir.mkdir(parents=True)
            (temp_dir / "a.tmp").write_bytes(b"1")
            with patch("deleter.send_to_recycle_bin", side_effect=lambda p: os.remove(p)):
                res = deleter.delete_path(str(temp_dir), SAFE, permanent=False)
                self.assertEqual(res.status, "recycled")
                self.assertEqual(res.deleted_count, 1)

    def test_reparse_point_attribute_blocks_deletion(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "junction_dir"
            target.mkdir()
            fake_stat = type("Stat", (), {"st_file_attributes": deleter.FILE_ATTRIBUTE_REPARSE_POINT})()
            with patch("deleter.os.lstat", return_value=fake_stat):
                res = deleter.delete_path(str(target), SAFE, permanent=False, allow_dir_delete=True)
                self.assertEqual(res.status, "blocked")

    def test_is_root_recycle_bin_only_matches_drive_root(self) -> None:
        self.assertTrue(deleter.is_root_recycle_bin(r"C:\$Recycle.Bin"))
        self.assertTrue(deleter.is_root_recycle_bin(r"D:\$Recycle.Bin"))
        self.assertFalse(deleter.is_root_recycle_bin(r"C:\Users\foo\$Recycle.Bin"))

    def test_permanent_delete_verifies_object_removed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sub = Path(tmp) / "still_there"
            sub.mkdir()
            with patch("deleter.shutil.rmtree"):
                res = deleter.delete_path(str(sub), SAFE, permanent=True, allow_dir_delete=True)
                self.assertEqual(res.status, "error")
                self.assertIn("остался", res.error)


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
            skipped: list[tuple[str, str]] = []
            total = dir_size_and_scan(str(root), 1024 * 1024, large, dir_cache=cache, skipped_dirs=skipped)
            self.assertEqual(total, 6 * 1024 * 1024)
            self.assertEqual(len(large), 3)
            self.assertEqual(skipped, [])

            dups = find_duplicates(str(root), min_mb=1, skipped_dirs=skipped)
            self.assertEqual(len(dups), 1)
            self.assertEqual(len(dups[0]), 2)

    def test_reparse_point_root_is_skipped(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            skipped: list[tuple[str, str]] = []
            with patch("scanner.is_reparse_point_path", return_value=True):
                sz = dir_size_and_scan(tmp, 1024, [], skipped_dirs=skipped)
                dups = find_duplicates(tmp, min_mb=1, skipped_dirs=skipped)
            self.assertEqual(sz, 0)
            self.assertEqual(dups, [])
            self.assertEqual(len(skipped), 2)

    def test_boundary_check_blocks_outside_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "inner")
            outside = os.path.join(tmp, "outside", "file.bin")
            self.assertFalse(scanner._is_within_root(os.path.realpath(root), outside))

    def test_allocated_size_for_sparse_vhdx(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "disk.vhdx"
            p.write_bytes(b"\x00" * 4096)
            actual = get_allocated_size(str(p), 999999)
            self.assertGreaterEqual(actual, 0)


class TestWinTweaksAudit(unittest.TestCase):
    def test_dynamic_windir_and_wuauserv_handling(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            win_dir = Path(tmp) / "Windows"
            dl_dir = win_dir / "SoftwareDistribution" / "Download"
            dl_dir.mkdir(parents=True)
            (dl_dir / "pkg.cab").write_bytes(b"123")

            env = {
                "SystemDrive": "D:",
                "WINDIR": str(win_dir),
                "ProgramData": str(Path(tmp) / "ProgramData"),
                "LOCALAPPDATA": str(Path(tmp) / "LocalAppData"),
            }
            with patch.dict(os.environ, env, clear=False):
                with patch("win_tweaks._get_service_state", return_value="stopped") as mock_svc, patch(
                    "win_tweaks._run_cmd", return_value=(0, "")
                ) as mock_cmd:
                    msg = win_tweaks.run_win_clean_task("win_update")
                    mock_svc.assert_called_once_with("wuauserv")
                    mock_cmd.assert_not_called()
                    self.assertIn("удалено 1", msg)
                    self.assertFalse((dl_dir / "pkg.cab").exists())

                with patch("win_tweaks._get_service_state", return_value="error"):
                    err_msg = win_tweaks.run_win_clean_task("win_update")
                    self.assertIn("прервана", err_msg)

                with patch("win_tweaks._get_service_state", return_value="running"), patch(
                    "win_tweaks._run_cmd", side_effect=[(0, ""), (1, "start failed")]
                ):
                    restart_msg = win_tweaks.run_win_clean_task("win_update")
                    self.assertIn("не удалось запустить wuauserv", restart_msg)

    def test_agent_flush_stdin_exists(self) -> None:
        self.assertTrue(callable(agent._flush_stdin))

    def test_broken_reg_aborts_if_backup_fails(self) -> None:
        with patch("win_tweaks._scan_broken_registry_paths", return_value=[(r"Software\Test", r"C:\missing.exe")]), patch(
            "win_tweaks._run_cmd", return_value=(1, "access denied")
        ), patch("win_tweaks.winreg.OpenKey") as mock_open:
            msg = win_tweaks.run_win_clean_task("broken_reg")
            self.assertIn("отменена", msg)
            mock_open.assert_not_called()

    def test_driver_grouping_by_original_name_and_numeric_version(self) -> None:
        sample = (
            "Published Name: oem1.inf\n"
            "Original Name: nv_disp.inf\n"
            "Provider Name: NVIDIA\n"
            "Class Name: Display\n"
            "Driver Version: 01/01/2024 9.0.10.0\n\n"
            "Published Name: oem2.inf\n"
            "Original Name: nv_disp.inf\n"
            "Provider Name: NVIDIA\n"
            "Class Name: Display\n"
            "Driver Version: 01/01/2025 10.0.2.0\n\n"
            "Published Name: oem3.inf\n"
            "Original Name: nv_audio.inf\n"
            "Provider Name: NVIDIA\n"
            "Class Name: Display\n"
            "Driver Version: 01/01/2023 1.0.0.1\n"
        )
        with patch("win_tweaks._run_cmd", return_value=(0, sample)):
            old = win_tweaks._count_old_oem_drivers()
            self.assertEqual(len(old), 1)
            self.assertEqual(old[0][0], "oem1.inf")

    def test_driver_skips_group_when_version_unparsed(self) -> None:
        sample = (
            "Published Name: oem1.inf\n"
            "Original Name: nv_disp.inf\n"
            "Provider Name: NVIDIA\n"
            "Class Name: Display\n"
            "Driver Version: unknown\n\n"
            "Published Name: oem2.inf\n"
            "Original Name: nv_disp.inf\n"
            "Provider Name: NVIDIA\n"
            "Class Name: Display\n"
            "Driver Version: 01/01/2025 10.0.2.0\n"
        )
        with patch("win_tweaks._run_cmd", return_value=(0, sample)):
            old = win_tweaks._count_old_oem_drivers()
            self.assertEqual(old, [])

    def test_security_tweaks_list_and_mocked_apply(self) -> None:
        sec = win_tweaks.get_security_tweaks()
        self.assertEqual(
            [t.key for t in sec],
            ["defender_off", "firewall_off", "uac_off", "telemetry_full_off", "updates_full_off", "bloat_components_off"],
        )

        with tempfile.TemporaryDirectory() as tmp:
            state_file = Path(tmp) / "backups" / "tweaks_state.json"
            reg_store: dict[tuple[str, str, str], tuple[int, object]] = {
                ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA"): (4, 1),
                ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "ConsentPromptBehaviorAdmin"): (4, 2),
                ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "PromptOnSecureDesktop"): (4, 0),
            }

            def fake_capture(r: str, s: str, n: str) -> dict:
                if (r, s, n) in reg_store:
                    rt, val = reg_store[(r, s, n)]
                    return {"root": r, "subkey": s, "name": n, "exists": True, "reg_type": rt, "value": val}
                return {"root": r, "subkey": s, "name": n, "exists": False, "reg_type": None, "value": None}

            def fake_restore(entry: dict):
                key_t = (entry["root"], entry["subkey"], entry["name"])
                if not entry["exists"]:
                    reg_store.pop(key_t, None)
                else:
                    reg_store[key_t] = (entry["reg_type"], entry["value"])
                return None

            def fake_write_dword(root: int, subkey: str, name: str, value: int) -> None:
                rname = "HKLM" if root == win_tweaks.winreg.HKEY_LOCAL_MACHINE else "HKCU"
                reg_store[(rname, subkey, name)] = (4, int(value))

            with patch("win_tweaks._state_backup_path", return_value=state_file), patch(
                "win_tweaks._capture_reg_entry", side_effect=fake_capture
            ), patch("win_tweaks._restore_reg_entry", side_effect=fake_restore), patch(
                "win_tweaks._reg_write_dword", side_effect=fake_write_dword
            ):
                msg_on = win_tweaks.apply_security_tweak("uac_off", True)
                self.assertIn("отключён", msg_on)
                self.assertEqual(
                    reg_store[("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "ConsentPromptBehaviorAdmin")],
                    (4, 0),
                )
                self.assertTrue(state_file.exists())

                msg_off = win_tweaks.apply_security_tweak("uac_off", False)
                self.assertIn("восстановлено", msg_off)
                self.assertEqual(
                    reg_store[("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "ConsentPromptBehaviorAdmin")],
                    (4, 2),
                )
                self.assertEqual(
                    reg_store[("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "PromptOnSecureDesktop")],
                    (4, 0),
                )

    def test_firewall_and_service_exact_rollback_and_partial_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_file = Path(tmp) / "backups" / "tweaks_state.json"

            with patch("win_tweaks._state_backup_path", return_value=state_file), patch(
                "win_tweaks._capture_firewall_profiles",
                return_value={"domain": True, "private": False, "public": True},
            ), patch("win_tweaks._run_cmd", return_value=(0, "")) as mock_cmd:
                msg_fw = win_tweaks.apply_security_tweak("firewall_off", True)
                self.assertIn("отключён", msg_fw)

                msg_fw_rb = win_tweaks.apply_security_tweak("firewall_off", False)
                self.assertIn("восстановлено", msg_fw_rb)
                mock_cmd.assert_any_call(["netsh", "advfirewall", "set", "domainprofile", "state", "on"])
                mock_cmd.assert_any_call(["netsh", "advfirewall", "set", "privateprofile", "state", "off"])
                mock_cmd.assert_any_call(["netsh", "advfirewall", "set", "publicprofile", "state", "on"])

            with patch("win_tweaks._state_backup_path", return_value=state_file), patch(
                "win_tweaks._capture_reg_entry",
                side_effect=lambda r, s, n: {"root": r, "subkey": s, "name": n, "exists": False, "reg_type": None, "value": None},
            ), patch(
                "win_tweaks._capture_service_entry",
                side_effect=lambda svc: {"name": svc, "start_type": 3 if svc == "DiagTrack" else 2, "running": svc != "DiagTrack"},
            ), patch("win_tweaks._reg_write_dword"), patch(
                "win_tweaks._restore_security_snapshot", return_value=[]
            ) as mock_auto_rb, patch(
                "win_tweaks._run_cmd",
                side_effect=[(0, ""), (0, ""), (0, ""), (1, "access denied")],
            ):
                msg_fail = win_tweaks.apply_security_tweak("telemetry_full_off", True)
                self.assertIn("автооткат", msg_fail)
                mock_auto_rb.assert_called_once()
                self.assertTrue(state_file.exists())

            with patch("win_tweaks._state_backup_path", return_value=state_file):
                missing_msg = win_tweaks.apply_security_tweak("updates_full_off", False)
                self.assertIn("не найдена", missing_msg)

    def test_get_compressed_file_size_unsigned_and_invalid(self) -> None:
        class FakeKernel32:
            def __init__(self, low: int, high: int, err: int) -> None:
                self._low = low
                self._high = high
                self._err = err

            def GetCompressedFileSizeW(self, path, high_ptr):
                high_ptr._obj.value = self._high
                return self._low

        with patch("scanner.os.name", "nt"), patch("scanner.ctypes.set_last_error"):
            with patch("scanner._kernel32", FakeKernel32(0x80000000, 0, 0)), patch(
                "scanner.ctypes.get_last_error", return_value=0
            ):
                self.assertEqual(get_allocated_size("dummy.vhdx", 123), 2147483648)

            with patch("scanner._kernel32", FakeKernel32(0x80000000, 1, 0)), patch(
                "scanner.ctypes.get_last_error", return_value=0
            ):
                self.assertEqual(get_allocated_size("dummy.vhdx", 123), (1 << 32) | 0x80000000)

            with patch("scanner._kernel32", FakeKernel32(0xFFFFFFFF, 0, 0)), patch(
                "scanner.ctypes.get_last_error", return_value=0
            ):
                self.assertEqual(get_allocated_size("dummy.vhdx", 123), 0xFFFFFFFF)

            with patch("scanner._kernel32", FakeKernel32(0xFFFFFFFF, 0, 5)), patch(
                "scanner.ctypes.get_last_error", return_value=5
            ):
                self.assertEqual(get_allocated_size("dummy.vhdx", 123), 123)

    def test_deleter_expected_kind_blocks_type_swap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp) / "changed_to_dir"
            d.mkdir()
            res = deleter.delete_path(str(d), SAFE, permanent=False, allow_dir_delete=True, expected_kind="file")
            self.assertEqual(res.status, "blocked")
            self.assertIn("Тип объекта изменился", res.error)

    def test_gui_unapplied_selector_skips_security_keys(self) -> None:
        import gui

        class DummyVar:
            def __init__(self) -> None:
                self.val = False

            def set(self, v: bool) -> None:
                self.val = v

        dummy = type("DummyApp", (), {})()
        dummy.perf_tweaks = [
            win_tweaks.PerfTweak("dvr_off", "t1", "i1", "d1", True, False, ""),
            win_tweaks.PerfTweak("defender_off", "t2", "i2", "d2", True, False, ""),
            win_tweaks.PerfTweak("firewall_off", "t3", "i3", "d3", True, False, ""),
        ]
        dummy.perf_vars = {t.key: DummyVar() for t in dummy.perf_tweaks}
        dummy.sec_keys = {"defender_off", "firewall_off"}
        gui.DiskCleanerApp._select_unapplied_tweaks(dummy)
        self.assertTrue(dummy.perf_vars["dvr_off"].val)
        self.assertFalse(dummy.perf_vars["defender_off"].val)
        self.assertFalse(dummy.perf_vars["firewall_off"].val)

    def test_perf_tweak_exact_rollback_and_localappdata_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with patch.dict(os.environ, {"LOCALAPPDATA": tmp}, clear=False):
                expected = Path(tmp) / "DiskCleanerOptimizer" / "backups" / "tweaks_state.json"
                self.assertEqual(win_tweaks._state_backup_path(), expected)

                reg_store = {
                    ("HKCU", r"Control Panel\Mouse", "MouseSpeed"): (1, "2"),
                    ("HKCU", r"Control Panel\Mouse", "MouseThreshold1"): (1, "4"),
                    ("HKCU", r"Control Panel\Mouse", "MouseThreshold2"): (1, "8"),
                }

                def fake_capture(r: str, s: str, n: str) -> dict:
                    rt, val = reg_store[(r, s, n)]
                    return {"root": r, "subkey": s, "name": n, "exists": True, "reg_type": rt, "value": val}

                def fake_restore(entry: dict):
                    reg_store[(entry["root"], entry["subkey"], entry["name"])] = (entry["reg_type"], entry["value"])
                    return None

                def fake_write_sz(root: int, subkey: str, name: str, value: str) -> None:
                    reg_store[("HKCU", subkey, name)] = (1, value)

                with patch("win_tweaks._capture_reg_entry", side_effect=fake_capture), patch(
                    "win_tweaks._restore_reg_entry", side_effect=fake_restore
                ), patch("win_tweaks._reg_write_sz", side_effect=fake_write_sz):
                    win_tweaks.apply_perf_tweak("mouse_raw", True)
                    self.assertEqual(reg_store[("HKCU", r"Control Panel\Mouse", "MouseSpeed")], (1, "0"))
                    win_tweaks.apply_perf_tweak("mouse_raw", False)
                    self.assertEqual(reg_store[("HKCU", r"Control Panel\Mouse", "MouseSpeed")], (1, "2"))
                    self.assertEqual(reg_store[("HKCU", r"Control Panel\Mouse", "MouseThreshold1")], (1, "4"))
                    self.assertEqual(reg_store[("HKCU", r"Control Panel\Mouse", "MouseThreshold2")], (1, "8"))

    def test_windows_old_uses_native_cleanmgr(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "Windows.old").mkdir()
            env = {
                "SystemDrive": tmp,
                "WINDIR": str(Path(tmp) / "Windows"),
                "ProgramData": str(Path(tmp) / "ProgramData"),
                "LOCALAPPDATA": str(Path(tmp) / "LocalAppData"),
            }
            with patch.dict(os.environ, env, clear=False):
                with patch("win_tweaks._reg_write_dword") as mock_reg, patch(
                    "win_tweaks._run_cmd", return_value=(0, "")
                ) as mock_cmd:
                    msg = win_tweaks.run_win_clean_task("win_old")
                    mock_reg.assert_called_once()
                    mock_cmd.assert_called_once_with(["cleanmgr", "/sagerun:99"], timeout=300)
                    self.assertIn("Windows.old", msg)

    def test_perf_tweaks_untouched(self) -> None:
        tweaks = win_tweaks.get_perf_tweaks()
        keys = [t.key for t in tweaks]
        self.assertEqual(
            keys,
            [
                "dvr_off",
                "mpo_off",
                "hags",
                "mmcss",
                "power_plan",
                "mouse_raw",
                "game_mode",
                "bcd_timer",
                "usb_suspend",
                "core_parking",
                "nagle_off",
                "diagtrack_off",
                "win32_prio",
                "pwr_throt_off",
                "bg_uwp_off",
                "vbs_off",
            ],
        )


if __name__ == "__main__":
    unittest.main()
