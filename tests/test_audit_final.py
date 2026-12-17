import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import agent
import deleter
import gui
import scanner
import win_tweaks
from classifier import CAUTION, SAFE
from scanner import ScanItem


class TestBackupReliability(unittest.TestCase):
    def test_missing_backup_returns_empty(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "tweaks_state.json"
            with patch("win_tweaks._state_backup_path", return_value=p):
                self.assertEqual(win_tweaks._load_tweaks_state(), {})

    def test_corrupt_json_preserves_original_and_blocks_apply(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "tweaks_state.json"
            p.write_text("{bad json", encoding="utf-8")
            with patch("win_tweaks._state_backup_path", return_value=p):
                with self.assertRaises(win_tweaks.BackupStateError):
                    win_tweaks._load_tweaks_state()
                self.assertEqual(p.read_text(encoding="utf-8"), "{bad json")
                corrupt_copies = list(Path(tmp).glob("tweaks_state.corrupt.*.json"))
                self.assertEqual(len(corrupt_copies), 1)
                msg = win_tweaks.apply_perf_tweak("hags", True)
                self.assertIn("повреждён", msg)

    def test_read_permission_error_blocks_load(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "tweaks_state.json"
            p.write_text("{}", encoding="utf-8")
            with patch("win_tweaks._state_backup_path", return_value=p), patch.object(
                Path, "read_text", side_effect=PermissionError("denied")
            ):
                with self.assertRaises(win_tweaks.BackupStateError):
                    win_tweaks._load_tweaks_state()

    def test_invalid_json_structure_raises_backup_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "tweaks_state.json"
            p.write_text(json.dumps({"version": 99, "tweaks": []}), encoding="utf-8")
            with patch("win_tweaks._state_backup_path", return_value=p):
                with self.assertRaises(win_tweaks.BackupStateError):
                    win_tweaks._load_tweaks_state()

    def test_atomic_save_failure_preserves_previous_backup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "tweaks_state.json"
            original = json.dumps({"version": 1, "tweaks": {"hags": {"registry": [], "services": []}}})
            p.write_text(original, encoding="utf-8")
            with patch("win_tweaks._state_backup_path", return_value=p), patch(
                "win_tweaks.os.replace", side_effect=OSError("disk full")
            ):
                with self.assertRaises(win_tweaks.BackupStateError):
                    win_tweaks._save_tweaks_state({"mpo_off": {"registry": [], "services": []}})
                self.assertEqual(p.read_text(encoding="utf-8"), original)

    def test_existing_snapshot_not_overwritten_on_reapply(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "tweaks_state.json"
            orig_snap = {"registry": [{"root": "HKLM", "subkey": "s", "name": "n", "exists": True, "reg_type": 4, "value": 1}], "services": []}
            p.write_text(json.dumps({"version": 1, "tweaks": {"hags": orig_snap}}), encoding="utf-8")
            with patch("win_tweaks._state_backup_path", return_value=p), patch(
                "win_tweaks._capture_perf_snapshot"
            ) as mock_cap, patch("win_tweaks._reg_write_dword"):
                win_tweaks.apply_perf_tweak("hags", True)
                mock_cap.assert_not_called()
                loaded = win_tweaks._load_tweaks_state()
                self.assertEqual(loaded["hags"], orig_snap)

    def test_registry_capture_distinguishes_missing_and_permission_error(self) -> None:
        with patch("win_tweaks.winreg.OpenKey", side_effect=PermissionError("access denied")):
            with self.assertRaises(RuntimeError):
                win_tweaks._capture_reg_entry("HKLM", r"SOFTWARE\Test", "Val")

        with patch("win_tweaks.winreg.OpenKey", side_effect=FileNotFoundError()):
            entry = win_tweaks._capture_reg_entry("HKLM", r"SOFTWARE\MissingKey", "Val")
            self.assertFalse(entry["exists"])
            self.assertFalse(entry["key_existed"])

        class FakeKey:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        with patch("win_tweaks.winreg.OpenKey", return_value=FakeKey()), patch(
            "win_tweaks.winreg.QueryValueEx", side_effect=FileNotFoundError()
        ):
            entry = win_tweaks._capture_reg_entry("HKLM", r"SOFTWARE\ExistingKey", "MissingVal")
            self.assertFalse(entry["exists"])
            self.assertTrue(entry["key_existed"])

    def test_service_capture_rejects_pending_and_error_states(self) -> None:
        class FakeKey:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        with patch("win_tweaks.winreg.OpenKey", return_value=FakeKey()), patch(
            "win_tweaks.winreg.QueryValueEx", return_value=(2, 4)
        ):
            with patch("win_tweaks._get_service_state", return_value="pending"):
                with self.assertRaises(RuntimeError):
                    win_tweaks._capture_service_entry("DiagTrack")
            with patch("win_tweaks._get_service_state", return_value="error"):
                with self.assertRaises(RuntimeError):
                    win_tweaks._capture_service_entry("wuauserv")


class TestPowerCfgBcdAndRollback(unittest.TestCase):
    def test_powercfg_qh_error_and_invalid_output_abort(self) -> None:
        with patch("win_tweaks._run_cmd", return_value=(1, "error")):
            with self.assertRaises(RuntimeError):
                win_tweaks._capture_perf_snapshot("usb_suspend")
            with self.assertRaises(RuntimeError):
                win_tweaks._capture_perf_snapshot("core_parking")

        with patch("win_tweaks._run_cmd", return_value=(0, "only one 0x00000001: 0x00000001")):
            with self.assertRaises(RuntimeError):
                win_tweaks._capture_perf_snapshot("usb_suspend")

    def test_powercfg_restore_failure_keeps_backup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "tweaks_state.json"
            p.write_text(
                json.dumps({"version": 1, "tweaks": {"core_parking": {"registry": [], "services": [], "ac_dc": ["0x00000005", "0x00000005"]}}}),
                encoding="utf-8",
            )
            with patch("win_tweaks._state_backup_path", return_value=p), patch(
                "win_tweaks._run_cmd", return_value=(1, "powercfg failed")
            ):
                msg = win_tweaks.apply_perf_tweak("core_parking", False)
                self.assertIn("ошибками", msg)
                self.assertIn("core_parking", win_tweaks._load_tweaks_state())

    def test_bcdedit_errors_and_absent_restore(self) -> None:
        with patch("win_tweaks._run_cmd", return_value=(1, "bcdedit denied")):
            with self.assertRaises(RuntimeError):
                win_tweaks._capture_perf_snapshot("bcd_timer")

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "tweaks_state.json"
            snap = {
                "registry": [],
                "services": [],
                "bcd": {"disabledynamictick": None, "tscsyncpolicy": "Default", "useplatformclock": None},
            }
            p.write_text(json.dumps({"version": 1, "tweaks": {"bcd_timer": snap}}), encoding="utf-8")
            with patch("win_tweaks._state_backup_path", return_value=p), patch(
                "win_tweaks._run_cmd", side_effect=[(0, ""), (0, ""), (1, "delete denied")]
            ):
                msg = win_tweaks.apply_perf_tweak("bcd_timer", False)
                self.assertIn("ошибками", msg)
                self.assertIn("bcd_timer", win_tweaks._load_tweaks_state())

    def test_service_and_defender_rollback_errors_preserve_backup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "tweaks_state.json"
            def_snap = {"registry": [], "services": [], "mp_realtime_disabled": False}
            p.write_text(json.dumps({"version": 1, "tweaks": {"defender_off": def_snap}}), encoding="utf-8")
            with patch("win_tweaks._state_backup_path", return_value=p), patch(
                "win_tweaks._run_cmd", return_value=(1, "tamper protection active")
            ):
                msg = win_tweaks.apply_security_tweak("defender_off", False)
                self.assertIn("ошибками", msg)
                self.assertIn("defender_off", win_tweaks._load_tweaks_state())

        svc_entry = {"name": "DiagTrack", "start_type": 2, "running": True}
        with patch("win_tweaks._reg_write_dword"), patch(
            "win_tweaks._run_cmd", return_value=(1, "sc config failed")
        ), patch("win_tweaks._get_service_state", return_value="stopped"):
            err = win_tweaks._restore_service_entry(svc_entry)
            self.assertIsNotNone(err)
            self.assertIn("sc config", err)

    def test_restart_persistence_and_isolation_between_tweaks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "tweaks_state.json"
            p.write_text(
                json.dumps(
                    {
                        "version": 1,
                        "tweaks": {
                            "hags": {"registry": [], "services": []},
                            "mpo_off": {"registry": [], "services": []},
                        },
                    }
                ),
                encoding="utf-8",
            )
            with patch("win_tweaks._state_backup_path", return_value=p):
                msg = win_tweaks.apply_perf_tweak("hags", False)
                self.assertIn("полностью восстановлено", msg)
                remaining = win_tweaks._load_tweaks_state()
                self.assertNotIn("hags", remaining)
                self.assertIn("mpo_off", remaining)


class TestFileSubstitutionTOCTOU(unittest.TestCase):
    def test_file_replaced_with_same_size_file_is_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "target.tmp"
            f.write_bytes(b"AAAA")
            orig_id = scanner.get_file_identity(str(f))
            self.assertTrue(orig_id)

            f.unlink()
            f2 = Path(tmp) / "target.tmp"
            f2.write_bytes(b"BBBB")
            new_id = scanner.get_file_identity(str(f2))
            if new_id == orig_id:
                fake_new_id = orig_id + "999"
            else:
                fake_new_id = orig_id

            with patch("deleter.get_file_identity", return_value=orig_id + "_changed"):
                res_rb = deleter.delete_path(
                    str(f2), SAFE, permanent=False, expected_kind="file", expected_file_id=fake_new_id
                )
                self.assertEqual(res_rb.status, "blocked")
                self.assertIn("Идентификатор", res_rb.error)
                self.assertTrue(f2.exists())

                res_perm = deleter.delete_path(
                    str(f2), SAFE, permanent=True, expected_kind="file", expected_file_id=fake_new_id
                )
                self.assertEqual(res_perm.status, "blocked")
                self.assertTrue(f2.exists())

    def test_dir_replaced_with_file_is_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "was_dir"
            p.write_bytes(b"now file")
            res = deleter.delete_path(str(p), SAFE, permanent=False, allow_dir_delete=True, expected_kind="dir")
            self.assertEqual(res.status, "blocked")
            self.assertIn("Тип объекта изменился", res.error)

    def test_cli_and_gui_pass_expected_kind_and_file_id(self) -> None:
        item = ScanItem(path=r"C:\Temp\a.tmp", size_bytes=10, kind="file", file_id="123:456")
        with patch("agent.delete_path", return_value=deleter.DeleteResult(path=item.path, status="recycled")) as mock_del, patch(
            "builtins.input", return_value="y"
        ):
            from classifier import ClassifiedItem

            ci = ClassifiedItem(
                path=item.path,
                size_bytes=10,
                kind="file",
                safety=SAFE,
                category="Temp",
                explanation="",
                action_hint="",
                auto_cleanable=True,
                file_id="123:456",
            )
            agent.run_safe_cleanup([ci], permanent=False)
            mock_del.assert_called_once_with(
                item.path,
                SAFE,
                permanent=False,
                allow_dir_delete=False,
                expected_kind="file",
                expected_file_id="123:456",
                require_file_id=True,
            )

    def test_empty_file_id_blocked_when_required_and_handle_delete_works(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "real.tmp"
            f.write_bytes(b"hello")
            blocked = deleter.delete_path(
                str(f), SAFE, permanent=False, expected_kind="file", expected_file_id="", require_file_id=True
            )
            self.assertEqual(blocked.status, "blocked")
            self.assertTrue(f.exists())

            fid = scanner.get_file_identity(str(f))
            deleted = deleter.delete_path(
                str(f), SAFE, permanent=True, expected_kind="file", expected_file_id=fid, require_file_id=True
            )
            self.assertEqual(deleted.status, "deleted")
            self.assertFalse(f.exists())


class TestFinalStabilization(unittest.TestCase):
    def test_defender_snapshot_fails_when_mp_preference_unknown(self) -> None:
        with patch("win_tweaks._capture_reg_entry", return_value={"root": "HKLM", "subkey": "s", "name": "n", "exists": False, "key_existed": False, "reg_type": None, "value": None}), patch(
            "win_tweaks._run_cmd", return_value=(1, "powershell error")
        ):
            with self.assertRaises(RuntimeError):
                win_tweaks._capture_security_snapshot("defender_off")

    def test_stop_and_disable_service_checks_pending_and_start_type(self) -> None:
        with patch("win_tweaks._get_service_state", return_value="error"):
            with self.assertRaises(RuntimeError):
                win_tweaks._stop_and_disable_service("DiagTrack")

        with patch("win_tweaks._get_service_state", side_effect=["running", "stopped", "stopped"]), patch(
            "win_tweaks._run_cmd", return_value=(0, "")
        ), patch("win_tweaks._reg_read", return_value=2):
            with self.assertRaises(RuntimeError):
                win_tweaks._stop_and_disable_service("DiagTrack")

        with patch("win_tweaks._get_service_state", side_effect=["stopped", "stopped"]), patch(
            "win_tweaks._run_cmd", return_value=(0, "")
        ), patch("win_tweaks._reg_read", return_value=None):
            with self.assertRaises(RuntimeError):
                win_tweaks._stop_and_disable_service("DiagTrack")

        svc_entry = {"name": "DiagTrack", "start_type": 2, "running": True}
        with patch("win_tweaks._reg_write_dword"), patch("win_tweaks._run_cmd", return_value=(0, "")), patch(
            "win_tweaks._reg_read", return_value=None
        ), patch("win_tweaks._get_service_state", return_value="running"):
            err = win_tweaks._restore_service_entry(svc_entry)
            self.assertIsNotNone(err)
            self.assertIn("None", err)

    def test_safe_rmtree_deletes_nested_and_blocks_reparse_point(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "nested_dir"
            sub = root / "sub"
            sub.mkdir(parents=True)
            (sub / "a.txt").write_text("123", encoding="utf-8")
            (root / "b.txt").write_text("456", encoding="utf-8")
            fid = scanner.get_file_identity(str(root))
            res = deleter.delete_path(
                str(root), SAFE, permanent=True, allow_dir_delete=True, expected_kind="dir", expected_file_id=fid, require_file_id=True
            )
            self.assertEqual(res.status, "deleted")
            self.assertFalse(root.exists())

            root2 = Path(tmp) / "dir_with_junction"
            sub2 = root2 / "sub_j"
            sub2.mkdir(parents=True)
            (root2 / "ok.txt").write_text("x", encoding="utf-8")
            orig_rp = deleter.is_reparse_point_path
            with patch("deleter.is_reparse_point_path", side_effect=lambda p: str(sub2) in p or orig_rp(p)):
                res2 = deleter.delete_path(
                    str(root2), SAFE, permanent=True, allow_dir_delete=True, expected_kind="dir", expected_file_id=scanner.get_file_identity(str(root2)), require_file_id=True
                )
                self.assertEqual(res2.status, "error")
                self.assertIn("reparse point", res2.error)

    def test_power_plan_no_duplicate_on_reapply_and_deletes_created_on_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "tweaks_state.json"
            orig_guid = "381b4222-f694-41f0-9685-ff5bb260df2e"
            new_guid = "11111111-2222-3333-4444-555555555555"
            with patch("win_tweaks._state_backup_path", return_value=p), patch(
                "win_tweaks._run_cmd",
                side_effect=[
                    (0, f"Power Scheme GUID: {orig_guid}  (Balanced)"),
                    (0, f"Power Scheme GUID: {orig_guid}  (Balanced)"),
                    (0, f"Power Scheme GUID: {new_guid}  (Ultimate)"),
                    (0, f"Power Scheme GUID: {orig_guid}\nPower Scheme GUID: {new_guid}"),
                    (0, ""),
                    (0, f"Power Scheme GUID: {orig_guid}\nPower Scheme GUID: {new_guid}"),
                    (0, ""),
                    (0, ""),
                    (0, ""),
                ],
            ) as mock_cmd:
                msg1 = win_tweaks.apply_perf_tweak("power_plan", True)
                self.assertIn("обновлён", msg1)
                msg2 = win_tweaks.apply_perf_tweak("power_plan", True)
                self.assertIn("обновлён", msg2)
                dup_calls = [c for c in mock_cmd.call_args_list if "-duplicatescheme" in c.args[0]]
                self.assertEqual(len(dup_calls), 1)

                msg_rb = win_tweaks.apply_perf_tweak("power_plan", False)
                self.assertIn("восстановлено", msg_rb)
                mock_cmd.assert_any_call(["powercfg", "/setactive", orig_guid])
                mock_cmd.assert_any_call(["powercfg", "/delete", new_guid])

    def test_power_plan_list_diff_fallback_and_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "tweaks_state.json"
            orig_guid = "381b4222-f694-41f0-9685-ff5bb260df2e"
            new_guid = "22222222-3333-4444-5555-666666666666"
            with patch("win_tweaks._state_backup_path", return_value=p), patch(
                "win_tweaks._run_cmd",
                side_effect=[
                    (0, f"Power Scheme GUID: {orig_guid}"),
                    (0, f"Power Scheme GUID: {orig_guid}"),
                    (0, "ok without guid"),
                    (0, f"Power Scheme GUID: {orig_guid}\nPower Scheme GUID: {new_guid}"),
                    (0, ""),
                ],
            ):
                msg = win_tweaks.apply_perf_tweak("power_plan", True)
                self.assertIn("обновлён", msg)
                self.assertEqual(win_tweaks._load_tweaks_state()["power_plan"]["created_guid"], new_guid)

            p2 = Path(tmp) / "tweaks_state2.json"
            with patch("win_tweaks._state_backup_path", return_value=p2), patch(
                "win_tweaks._run_cmd",
                side_effect=[
                    (0, f"Power Scheme GUID: {orig_guid}"),
                    (0, f"Power Scheme GUID: {orig_guid}"),
                    (1, "dup failed"),
                    (0, ""),
                ],
            ):
                msg_err = win_tweaks.apply_perf_tweak("power_plan", True)
                self.assertIn("Ошибка применения", msg_err)

            p3 = Path(tmp) / "tweaks_state3.json"
            with patch("win_tweaks._state_backup_path", return_value=p3), patch(
                "win_tweaks._run_cmd",
                side_effect=[
                    (0, f"Power Scheme GUID: {orig_guid}"),
                    (0, f"Power Scheme GUID: {orig_guid}"),
                    (0, "no guid"),
                    (0, f"Power Scheme GUID: {orig_guid}"),
                    (0, ""),
                ],
            ):
                msg_amb = win_tweaks.apply_perf_tweak("power_plan", True)
                self.assertIn("не удалось однозначно", msg_amb.lower())
                self.assertTrue(win_tweaks._load_tweaks_state()["power_plan"]["pending_cleanup"])

            with patch("win_tweaks._state_backup_path", return_value=p3), patch(
                "win_tweaks._run_cmd", return_value=(0, "")
            ) as mock_reapply:
                msg_re = win_tweaks.apply_perf_tweak("power_plan", True)
                self.assertIn("незавершённое состояние", msg_re.lower())
                dup_calls = [c for c in mock_reapply.call_args_list if "-duplicatescheme" in c.args[0]]
                self.assertEqual(len(dup_calls), 0)

                msg_rb_amb = win_tweaks.apply_perf_tweak("power_plan", False)
                self.assertIn("ошибками", msg_rb_amb.lower())
                self.assertIn("power_plan", win_tweaks._load_tweaks_state())

    def test_service_pending_to_stopped_and_missing_start_type(self) -> None:
        with patch("win_tweaks._get_service_state", side_effect=["pending", "stopped", "stopped"]), patch(
            "win_tweaks._wait_service_state", return_value=True
        ), patch("win_tweaks._run_cmd", return_value=(0, "")), patch("win_tweaks._reg_read", return_value=4):
            win_tweaks._stop_and_disable_service("DiagTrack")

        err = win_tweaks._restore_service_entry({"name": "DiagTrack", "start_type": None, "running": False})
        self.assertIsNotNone(err)
        self.assertIn("отсутствует исходный start_type", err)

    def test_safe_rmtree_blocks_missing_file_id_and_dir_swap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "dir_missing_id"
            root.mkdir()
            f = root / "a.txt"
            f.write_text("1", encoding="utf-8")
            root_id = scanner.get_file_identity(str(root))
            orig_id = deleter.get_file_identity
            with patch(
                "deleter.get_file_identity",
                side_effect=lambda p: "" if p.endswith("a.txt") else orig_id(p),
            ):
                res = deleter.delete_path(
                    str(root), SAFE, permanent=True, allow_dir_delete=True, expected_kind="dir", expected_file_id=root_id, require_file_id=True
                )
                self.assertEqual(res.status, "error")
                self.assertIn("File ID", res.error)
                self.assertTrue(f.exists())

    def test_safe_rmtree_blocks_nested_dir_swap_before_scandir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "root_swap"
            sub = root / "sub"
            sub.mkdir(parents=True)
            victim = sub / "keep_me.txt"
            victim.write_text("important", encoding="utf-8")
            root_id = scanner.get_file_identity(str(root))
            orig_id = deleter.get_file_identity
            sub_calls = {"n": 0}

            def swapped_id(path: str) -> str:
                if os.path.normpath(path) == os.path.normpath(str(sub)):
                    sub_calls["n"] += 1
                    return "111:1" if sub_calls["n"] == 1 else "111:999"
                return orig_id(path)

            with patch("deleter.get_file_identity", side_effect=swapped_id):
                res = deleter.delete_path(
                    str(root), SAFE, permanent=True, allow_dir_delete=True, expected_kind="dir", expected_file_id=root_id, require_file_id=True
                )
                self.assertEqual(res.status, "error")
                self.assertIn("изменился перед обходом", res.error)
                self.assertTrue(victim.exists())

    def test_power_plan_list_error_after_duplicate_persists_pending_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "tweaks_state.json"
            orig_guid = "381b4222-f694-41f0-9685-ff5bb260df2e"
            new_guid = "44444444-5555-6666-7777-888888888888"
            with patch("win_tweaks._state_backup_path", return_value=p), patch(
                "win_tweaks._run_cmd",
                side_effect=[
                    (0, f"Power Scheme GUID: {orig_guid}"),
                    (0, f"Power Scheme GUID: {orig_guid}"),
                    (0, f"Power Scheme GUID: {new_guid}"),
                    (1, "powercfg /list failed"),
                    (0, ""),
                ],
            ):
                msg = win_tweaks.apply_perf_tweak("power_plan", True)
                self.assertIn("частичный откат", msg.lower())
                state = win_tweaks._load_tweaks_state()
                self.assertTrue(state["power_plan"]["pending_cleanup"])

    def test_uac_slider_and_defender_service_detection(self) -> None:
        def fake_reg(root, subkey, name, default=None):
            if name == "EnableLUA":
                return 1
            if name in {"ConsentPromptBehaviorAdmin", "PromptOnSecureDesktop"}:
                return 0
            if subkey.endswith("Real-Time Protection") and "Policies" not in subkey and name == "DisableRealtimeMonitoring":
                return 1
            return default

        with patch("win_tweaks._reg_read", side_effect=fake_reg), patch(
            "win_tweaks._get_service_state", return_value="stopped"
        ), patch("win_tweaks._is_firewall_disabled", return_value=False), patch(
            "win_tweaks._is_tamper_protection_on", return_value=False
        ):
            tweaks = {t.key: t for t in win_tweaks.get_security_tweaks()}
            self.assertTrue(tweaks["uac_off"].is_applied)
            self.assertIn("без уведомлений", tweaks["uac_off"].status_text)
            self.assertTrue(tweaks["defender_off"].is_applied)
            self.assertIn("служба", tweaks["defender_off"].status_text)


if __name__ == "__main__":
    unittest.main()
