"""Testes automatizados do DiskView (sempre isolados em diretórios temporários)."""

from __future__ import annotations

import os
import pwd
import tempfile
import unittest
from pathlib import Path
from urllib.parse import quote
from unittest.mock import patch

from core.disks import SYSTEM_MOUNT_PREFIXES as DISKS_SYS_PREFIXES
from core.disks import is_system_mountpoint, parse_lsblk_json
from core.health import parse_smartctl_json
from core.luks import (
    check_installed_helper,
    open_and_mount_luks,
    suggest_luks_target,
    unmount_and_close_luks,
)
from core.luks_helper import (
    SYSTEM_MOUNT_PREFIXES as HELPER_SYS_PREFIXES,
    _is_allowed_user_unmount_path,
    _is_system_mountpoint as helper_is_system_mountpoint,
    _resolve_authenticated_user,
    _sanitize_mount_label,
    _validate_mapper_name,
    _validate_mount_point_for_mount,
    _verify_mapper_is_luks,
)
from core.models import DiskInfo, ascii_bar, format_bytes
from core.safety import (
    delete_permanently,
    delete_to_trash,
    validate_path_for_deletion,
)
from core.scanner import classify_filename, scan_directory


class TestModelsAndFormatting(unittest.TestCase):
    def test_format_bytes(self) -> None:
        self.assertEqual(format_bytes(0), "0 B")
        self.assertEqual(format_bytes(512), "512 B")
        self.assertEqual(format_bytes(1024), "1.00 KB")
        self.assertEqual(format_bytes(1024 * 1024 * 15), "15.0 MB")
        self.assertEqual(format_bytes(None), "—")

    def test_ascii_bar(self) -> None:
        self.assertEqual(ascii_bar(0, 10), "░░░░░░░░░░")
        self.assertEqual(ascii_bar(100, 10), "██████████")
        self.assertEqual(ascii_bar(50, 10), "█████░░░░░")


class TestLsblkParser(unittest.TestCase):
    def test_parse_nested_luks_and_lvm_topology(self) -> None:
        sample = {
            "blockdevices": [
                {
                    "name": "sda",
                    "kname": "sda",
                    "type": "disk",
                    "size": 120034123776,
                    "model": "KINGSTON SA400S3",
                    "tran": "sata",
                    "rota": False,
                    "rm": False,
                    "children": [
                        {
                            "name": "sda2",
                            "kname": "sda2",
                            "type": "part",
                            "size": 1024,
                            "mountpoints": [None],
                        },
                        {
                            "name": "sda5",
                            "kname": "sda5",
                            "type": "part",
                            "size": 119008133120,
                            "children": [
                                {
                                    "name": "sda5_crypt",
                                    "kname": "dm-0",
                                    "type": "crypt",
                                    "size": 118991355904,
                                    "children": [
                                        {
                                            "name": "ada--vg-root",
                                            "kname": "dm-1",
                                            "type": "lvm",
                                            "size": 112906469376,
                                            "mountpoints": ["/"],
                                            "fssize": 110533062656,
                                            "fsused": 51493965824,
                                            "fsavail": 53376999424,
                                            "fsuse%": "47%",
                                        },
                                        {
                                            "name": "ada--vg-swap_1",
                                            "kname": "dm-2",
                                            "type": "lvm",
                                            "size": 6081740800,
                                            "mountpoints": ["[SWAP]"],
                                        },
                                    ],
                                }
                            ],
                        },
                    ],
                },
                {
                    "name": "sdb",
                    "kname": "sdb",
                    "type": "disk",
                    "size": 1000204886016,
                    "model": "ST1000VM002-1ET1",
                    "tran": "sata",
                    "rota": True,
                    "children": [
                        {
                            "name": "luks-hd2",
                            "kname": "dm-3",
                            "type": "crypt",
                            "size": 1000188108800,
                            "mountpoints": [None],
                        }
                    ],
                },
                {
                    "name": "zram0",
                    "kname": "zram0",
                    "type": "disk",
                    "size": 6258245632,
                    "mountpoints": ["[SWAP]"],
                },
            ]
        }

        disks = parse_lsblk_json(sample, use_statvfs=False)
        self.assertEqual([d.name for d in disks], ["sda", "sdb"])

        sda, sdb = disks
        self.assertEqual(sda.media_type, "SSD")
        self.assertEqual(len(sda.volumes), 1)
        root_vol = sda.volumes[0]
        self.assertEqual(root_vol.name, "ada--vg-root")
        self.assertEqual(root_vol.mountpoint, "/")
        self.assertTrue(root_vol.is_encrypted)
        self.assertAlmostEqual(root_vol.fs_use_pct or 0.0, 47.0)

        self.assertEqual(sdb.media_type, "HDD")
        self.assertEqual(len(sdb.volumes), 1)
        self.assertEqual(sdb.volumes[0].name, "luks-hd2")
        self.assertTrue(sdb.volumes[0].is_encrypted)
        self.assertFalse(sdb.volumes[0].is_mounted)


class TestSmartParser(unittest.TestCase):
    def test_parse_ata_smart_healthy(self) -> None:
        disk = DiskInfo(name="sda", kname="sda", dev_path="/dev/sda", size_bytes=120_000_000_000, is_rotational=False)
        payload = {
            "model_name": "KINGSTON SA400S37120G",
            "serial_number": "TEST1234",
            "firmware_version": "SBFK61B1",
            "smart_status": {"passed": True},
            "temperature": {"current": 34},
            "power_on_time": {"hours": 4200},
            "power_cycle_count": 310,
            "ata_smart_attributes": {
                "table": [
                    {"id": 5, "name": "Reallocated_Sector_Ct", "value": 100, "worst": 100, "thresh": 0, "raw": {"value": 0, "string": "0"}},
                    {"id": 197, "name": "Current_Pending_Sector", "value": 100, "worst": 100, "thresh": 0, "raw": {"value": 0, "string": "0"}},
                    {"id": 231, "name": "SSD_Life_Left", "value": 96, "worst": 96, "thresh": 10, "raw": {"value": 96, "string": "96"}},
                ]
            },
        }
        rep = parse_smartctl_json(payload, disk)
        self.assertEqual(rep.overall_status, "SAUDAVEL")
        self.assertEqual(rep.temperature_c, 34)
        self.assertEqual(rep.power_on_hours, 4200)
        self.assertEqual(rep.wear_pct, 4)
        self.assertEqual(rep.reallocated_sectors, 0)

    def test_parse_ata_smart_warning_reallocated(self) -> None:
        disk = DiskInfo(name="sdb", kname="sdb", dev_path="/dev/sdb", size_bytes=1_000_000_000_000, is_rotational=True)
        payload = {
            "smart_status": {"passed": True},
            "temperature": {"current": 41},
            "ata_smart_attributes": {
                "table": [
                    {"id": 5, "name": "Reallocated_Sector_Ct", "value": 99, "worst": 99, "thresh": 10, "raw": {"value": 3, "string": "3"}},
                ]
            },
        }
        rep = parse_smartctl_json(payload, disk)
        self.assertEqual(rep.overall_status, "ATENCAO")
        self.assertEqual(rep.reallocated_sectors, 3)


class TestScanner(unittest.TestCase):
    def test_classify_extensions_and_edge_cases(self) -> None:
        self.assertEqual(classify_filename("foto.JPG")[0], "images")
        self.assertEqual(classify_filename("filme.mkv")[0], "videos")
        self.assertEqual(classify_filename("musica.flac")[0], "audio")
        self.assertEqual(classify_filename("relatorio.pdf")[0], "documents")
        self.assertEqual(classify_filename("backup.tar.gz"), ("archives", ".tar.gz"))
        self.assertEqual(classify_filename("script.py")[0], "code")
        self.assertEqual(classify_filename("pacote.deb")[0], "apps")
        self.assertEqual(classify_filename("desconhecido.xyz123")[0], "other")
        # B-08: .env e heurística .ts
        self.assertEqual(classify_filename(".env")[0], "code")
        self.assertEqual(classify_filename(".env.local")[0], "code")
        self.assertEqual(classify_filename("component.ts", size_bytes=2048)[0], "code")
        self.assertEqual(classify_filename("gravacao.ts", size_bytes=10_000_000)[0], "videos")

    def test_scan_directory_hardlinks_and_sparse_files(self) -> None:
        with tempfile.TemporaryDirectory(prefix="diskview_scan_") as tmp:
            sub = os.path.join(tmp, "midia")
            os.makedirs(sub)

            f_img = os.path.join(sub, "a.png")
            f_aud = os.path.join(sub, "b.mp3")
            f_doc = os.path.join(tmp, "c.pdf")
            f_sparse = os.path.join(tmp, "esparso.img")
            with open(f_img, "wb") as f:
                f.write(b"x" * 1000)
            with open(f_aud, "wb") as f:
                f.write(b"y" * 2500)
            with open(f_doc, "wb") as f:
                f.write(b"z" * 500)
            # D-02: arquivo esparso de 10 MB com 0 blocos alocados não deve inflar o total
            with open(f_sparse, "wb") as f:
                f.truncate(10 * 1024 * 1024)
            os.link(f_aud, os.path.join(sub, "b_hardlink.mp3"))

            res = scan_directory(tmp)
            self.assertEqual(res.total_files, 4)
            self.assertEqual(res.total_scanned_bytes, 4000)
            self.assertEqual(res.categories["images"].total_bytes, 1000)
            self.assertEqual(res.categories["audio"].total_bytes, 2500)
            self.assertEqual(res.categories["documents"].total_bytes, 500)
            self.assertEqual(res.categories["archives"].total_bytes, 0)
            self.assertIn(res.largest_files[0].name, ("b.mp3", "b_hardlink.mp3"))
            self.assertEqual(res.top_folders[0].path, sub)
            self.assertEqual(res.top_folders[0].total_bytes, 3500)


class TestSafetyLayer(unittest.TestCase):
    def setUp(self) -> None:
        sandbox = tempfile.TemporaryDirectory(prefix="diskview_state_")
        self.addCleanup(sandbox.cleanup)
        self.state = Path(sandbox.name)
        env = patch.dict(os.environ, {
            "XDG_STATE_HOME": str(self.state / "state"),
            "XDG_DATA_HOME": str(self.state / "share"),
            "XDG_CACHE_HOME": str(self.state / "cache"),
        })
        env.start()
        self.addCleanup(env.stop)
    def test_critical_paths_are_strictly_blocked(self) -> None:
        mounts = {"/", "/boot", "/mnt/backup"}
        blocked_targets = [
            "/",
            "/etc/hosts",
            "/usr/bin/python3",
            "/home",
            os.path.expanduser("~"),
            "/mnt/backup",
        ]
        for target in blocked_targets:
            ok, reason = validate_path_for_deletion(target, active_mounts=mounts)
            self.assertFalse(ok, f"Deveria bloquear {target}, mas retornou OK ({reason})")

    def test_symlink_to_etc_is_blocked(self) -> None:
        with tempfile.TemporaryDirectory(prefix="diskview_sym_") as tmp:
            bad_link = os.path.join(tmp, "link_hosts")
            os.symlink("/etc/hosts", bad_link)

            ok_trash, _ = validate_path_for_deletion(bad_link, allow_symlinks=True, active_mounts={"/"})
            ok_shred, _ = validate_path_for_deletion(bad_link, allow_symlinks=False, active_mounts={"/"})
            self.assertFalse(ok_trash)
            self.assertFalse(ok_shred)

    def test_stale_file_entry_is_rejected(self) -> None:
        """S-07: rejeita exclusão se o arquivo foi alterado ou substituído após a varredura."""
        with tempfile.TemporaryDirectory(prefix="diskview_stale_") as tmp:
            fp = os.path.join(tmp, "doc.txt")
            with open(fp, "wb") as f:
                f.write(b"v1")
            st1 = os.lstat(fp)

            # Substitui conteúdo -> tamanho difere
            with open(fp, "wb") as f:
                f.write(b"v2-maior")

            ok, reason = validate_path_for_deletion(
                fp,
                active_mounts={"/"},
                expected_size=st1.st_size,
                expected_mtime=st1.st_mtime,
                expected_ino=st1.st_ino,
            )
            self.assertFalse(ok)
            self.assertIn("mudou", reason.lower())

    def test_directory_deletion_is_blocked(self) -> None:
        with tempfile.TemporaryDirectory(prefix="diskview_dir_") as tmp:
            sub = os.path.join(tmp, "pasta")
            os.makedirs(sub)
            ok, _ = validate_path_for_deletion(sub, active_mounts={"/"})
            self.assertFalse(ok)

    def test_permanent_unlink_and_shred_on_temp_files(self) -> None:
        with tempfile.TemporaryDirectory(prefix="diskview_del_") as tmp:
            f1 = os.path.join(tmp, "temp1.txt")
            f2 = os.path.join(tmp, "temp2.txt")
            with open(f1, "wb") as f:
                f.write(b"teste-unlink" * 100)
            with open(f2, "wb") as f:
                f.write(b"teste-shred" * 100)
            st1 = os.lstat(f1)
            st2 = os.lstat(f2)

            r1 = delete_permanently(
                f1, use_shred=False, active_mounts={"/"},
                expected_size=st1.st_size, expected_mtime=st1.st_mtime, expected_ino=st1.st_ino,
            )
            self.assertTrue(r1.success, r1.message)
            self.assertFalse(os.path.exists(f1))

            r2 = delete_permanently(
                f2, use_shred=True, active_mounts={"/"},
                expected_size=st2.st_size, expected_mtime=st2.st_mtime, expected_ino=st2.st_ino,
            )
            self.assertTrue(r2.success, r2.message)
            self.assertFalse(os.path.exists(f2))

    def test_trash_validation_allows_regular_temp_file(self) -> None:
        with tempfile.TemporaryDirectory(prefix="diskview_trash_") as tmp:
            f1 = os.path.join(tmp, "para_lixeira.txt")
            with open(f1, "wb") as f:
                f.write(b"conteudo")
            ok, reason = validate_path_for_deletion(f1, allow_symlinks=True, active_mounts={"/"})
            self.assertTrue(ok, reason)
            res = delete_to_trash(f1, active_mounts={"/"})
            self.assertTrue(res.success, res.message)
            self.assertFalse(os.path.exists(f1))
            trash = self.state / "share" / "Trash"
            self.assertEqual((trash / "files" / "para_lixeira.txt").read_bytes(), b"conteudo")
            info = (trash / "info" / "para_lixeira.txt.trashinfo").read_text()
            self.assertIn(f"Path={quote(f1)}\n", info)
            audit = (self.state / "state" / "diskview" / "audit.log").read_text()
            self.assertIn("mode=trash status=OK", audit)
            self.assertNotIn("para_lixeira.txt", audit)

    def test_same_size_edit_is_blocked_and_contents_are_preserved(self) -> None:
        path = self.state / "editado.txt"
        path.write_bytes(b"antes")
        second = path.stat().st_mtime_ns // 1_000_000_000 * 1_000_000_000
        os.utime(path, ns=(second, second + 100_000_000))
        st = path.stat()
        path.write_bytes(b"outro")
        os.utime(path, ns=(second, second + 200_000_000))
        result = delete_permanently(
            str(path), expected_size=st.st_size, expected_mtime=st.st_mtime,
            expected_ino=st.st_ino, expected_device=st.st_dev,
        )
        self.assertFalse(result.success, result.message)
        self.assertEqual(path.read_bytes(), b"outro")

    def test_overwrite_refuses_files_with_hard_links(self) -> None:
        path = self.state / "original.txt"
        path.write_bytes(b"preservar")
        alias = self.state / "outro-nome.txt"
        alias.hardlink_to(path)
        result = delete_permanently(str(path), use_shred=True)
        self.assertFalse(result.success, result.message)
        self.assertEqual(path.read_bytes(), b"preservar")
        self.assertEqual(alias.read_bytes(), b"preservar")


class TestLuksSecurityAudit(unittest.TestCase):
    def test_unified_system_mount_lists_and_prefix_blocking(self) -> None:
        """Q-01 & S-04: listas de sistema idênticas e bloqueio por prefixo."""
        self.assertEqual(DISKS_SYS_PREFIXES, HELPER_SYS_PREFIXES)
        for p in ("/", "/boot", "/boot/grub", "/var/lib/docker", "/home/andb/dados", "/usr/local", "[SWAP]"):
            self.assertTrue(is_system_mountpoint(p), f"disks.py deveria bloquear {p}")
            self.assertTrue(helper_is_system_mountpoint(p), f"luks_helper deveria bloquear {p}")

        self.assertFalse(helper_is_system_mountpoint("/media/andb/hd2"))
        self.assertFalse(helper_is_system_mountpoint("/run/media/andb/usb1"))
        self.assertTrue(_is_allowed_user_unmount_path("/media/andb/hd2", "andb"))
        self.assertTrue(_is_allowed_user_unmount_path("/run/media/andb/usb1", "andb"))
        self.assertFalse(_is_allowed_user_unmount_path("/mnt/outro", "andb"))
        self.assertFalse(_is_allowed_user_unmount_path("/media/outro/hd2", "andb"))

    def test_helper_installation_check_rejects_user_writable_file(self) -> None:
        """S-01: recusa executar helper que não pertence ao root."""
        with tempfile.NamedTemporaryFile(prefix="fake_helper_") as tf:
            ok, msg = check_installed_helper(tf.name)
            self.assertFalse(ok)
            self.assertIn("root", msg.lower())

    def test_pkexec_uid_must_match_argument(self) -> None:
        """S-02: deriva usuário de PKEXEC_UID e rejeita divergência."""
        my_pw = pwd.getpwuid(os.getuid())
        ok_pw, _ = _resolve_authenticated_user(my_pw.pw_name, env={"PKEXEC_UID": str(my_pw.pw_uid)})
        self.assertIsNotNone(ok_pw)

        bad_pw, reason = _resolve_authenticated_user("outro_usuario", env={"PKEXEC_UID": str(my_pw.pw_uid)})
        self.assertIsNone(bad_pw)
        self.assertIn("diverge", reason.lower())

        missing_pw, _ = _resolve_authenticated_user(my_pw.pw_name, env={})
        self.assertIsNone(missing_pw)

    def test_mapper_collision_and_non_luks_rejection(self) -> None:
        """B-01 & S-04: bloqueia mapper que não é LUKS ou pertence a outro dispositivo."""
        with patch("core.luks_helper.os.path.exists", return_value=True):
            # Não é LUKS (ex.: LVM)
            with patch("core.luks_helper._cryptsetup_status_info", return_value=(False, "", "")):
                ok, msg = _verify_mapper_is_luks("vg-root")
                self.assertFalse(ok)
                self.assertIn("S-04", msg)

            # É LUKS, mas pertence a /dev/sdc1 em vez de /dev/sdb (colisão B-01!)
            with patch("core.luks_helper._cryptsetup_status_info", return_value=(True, "LUKS2", "/dev/sdc1")):
                with patch("core.luks_helper.os.path.realpath", side_effect=lambda p: p):
                    ok, msg = _verify_mapper_is_luks("luks-hd2", expected_backing_dev="/dev/sdb")
                    self.assertFalse(ok)
                    self.assertIn("B-01", msg)

                    ok2, _ = _verify_mapper_is_luks("luks-hd2", expected_backing_dev="/dev/sdc1")
                    self.assertTrue(ok2)

    def test_detect_closed_whole_disk_and_partition_luks_without_hardcoded_uuid(self) -> None:
        sample = {
            "blockdevices": [
                {
                    "name": "sdb",
                    "kname": "sdb",
                    "type": "disk",
                    "size": 1000204886016,
                    "fstype": "crypto_LUKS",
                    "uuid": "11223344-5566-7788-99aa-bbccddeeff00",
                    "model": "ST1000VM002",
                    "tran": "sata",
                    "rota": True,
                    "children": [],
                },
                {
                    "name": "sdc",
                    "kname": "sdc",
                    "type": "disk",
                    "size": 500000000000,
                    "model": "SAMSUNG SSD 870",
                    "tran": "usb",
                    "rota": False,
                    "children": [
                        {
                            "name": "sdc1",
                            "kname": "sdc1",
                            "type": "part",
                            "size": 499000000000,
                            "fstype": "crypto_LUKS",
                            "uuid": "abcdef12-3456-7890-abcd-ef1234567890",
                            "children": [],
                        }
                    ],
                },
            ]
        }
        disks = parse_lsblk_json(sample, use_statvfs=False)
        self.assertEqual(len(disks), 2)

        sdb_vol = disks[0].volumes[0]
        self.assertEqual(sdb_vol.luks_state, "CLOSED")
        self.assertEqual(sdb_vol.luks_backing_dev, "/dev/sdb")
        self.assertTrue(sdb_vol.can_manage_luks)
        self.assertEqual(suggest_luks_target(sdb_vol, "demo"), ("luks-sdb-11223344", "__AUTO__"))

        sdc_vol = disks[1].volumes[0]
        self.assertEqual(sdc_vol.luks_state, "CLOSED")
        self.assertEqual(sdc_vol.luks_backing_dev, "/dev/sdc1")
        self.assertEqual(suggest_luks_target(sdc_vol, "demo"), ("luks-sdc1-abcdef12", "__AUTO__"))

    def test_system_luks_is_strictly_protected(self) -> None:
        sample = {
            "blockdevices": [
                {
                    "name": "sda",
                    "kname": "sda",
                    "type": "disk",
                    "size": 120034123776,
                    "rota": False,
                    "children": [
                        {
                            "name": "sda5",
                            "kname": "sda5",
                            "type": "part",
                            "size": 119008133120,
                            "fstype": "crypto_LUKS",
                            "children": [
                                {
                                    "name": "sda5_crypt",
                                    "kname": "dm-0",
                                    "type": "crypt",
                                    "size": 118991355904,
                                    "children": [
                                        {
                                            "name": "ada--vg-root",
                                            "kname": "dm-1",
                                            "type": "lvm",
                                            "size": 112906469376,
                                            "mountpoints": ["/"],
                                        }
                                    ],
                                }
                            ],
                        }
                    ],
                }
            ]
        }
        disks = parse_lsblk_json(sample, use_statvfs=False)
        root_vol = disks[0].volumes[0]
        self.assertTrue(root_vol.is_encrypted)
        self.assertTrue(root_vol.is_system_volume)
        self.assertFalse(root_vol.can_manage_luks)

        self.assertFalse(unmount_and_close_luks(root_vol).success)
        self.assertFalse(open_and_mount_luks(root_vol, "qualquer").success)

    def test_luks_helper_validators(self) -> None:
        self.assertTrue(_validate_mapper_name("luks-hd2")[0])
        self.assertTrue(_validate_mapper_name("luks-sdc1-abcdef12")[0])
        self.assertFalse(_validate_mapper_name("../etc")[0])
        self.assertFalse(_validate_mapper_name("a/b")[0])
        self.assertFalse(_validate_mapper_name("bad;cmd")[0])

        self.assertTrue(_validate_mount_point_for_mount("/media/demo/hd2", "demo")[0])
        self.assertFalse(_validate_mount_point_for_mount("/media/demo", "demo")[0])
        self.assertFalse(_validate_mount_point_for_mount("/media/demo/a/b", "demo")[0])
        self.assertFalse(_validate_mount_point_for_mount("/etc/hd2", "demo")[0])
        self.assertFalse(_validate_mount_point_for_mount("/", "demo")[0])

        self.assertEqual(_sanitize_mount_label("Backup 2026!", "luks-sdc1"), "Backup_2026")
        self.assertEqual(_sanitize_mount_label("..", "luks-sdc1"), "luks-sdc1")


if __name__ == "__main__":
    unittest.main(verbosity=2)
