"""Exercise mount admission with synthetic kernel observations."""

import hashlib
import os
from pathlib import Path
import stat
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, mock_open, patch

from qualification import mount_boundary, nom_fee_original_boundary as fee
from scripts import run_public_client_ci as producer


def entry(device, inode, mode=stat.S_IFREG, size=0):
    return SimpleNamespace(st_dev=device, st_ino=inode, st_mode=mode,
                           st_uid=os.getuid(), st_size=size, st_nlink=1)


class MountIdentityTests(unittest.TestCase):
    def test_other_platforms_keep_the_device_boundary(self):
        with patch.object(mount_boundary, "sys", SimpleNamespace(platform="darwin")):
            self.assertEqual(mount_boundary.mount_id(Path("object"), entry(9, 27)), 9)

    def linux(self, observed, opened, descriptor_info):
        interface = SimpleNamespace(O_PATH=1, O_NOFOLLOW=2, O_CLOEXEC=4,
                                    open=Mock(return_value=11), close=Mock(),
                                    fstat=Mock(return_value=opened))
        reader = mock_open(read_data=descriptor_info)
        with patch.object(mount_boundary, "sys", SimpleNamespace(platform="linux")), \
                patch.object(mount_boundary, "os", interface), \
                patch("builtins.open", reader):
            try:
                return mount_boundary.mount_id(Path("object"), observed)
            finally:
                interface.open.assert_called_once_with(Path("object"), 7)
                interface.close.assert_called_once_with(11)

    def test_linux_mount_identity_is_independent_of_device(self):
        layer_file = entry(9, 27)
        merged_parent = entry(10, 28, stat.S_IFDIR)
        metadata = b"pos:\t0\nflags:\t0\nmnt_id:\t44\nino:\t27\n"
        self.assertEqual(self.linux(layer_file, layer_file, metadata),
                         self.linux(merged_parent, merged_parent, metadata))

    def test_linux_mount_probe_cannot_replace_a_selected_object(self):
        before = entry(9, 27)
        for after in (entry(9, 28), entry(8, 27), entry(9, 27, stat.S_IFLNK)):
            with self.subTest(after=after), self.assertRaises(ValueError):
                self.linux(before, after, b"mnt_id: 44\n")

    def test_missing_conflicting_or_unbounded_kernel_metadata_is_refused(self):
        observed = entry(9, 27)
        for metadata in (b"", b"mnt_id: 0\n", b"mnt_id: -7\n",
                         b"mnt_id: 44\nmnt_id: 45\n", b"mnt_id: 44\n" + b"x" * 4096):
            with self.subTest(metadata=metadata[:35]), self.assertRaises(ValueError):
                self.linux(observed, observed, metadata)


class WorkspaceMountTests(unittest.TestCase):
    def sample(self, device, file_mount, *, expected_mount=44, final_mount=44):
        root = Path("synthetic-workspace")
        leaf = root / "file"
        entries = {root: entry(9, 1, stat.S_IFDIR), leaf: entry(device, 2, size=17)}
        with patch.object(Path, "lstat", autospec=True, side_effect=entries.__getitem__), \
                patch.object(producer.os, "walk", return_value=[(root, [], [leaf.name])]), \
                patch.object(producer, "mount_id", side_effect=[44, file_mount, final_mount]):
            return producer.workspace_size(root, (9, 1), expected_mount=expected_mount)

    def test_same_mount_charges_an_overlay_layer_file(self):
        self.assertEqual(self.sample(10, 44), 17)

    def test_same_device_foreign_mount_is_refused(self):
        with self.assertRaises(ValueError):
            self.sample(9, 45)

    def test_root_remount_before_or_during_scan_is_refused(self):
        with self.assertRaises(ValueError):
            self.sample(9, 44, expected_mount=45)
        with self.assertRaises(ValueError):
            self.sample(9, 44, final_mount=45)


class SourceMountTests(unittest.TestCase):
    def sample(self, file_mount, read):
        root = Path("synthetic-source")
        child = root / "original"
        entries = {root: entry(9, 1, stat.S_IFDIR), child: entry(10, 2)}
        expected = {"original": hashlib.sha256(b"synthetic source").hexdigest()}
        with patch.object(fee.common, "physical", return_value=root), \
                patch.object(Path, "is_dir", return_value=True), \
                patch.object(Path, "lstat", autospec=True, side_effect=entries.__getitem__), \
                patch.object(fee.os, "walk", return_value=[(root, [], [child.name])]), \
                patch.object(fee.common, "regular", read), \
                patch.object(fee, "mount_id", side_effect=lambda path, _: 44 if path == root else file_mount):
            return fee.compare_files(root, expected)

    def test_source_reader_still_hashes_the_exact_layer_file(self):
        read = Mock(return_value=b"synthetic source")
        self.assertEqual(self.sample(44, read)["files"], 1)
        read.assert_called_once()

    def test_source_reader_refuses_a_foreign_mount_before_reading_contents(self):
        read = Mock()
        with self.assertRaises(AssertionError):
            self.sample(45, read)
        read.assert_not_called()
