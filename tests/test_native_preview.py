from __future__ import annotations

import dataclasses
import importlib
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from mosaic_archive.exceptions import ArchiveFormatError, AuthenticationError, MosaicError

EXPECTED_STATS = {
    "format_name": "M7A0",
    "archive_kind": "file",
    "status": "non-stable-preview",
    "stable": False,
    "encrypted": True,
    "authenticated": True,
    "hash_verified": True,
    "original_size": 1_024,
    "inner_encoded_size": 800,
    "archive_size": 2_176,
    "segment_count": 1,
    "record_count": 3,
    "deduplicated_records": 0,
    "raw_records": 1,
    "lzma2_records": 1,
    "delta_zstd_records": 0,
    "zstd_records": 1,
    "data_records": 1,
    "padding_bytes": 256,
    "authentication_bytes": 32,
    "inner_ratio": 0.78125,
    "archive_ratio": 2.125,
}
EXPECTED_TREE_STATS = {
    **EXPECTED_STATS,
    "archive_kind": "tree",
    "tree_format": "M7T0",
    "original_size": 8,
    "file_count": 2,
    "directory_count": 1,
    "manifest_size": 64,
    "inner_encoded_size": 12,
    "archive_size": 24,
    "inner_ratio": 1.5,
    "archive_ratio": 3.0,
}


class _BackendAuthenticationError(Exception):
    pass


class _BackendFormatError(Exception):
    pass


class _BackendOptionsError(Exception):
    pass


class _BackendCodecError(Exception):
    pass


def _fake_backend(*, result: dict[str, object] | None = None) -> SimpleNamespace:
    value = dict(EXPECTED_STATS if result is None else result)
    return SimpleNamespace(
        BINDING_API_VERSION=2,
        AuthenticationError=_BackendAuthenticationError,
        FormatError=_BackendFormatError,
        OptionsError=_BackendOptionsError,
        CodecError=_BackendCodecError,
        encode_file=Mock(return_value=value),
        decode_file=Mock(return_value=value),
        inspect_file=Mock(return_value=value),
        encode_tree=Mock(return_value=dict(EXPECTED_TREE_STATS)),
        decode_tree=Mock(return_value=dict(EXPECTED_TREE_STATS)),
        inspect_tree=Mock(return_value=dict(EXPECTED_TREE_STATS)),
    )


def _module():
    return importlib.import_module("mosaic_archive.native_preview")


class NativePreviewFacadeTests(unittest.TestCase):
    def test_encode_returns_exact_frozen_m7a0_stats_and_forwards_defaults(self) -> None:
        native_preview = _module()
        encoded_stats = dict(EXPECTED_STATS)
        encoded_stats["hash_verified"] = False
        backend = _fake_backend(result=encoded_stats)

        with patch.object(native_preview, "_backend", backend):
            stats = native_preview.encode_native_preview_file(
                Path("input.bin"),
                Path("archive.m7a"),
                "päss🔐",
            )

        self.assertIsInstance(stats, native_preview.NativePreviewStats)
        self.assertTrue(dataclasses.is_dataclass(stats))
        self.assertEqual(dataclasses.asdict(stats), encoded_stats)
        self.assertFalse(stats.hash_verified)
        with self.assertRaises(dataclasses.FrozenInstanceError):
            stats.stable = True
        backend.encode_file.assert_called_once_with(
            "input.bin",
            "archive.m7a",
            "päss🔐".encode(),
            threads=1,
            kdf_log_n=17,
            max_input_bytes=8 * 1024**3,
        )

    def test_decode_preserves_bytes_password_and_forwards_every_limit(self) -> None:
        native_preview = _module()
        backend = _fake_backend()
        password = b"already-encoded\x00password"

        with patch.object(native_preview, "_backend", backend):
            stats = native_preview.decode_native_preview_file(
                Path("archive.m7a"),
                Path("restored.bin"),
                password,
                max_output_bytes=11,
                max_encoded_bytes=12,
                max_segments=13,
                max_records=14,
                max_expansion_ratio=15,
                max_archive_bytes=16,
                max_data_records=17,
                max_kdf_log_n=18,
            )

        self.assertEqual(stats.format_name, "M7A0")
        backend.decode_file.assert_called_once_with(
            "archive.m7a",
            "restored.bin",
            password,
            max_output_bytes=11,
            max_encoded_bytes=12,
            max_segments=13,
            max_records=14,
            max_expansion_ratio=15,
            max_archive_bytes=16,
            max_data_records=17,
            max_kdf_log_n=18,
        )

    def test_inspect_forwards_conservative_native_defaults(self) -> None:
        native_preview = _module()
        backend = _fake_backend()

        with patch.object(native_preview, "_backend", backend):
            stats = native_preview.inspect_native_preview_file(Path("archive.m7a"), b"password")

        self.assertTrue(stats.hash_verified)
        backend.inspect_file.assert_called_once_with(
            "archive.m7a",
            b"password",
            max_output_bytes=8 * 1024**3,
            max_encoded_bytes=8 * 1024**3 + 16 * 1024**2,
            max_segments=131_072,
            max_records=2_000_000,
            max_expansion_ratio=16_384,
            max_archive_bytes=8 * 1024**3 + 80 * 1024**2,
            max_data_records=1_000_000,
            max_kdf_log_n=17,
        )

    def test_empty_password_is_rejected_before_entering_native_code(self) -> None:
        native_preview = _module()
        backend = _fake_backend()

        with patch.object(native_preview, "_backend", backend):
            for password in ("", b""):
                with (
                    self.subTest(password=password),
                    self.assertRaisesRegex(ValueError, "password must not be empty"),
                ):
                    native_preview.inspect_native_preview_file("archive.m7a", password)

        backend.inspect_file.assert_not_called()

    def test_unrepresentable_native_integers_are_rejected_before_backend_entry(self) -> None:
        native_preview = _module()
        backend = _fake_backend()

        with patch.object(native_preview, "_backend", backend):
            with self.assertRaisesRegex(ValueError, "max_output_bytes"):
                native_preview.inspect_native_preview_file(
                    "archive.m7a", "password", max_output_bytes=-1
                )
            with self.assertRaisesRegex(ValueError, "max_segments"):
                native_preview.inspect_native_preview_file(
                    "archive.m7a", "password", max_segments=1 << 32
                )
            with self.assertRaisesRegex(ValueError, "threads"):
                native_preview.encode_native_preview_file(
                    "input.bin", "archive.m7a", "password", threads=1 << 80
                )

        backend.inspect_file.assert_not_called()
        backend.encode_file.assert_not_called()

    def test_missing_backend_fails_closed_instead_of_falling_back(self) -> None:
        native_preview = _module()

        with (
            patch.object(native_preview, "_backend", None),
            self.assertRaisesRegex(MosaicError, "native M7A0 preview backend is unavailable"),
        ):
            native_preview.decode_native_preview_file("archive.m7a", "restored.bin", "password")

    def test_incompatible_backend_is_rejected_before_native_code_runs(self) -> None:
        native_preview = _module()
        backend = _fake_backend()
        backend.BINDING_API_VERSION = 3

        with (
            patch.object(native_preview, "_backend", backend),
            self.assertRaisesRegex(MosaicError, "incompatible API version"),
        ):
            native_preview.inspect_native_preview_file("archive.m7a", "password")

        backend.inspect_file.assert_not_called()

    def test_incomplete_backend_surface_is_rejected_before_native_code_runs(self) -> None:
        native_preview = _module()
        for field, replacement in (
            ("inspect_file", None),
            ("inspect_tree", None),
            ("AuthenticationError", object()),
        ):
            backend = _fake_backend()
            setattr(backend, field, replacement)

            with (
                self.subTest(field=field),
                patch.object(native_preview, "_backend", backend),
                self.assertRaisesRegex(MosaicError, "incompatible API surface"),
            ):
                native_preview.inspect_native_preview_file("archive.m7a", "password")

            backend.encode_file.assert_not_called()
            backend.decode_file.assert_not_called()

    def test_tree_encode_returns_typed_stats_and_forwards_limits(self) -> None:
        native_preview = _module()
        result = dict(EXPECTED_TREE_STATS)
        result["hash_verified"] = False
        backend = _fake_backend()
        backend.encode_tree.return_value = result

        with patch.object(native_preview, "_backend", backend):
            stats = native_preview.encode_native_preview_tree(
                Path("project"), Path("project.m7a"), "päss🔐", threads=4, kdf_log_n=14
            )

        self.assertIsInstance(stats, native_preview.NativeTreePreviewStats)
        self.assertEqual(dataclasses.asdict(stats), result)
        backend.encode_tree.assert_called_once_with(
            "project",
            "project.m7a",
            "päss🔐".encode(),
            threads=4,
            kdf_log_n=14,
            max_input_bytes=8 * 1024**3,
            max_entries=100_000,
            max_manifest_bytes=64 * 1024**2,
            max_path_bytes=4096,
            max_total_file_bytes=8 * 1024**3,
        )

    def test_tree_decode_and_inspect_forward_authenticated_and_tree_limits(self) -> None:
        native_preview = _module()
        backend = _fake_backend()

        with patch.object(native_preview, "_backend", backend):
            decoded = native_preview.decode_native_preview_tree(
                "tree.m7a",
                "restored",
                b"pw\x00",
                max_output_bytes=1,
                max_entries=2,
                max_manifest_bytes=32,
                max_path_bytes=12,
                max_total_file_bytes=64,
            )
            inspected = native_preview.inspect_native_preview_tree(
                "tree.m7a", "pw", max_archive_bytes=99, max_data_records=3
            )

        self.assertTrue(decoded.hash_verified)
        self.assertTrue(inspected.hash_verified)
        backend.decode_tree.assert_called_once_with(
            "tree.m7a",
            "restored",
            b"pw\x00",
            max_output_bytes=1,
            max_encoded_bytes=8 * 1024**3 + 16 * 1024**2,
            max_segments=131_072,
            max_records=2_000_000,
            max_expansion_ratio=16_384,
            max_archive_bytes=8 * 1024**3 + 80 * 1024**2,
            max_data_records=1_000_000,
            max_kdf_log_n=17,
            max_entries=2,
            max_manifest_bytes=32,
            max_path_bytes=12,
            max_total_file_bytes=64,
        )
        backend.inspect_tree.assert_called_once_with(
            "tree.m7a",
            b"pw",
            max_output_bytes=8 * 1024**3,
            max_encoded_bytes=8 * 1024**3 + 16 * 1024**2,
            max_segments=131_072,
            max_records=2_000_000,
            max_expansion_ratio=16_384,
            max_archive_bytes=99,
            max_data_records=3,
            max_kdf_log_n=17,
            max_entries=100_000,
            max_manifest_bytes=64 * 1024**2,
            max_path_bytes=4096,
            max_total_file_bytes=8 * 1024**3,
        )

    def test_invalid_tree_limits_fail_before_native_backend_entry(self) -> None:
        native_preview = _module()
        backend = _fake_backend()

        with patch.object(native_preview, "_backend", backend):
            with self.assertRaisesRegex(ValueError, "max_entries"):
                native_preview.encode_native_preview_tree(
                    "project", "project.m7a", "password", max_entries=0
                )
            with self.assertRaisesRegex(ValueError, "max_manifest_bytes"):
                native_preview.inspect_native_preview_tree(
                    "project.m7a", "password", max_manifest_bytes=15
                )
            with self.assertRaisesRegex(ValueError, "max_path_bytes"):
                native_preview.decode_native_preview_tree(
                    "project.m7a", "restored", "password", max_path_bytes=0
                )

        backend.encode_tree.assert_not_called()
        backend.inspect_tree.assert_not_called()
        backend.decode_tree.assert_not_called()

    def test_backend_errors_are_translated_without_losing_the_cause(self) -> None:
        native_preview = _module()
        cases = (
            (
                _BackendAuthenticationError("backend detail must not escape"),
                AuthenticationError,
                "wrong password or archive was modified",
            ),
            (
                _BackendFormatError("bad authenticated header"),
                ArchiveFormatError,
                "bad authenticated header",
            ),
            (_BackendOptionsError("invalid ceiling"), ValueError, "invalid ceiling"),
            (_BackendCodecError("codec failed"), MosaicError, "codec failed"),
        )

        for backend_error, expected_type, expected_message in cases:
            backend = _fake_backend()
            backend.inspect_file.side_effect = backend_error
            with (
                self.subTest(error=type(backend_error).__name__),
                patch.object(native_preview, "_backend", backend),
                self.assertRaisesRegex(expected_type, expected_message) as raised,
            ):
                native_preview.inspect_native_preview_file("archive.m7a", "password")
            self.assertIs(raised.exception.__cause__, backend_error)

    def test_os_errors_remain_os_errors(self) -> None:
        native_preview = _module()
        backend = _fake_backend()
        failure = FileNotFoundError(2, "missing", "archive.m7a")
        backend.inspect_file.side_effect = failure

        with (
            patch.object(native_preview, "_backend", backend),
            self.assertRaises(FileNotFoundError) as raised,
        ):
            native_preview.inspect_native_preview_file("archive.m7a", "password")

        self.assertIs(raised.exception, failure)

    def test_backend_cannot_spoof_the_fixed_preview_identity(self) -> None:
        native_preview = _module()
        invalid = dict(EXPECTED_STATS)
        invalid["stable"] = True
        backend = _fake_backend(result=invalid)

        with (
            patch.object(native_preview, "_backend", backend),
            self.assertRaisesRegex(MosaicError, "invalid native preview statistics"),
        ):
            native_preview.inspect_native_preview_file("archive.m7a", "password")

    def test_backend_counters_must_partition_every_inner_record(self) -> None:
        native_preview = _module()
        invalid = dict(EXPECTED_STATS)
        invalid["record_count"] = 4
        backend = _fake_backend(result=invalid)

        with (
            patch.object(native_preview, "_backend", backend),
            self.assertRaisesRegex(MosaicError, "record counters are inconsistent"),
        ):
            native_preview.inspect_native_preview_file("archive.m7a", "password")


if __name__ == "__main__":
    unittest.main()
