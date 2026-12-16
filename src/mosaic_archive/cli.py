"""Command-line interface for Mosaic Archive."""

from __future__ import annotations

import argparse
import dataclasses
import getpass
import io
import json
import os
import sys
from collections.abc import Mapping
from contextlib import redirect_stderr
from pathlib import Path
from typing import Any, cast

from mosaic_archive.archive_api import decode_path, encode_path, inspect_path
from mosaic_archive.benchmark import benchmark_path
from mosaic_archive.compatibility import current_policy
from mosaic_archive.exceptions import MosaicError
from mosaic_archive.native_preview import (
    DEFAULT_KDF_LOG_N as NATIVE_DEFAULT_KDF_LOG_N,
)
from mosaic_archive.native_preview import (
    DEFAULT_MAX_ARCHIVE_BYTES as NATIVE_DEFAULT_MAX_ARCHIVE_BYTES,
)
from mosaic_archive.native_preview import (
    DEFAULT_MAX_DATA_RECORDS as NATIVE_DEFAULT_MAX_DATA_RECORDS,
)
from mosaic_archive.native_preview import (
    DEFAULT_MAX_ENCODED_BYTES as NATIVE_DEFAULT_MAX_ENCODED_BYTES,
)
from mosaic_archive.native_preview import (
    DEFAULT_MAX_EXPANSION_RATIO as NATIVE_DEFAULT_MAX_EXPANSION_RATIO,
)
from mosaic_archive.native_preview import (
    DEFAULT_MAX_INPUT_BYTES as NATIVE_DEFAULT_MAX_INPUT_BYTES,
)
from mosaic_archive.native_preview import (
    DEFAULT_MAX_OUTPUT_BYTES as NATIVE_DEFAULT_MAX_OUTPUT_BYTES,
)
from mosaic_archive.native_preview import (
    DEFAULT_MAX_RECORDS as NATIVE_DEFAULT_MAX_RECORDS,
)
from mosaic_archive.native_preview import (
    DEFAULT_MAX_SEGMENTS as NATIVE_DEFAULT_MAX_SEGMENTS,
)
from mosaic_archive.native_preview import (
    DEFAULT_MAX_TREE_ENTRIES as NATIVE_DEFAULT_MAX_TREE_ENTRIES,
)
from mosaic_archive.native_preview import (
    DEFAULT_MAX_TREE_MANIFEST_BYTES as NATIVE_DEFAULT_MAX_TREE_MANIFEST_BYTES,
)
from mosaic_archive.native_preview import (
    DEFAULT_MAX_TREE_PATH_BYTES as NATIVE_DEFAULT_MAX_TREE_PATH_BYTES,
)
from mosaic_archive.native_preview import (
    DEFAULT_MAX_TREE_TOTAL_FILE_BYTES as NATIVE_DEFAULT_MAX_TREE_TOTAL_FILE_BYTES,
)
from mosaic_archive.native_preview import (
    decode_native_preview_file,
    decode_native_preview_tree,
    encode_native_preview_file,
    encode_native_preview_tree,
    inspect_native_preview_file,
    inspect_native_preview_tree,
)
from mosaic_archive.release_readiness import evaluate_release_readiness
from mosaic_archive.resource_limits import (
    DEFAULT_MAX_FRAME_COUNT,
    DEFAULT_MAX_LEGACY_ARCHIVE_SIZE,
    DEFAULT_MAX_OUTPUT_SIZE,
)
from mosaic_archive.stream_archive import ProgressEvent

_NATIVE_PREVIEW_COMMANDS = frozenset(
    {
        "encode-native-preview",
        "decode-native-preview",
        "inspect-native-preview",
        "encode-native-preview-tree",
        "decode-native-preview-tree",
        "inspect-native-preview-tree",
    }
)
_LEGACY_COMMANDS = frozenset(
    {"encode", "decode", "inspect", "benchmark", "compatibility", "readiness"}
)
_NATIVE_LITERAL_PASSWORD_ERROR = (
    "literal password arguments are not accepted; use --password-env NAME"
)
_NATIVE_ARGUMENT_ERROR = "invalid native preview arguments; use --help for usage"


def _add_password_options(parser: argparse.ArgumentParser) -> None:
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--password",
        help="archive password (visible to local process inspection; prompting is safer)",
    )
    group.add_argument(
        "--password-env",
        metavar="NAME",
        help="read the archive password from environment variable NAME",
    )


def _add_native_password_options(parser: argparse.ArgumentParser) -> None:
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--password", help=argparse.SUPPRESS)
    group.add_argument(
        "--password-env",
        metavar="NAME",
        help="read the preview password from environment variable NAME",
    )


def _add_native_decode_limit_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--max-output-bytes",
        type=int,
        default=NATIVE_DEFAULT_MAX_OUTPUT_BYTES,
        help="maximum restored bytes (default: 8 GiB)",
    )
    parser.add_argument(
        "--max-encoded-bytes",
        type=int,
        default=NATIVE_DEFAULT_MAX_ENCODED_BYTES,
        help="maximum inner M7R0 bytes (default: 8 GiB plus 16 MiB)",
    )
    parser.add_argument(
        "--max-segments",
        type=int,
        default=NATIVE_DEFAULT_MAX_SEGMENTS,
        help="maximum inner segment count (default: 131072)",
    )
    parser.add_argument(
        "--max-records",
        type=int,
        default=NATIVE_DEFAULT_MAX_RECORDS,
        help="maximum inner record count (default: 2000000)",
    )
    parser.add_argument(
        "--max-expansion-ratio",
        type=int,
        default=NATIVE_DEFAULT_MAX_EXPANSION_RATIO,
        help="maximum cumulative inner expansion ratio (default: 16384)",
    )
    parser.add_argument(
        "--max-archive-bytes",
        type=int,
        default=NATIVE_DEFAULT_MAX_ARCHIVE_BYTES,
        help="maximum complete M7A0 bytes (default: 8 GiB plus 80 MiB)",
    )
    parser.add_argument(
        "--max-data-records",
        type=int,
        default=NATIVE_DEFAULT_MAX_DATA_RECORDS,
        help="maximum authenticated data records (default: 1000000)",
    )
    parser.add_argument(
        "--max-kdf-log-n",
        type=int,
        default=NATIVE_DEFAULT_KDF_LOG_N,
        help="maximum accepted scrypt log2(N), from 14 to 18 (default: 17)",
    )


def _add_native_tree_limit_options(parser: argparse.ArgumentParser) -> None:
    _add_native_decode_limit_options(parser)
    parser.add_argument(
        "--max-entries",
        type=int,
        default=NATIVE_DEFAULT_MAX_TREE_ENTRIES,
        help="maximum files and directories in the tree (default: 100000)",
    )
    parser.add_argument(
        "--max-manifest-bytes",
        type=int,
        default=NATIVE_DEFAULT_MAX_TREE_MANIFEST_BYTES,
        help="maximum canonical manifest size (default: 64 MiB)",
    )
    parser.add_argument(
        "--max-path-bytes",
        type=int,
        default=NATIVE_DEFAULT_MAX_TREE_PATH_BYTES,
        help="maximum UTF-8 bytes in one relative path (default: 4096)",
    )
    parser.add_argument(
        "--max-total-file-bytes",
        type=int,
        default=NATIVE_DEFAULT_MAX_TREE_TOTAL_FILE_BYTES,
        help="maximum sum of restored file bytes (default: 8 GiB)",
    )


def _add_common_encode_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--chunk-size",
        type=int,
        default=65_536,
        help="target average content-defined chunk size (power of two)",
    )
    parser.add_argument("--cdc-min-size", type=int)
    parser.add_argument("--cdc-max-size", type=int)
    parser.add_argument(
        "--profile",
        choices=("fast", "balanced", "research"),
        default="balanced",
        help="codec search profile (default: balanced)",
    )
    parser.add_argument(
        "--padding-size",
        type=int,
        default=1024,
        help="per-frame length-hiding bucket (default: 1024; use 4096+ for more privacy)",
    )
    parser.add_argument(
        "--kdf-log-n",
        type=int,
        default=15,
        help="scrypt N as log2(N), from 14 to 18 (default: 15)",
    )


def _add_progress_option(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--progress",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="show or suppress progress (default: show on an interactive terminal)",
    )


def _add_decode_limit_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--max-output-size",
        type=int,
        default=DEFAULT_MAX_OUTPUT_SIZE,
        help="maximum restored bytes (default: 1 TiB)",
    )
    parser.add_argument(
        "--max-frame-count",
        type=int,
        default=DEFAULT_MAX_FRAME_COUNT,
        help="maximum authenticated data frames or blocks (default: 1000000)",
    )
    parser.add_argument(
        "--max-legacy-archive-size",
        type=int,
        default=DEFAULT_MAX_LEGACY_ARCHIVE_SIZE,
        help="maximum whole-buffer MSC1 archive bytes (default: 1 GiB)",
    )


class _ProgressPrinter:
    def __init__(self) -> None:
        self._finished = False

    def __call__(self, event: ProgressEvent) -> None:
        if event.total_bytes:
            percentage = min(100.0, (event.completed_bytes / event.total_bytes) * 100)
            detail = f"{percentage:6.2f}%"
        else:
            detail = f"{event.completed_files}/{event.total_files} files"
        print(
            f"\r{event.stage.title()}: {detail}",
            end="",
            file=sys.stderr,
            flush=True,
        )
        finished = (
            event.completed_bytes >= event.total_bytes
            and event.completed_files >= event.total_files
        )
        if finished and not self._finished:
            print(file=sys.stderr)
            self._finished = True


def _password_from_args(arguments: argparse.Namespace) -> str:
    if arguments.password is not None:
        password = arguments.password
    elif arguments.password_env is not None:
        try:
            password = os.environ[arguments.password_env]
        except KeyError as error:
            raise ValueError(
                f"password environment variable is not set: {arguments.password_env}"
            ) from error
    else:
        password = getpass.getpass("Password: ")
    if not password:
        raise ValueError("password must not be empty")
    return cast(str, password)


def _native_password_from_args(arguments: argparse.Namespace) -> str:
    if arguments.password is not None:
        raise ValueError(_NATIVE_LITERAL_PASSWORD_ERROR)
    if arguments.password_env is not None and (
        not arguments.password_env or any(char in arguments.password_env for char in "\x00=")
    ):
        raise ValueError("password environment variable names may not contain NUL or '='")
    return _password_from_args(arguments)


def _jsonable(value: Any) -> Any:
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {
            field.name: _jsonable(getattr(value, field.name))
            for field in dataclasses.fields(value)
        }
    if isinstance(value, Mapping):
        return {str(key): _jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    return value


def _human_size(size: int) -> str:
    value = float(size)
    units = ("B", "KiB", "MiB", "GiB", "TiB")
    for unit in units:
        if value < 1024 or unit == units[-1]:
            return f"{value:.2f} {unit}" if unit != "B" else f"{int(value)} B"
        value /= 1024
    return f"{size} B"


def _print_result(operation: str, result: Any, as_json: bool) -> None:
    data = {"operation": operation, **_jsonable(result)}
    if as_json:
        print(json.dumps(data, indent=2, sort_keys=True))
        return
    print(f"Mosaic Archive - {operation}")
    for key, value in data.items():
        if key == "operation":
            continue
        label = key.replace("_", " ").title()
        if key.endswith("_size") or key.endswith("_bytes") or key == "padding_overhead":
            print(f"{label}: {_human_size(int(value))}")
        elif isinstance(value, float):
            print(f"{label}: {value:.6f}")
        elif isinstance(value, dict):
            print(f"{label}: {json.dumps(value, sort_keys=True)}")
        else:
            print(f"{label}: {value}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="msc",
        description="Adaptive, padded, authenticated file/folder archives (experimental alpha).",
    )
    parser.add_argument("--version", action="version", version="msc 0.39.0")
    subparsers = parser.add_subparsers(dest="command", required=True)

    encode_parser = subparsers.add_parser("encode", help="create an encrypted .msc archive")
    encode_parser.add_argument("input", type=Path)
    encode_parser.add_argument("output", type=Path)
    _add_password_options(encode_parser)
    _add_common_encode_options(encode_parser)
    encode_parser.add_argument(
        "--format",
        choices=("stable", "solid"),
        default="stable",
        help="archive format (default: stable MSC6; solid selects experimental MSR2)",
    )
    _add_progress_option(encode_parser)
    encode_parser.add_argument("--json", action="store_true")

    decode_parser = subparsers.add_parser("decode", help="authenticate and restore an archive")
    decode_parser.add_argument("archive", type=Path)
    decode_parser.add_argument("output", type=Path)
    _add_password_options(decode_parser)
    _add_progress_option(decode_parser)
    _add_decode_limit_options(decode_parser)
    decode_parser.add_argument("--json", action="store_true")

    inspect_parser = subparsers.add_parser("inspect", help="verify and explain an archive")
    inspect_parser.add_argument("archive", type=Path)
    _add_password_options(inspect_parser)
    _add_decode_limit_options(inspect_parser)
    inspect_parser.add_argument("--json", action="store_true")

    native_encode_parser = subparsers.add_parser(
        "encode-native-preview",
        help="encode one file with the non-stable authenticated M7A0 native preview",
        allow_abbrev=False,
    )
    native_encode_parser.add_argument("input", type=Path)
    native_encode_parser.add_argument("output", type=Path)
    _add_native_password_options(native_encode_parser)
    native_encode_parser.add_argument("--threads", type=int, default=1)
    native_encode_parser.add_argument(
        "--kdf-log-n", type=int, default=NATIVE_DEFAULT_KDF_LOG_N
    )
    native_encode_parser.add_argument(
        "--max-input-bytes", type=int, default=NATIVE_DEFAULT_MAX_INPUT_BYTES
    )
    native_encode_parser.add_argument("--json", action="store_true")

    native_decode_parser = subparsers.add_parser(
        "decode-native-preview",
        help="authenticate and restore one non-stable M7A0 preview file",
        allow_abbrev=False,
    )
    native_decode_parser.add_argument("archive", type=Path)
    native_decode_parser.add_argument("output", type=Path)
    _add_native_password_options(native_decode_parser)
    _add_native_decode_limit_options(native_decode_parser)
    native_decode_parser.add_argument("--json", action="store_true")

    native_inspect_parser = subparsers.add_parser(
        "inspect-native-preview",
        help="fully authenticate and explain one non-stable M7A0 preview file",
        allow_abbrev=False,
    )
    native_inspect_parser.add_argument("archive", type=Path)
    _add_native_password_options(native_inspect_parser)
    _add_native_decode_limit_options(native_inspect_parser)
    native_inspect_parser.add_argument("--json", action="store_true")

    native_tree_encode_parser = subparsers.add_parser(
        "encode-native-preview-tree",
        help="encode a directory tree with the non-stable authenticated M7A0/M7T0 preview",
        allow_abbrev=False,
    )
    native_tree_encode_parser.add_argument("input", type=Path)
    native_tree_encode_parser.add_argument("output", type=Path)
    _add_native_password_options(native_tree_encode_parser)
    native_tree_encode_parser.add_argument("--threads", type=int, default=1)
    native_tree_encode_parser.add_argument(
        "--kdf-log-n", type=int, default=NATIVE_DEFAULT_KDF_LOG_N
    )
    native_tree_encode_parser.add_argument(
        "--max-input-bytes", type=int, default=NATIVE_DEFAULT_MAX_INPUT_BYTES
    )
    native_tree_encode_parser.add_argument(
        "--max-entries", type=int, default=NATIVE_DEFAULT_MAX_TREE_ENTRIES
    )
    native_tree_encode_parser.add_argument(
        "--max-manifest-bytes", type=int, default=NATIVE_DEFAULT_MAX_TREE_MANIFEST_BYTES
    )
    native_tree_encode_parser.add_argument(
        "--max-path-bytes", type=int, default=NATIVE_DEFAULT_MAX_TREE_PATH_BYTES
    )
    native_tree_encode_parser.add_argument(
        "--max-total-file-bytes", type=int, default=NATIVE_DEFAULT_MAX_TREE_TOTAL_FILE_BYTES
    )
    native_tree_encode_parser.add_argument("--json", action="store_true")

    native_tree_decode_parser = subparsers.add_parser(
        "decode-native-preview-tree",
        help="authenticate and restore an M7A0/M7T0 preview into a new directory",
        allow_abbrev=False,
    )
    native_tree_decode_parser.add_argument("archive", type=Path)
    native_tree_decode_parser.add_argument("output", type=Path)
    _add_native_password_options(native_tree_decode_parser)
    _add_native_tree_limit_options(native_tree_decode_parser)
    native_tree_decode_parser.add_argument("--json", action="store_true")

    native_tree_inspect_parser = subparsers.add_parser(
        "inspect-native-preview-tree",
        help="fully authenticate and verify an M7A0/M7T0 tree archive",
        allow_abbrev=False,
    )
    native_tree_inspect_parser.add_argument("archive", type=Path)
    _add_native_password_options(native_tree_inspect_parser)
    _add_native_tree_limit_options(native_tree_inspect_parser)
    native_tree_inspect_parser.add_argument("--json", action="store_true")

    benchmark_parser = subparsers.add_parser(
        "benchmark", help="measure an encode/decode round trip"
    )
    benchmark_parser.add_argument("input", type=Path)
    _add_password_options(benchmark_parser)
    _add_common_encode_options(benchmark_parser)
    benchmark_parser.add_argument(
        "--format",
        choices=("stable", "solid"),
        default="stable",
        help="archive format to benchmark (default: stable MSC6)",
    )
    benchmark_parser.add_argument(
        "--compare",
        action="store_true",
        help="also benchmark ZIP, gzip, zstd, and 7-Zip when supported/installed",
    )
    benchmark_parser.add_argument("--json", action="store_true")

    compatibility_parser = subparsers.add_parser(
        "compatibility",
        help="show format, upgrade, and deprecation guarantees",
    )
    compatibility_parser.add_argument("--json", action="store_true")

    readiness_parser = subparsers.add_parser(
        "readiness",
        help="evaluate the ten committed MSC 1.0 release gates",
    )
    readiness_parser.add_argument("--root", type=Path, default=Path("."))
    readiness_parser.add_argument(
        "--release-tag",
        help="annotated stable tag containing schema-v3 external evidence",
    )
    readiness_parser.add_argument(
        "--release-commit",
        help="exact checked-out commit expected to be targeted by --release-tag",
    )
    readiness_parser.add_argument(
        "--review-bundle",
        type=Path,
        help="deterministic source bundle whose SHA-256 must match tag evidence",
    )
    readiness_requirements = readiness_parser.add_mutually_exclusive_group()
    readiness_requirements.add_argument(
        "--require-automatic",
        action="store_true",
        help="fail when any repository-verifiable 1.0 gate is incomplete",
    )
    readiness_requirements.add_argument(
        "--require-ready",
        action="store_true",
        help="fail unless every automatic and external 1.0 gate is complete",
    )
    readiness_parser.add_argument("--json", action="store_true")
    return parser


def _run(arguments: argparse.Namespace) -> None:
    if arguments.command == "compatibility":
        _print_result(arguments.command, current_policy(), arguments.json)
        return
    if arguments.command == "readiness":
        readiness = evaluate_release_readiness(
            arguments.root,
            release_tag=arguments.release_tag,
            release_commit=arguments.release_commit,
            review_bundle=arguments.review_bundle,
        )
        if arguments.require_automatic and not readiness.automatic_ready:
            raise ValueError("one or more automatic MSC 1.0 gates are incomplete")
        if arguments.require_ready and not readiness.ready_for_1_0:
            raise ValueError(
                "one or more MSC 1.0 release gates are incomplete or the stable "
                "tag is not bound to the reviewed commit"
            )
        _print_result(
            arguments.command,
            readiness,
            arguments.json,
        )
        return
    password = (
        _native_password_from_args(arguments)
        if arguments.command in _NATIVE_PREVIEW_COMMANDS
        else _password_from_args(arguments)
    )
    progress = None
    if arguments.command in {"encode", "decode"}:
        show_progress = arguments.progress
        if show_progress is None:
            show_progress = sys.stderr.isatty() and not arguments.json
        if show_progress:
            progress = _ProgressPrinter()
    result: Any
    if arguments.command == "encode":
        result = encode_path(
            arguments.input,
            arguments.output,
            password,
            chunk_size=arguments.chunk_size,
            padding_size=arguments.padding_size,
            kdf_log_n=arguments.kdf_log_n,
            cdc_min_size=arguments.cdc_min_size,
            cdc_max_size=arguments.cdc_max_size,
            profile=arguments.profile,
            archive_format=arguments.format,
            progress=progress,
        )
    elif arguments.command == "decode":
        result = decode_path(
            arguments.archive,
            arguments.output,
            password,
            progress=progress,
            max_output_size=arguments.max_output_size,
            max_frame_count=arguments.max_frame_count,
            max_legacy_archive_size=arguments.max_legacy_archive_size,
        )
    elif arguments.command == "inspect":
        result = inspect_path(
            arguments.archive,
            password,
            max_output_size=arguments.max_output_size,
            max_frame_count=arguments.max_frame_count,
            max_legacy_archive_size=arguments.max_legacy_archive_size,
        )
    elif arguments.command == "encode-native-preview":
        result = encode_native_preview_file(
            arguments.input,
            arguments.output,
            password,
            threads=arguments.threads,
            kdf_log_n=arguments.kdf_log_n,
            max_input_bytes=arguments.max_input_bytes,
        )
    elif arguments.command == "decode-native-preview":
        result = decode_native_preview_file(
            arguments.archive,
            arguments.output,
            password,
            max_output_bytes=arguments.max_output_bytes,
            max_encoded_bytes=arguments.max_encoded_bytes,
            max_segments=arguments.max_segments,
            max_records=arguments.max_records,
            max_expansion_ratio=arguments.max_expansion_ratio,
            max_archive_bytes=arguments.max_archive_bytes,
            max_data_records=arguments.max_data_records,
            max_kdf_log_n=arguments.max_kdf_log_n,
        )
    elif arguments.command == "inspect-native-preview":
        result = inspect_native_preview_file(
            arguments.archive,
            password,
            max_output_bytes=arguments.max_output_bytes,
            max_encoded_bytes=arguments.max_encoded_bytes,
            max_segments=arguments.max_segments,
            max_records=arguments.max_records,
            max_expansion_ratio=arguments.max_expansion_ratio,
            max_archive_bytes=arguments.max_archive_bytes,
            max_data_records=arguments.max_data_records,
            max_kdf_log_n=arguments.max_kdf_log_n,
        )
    elif arguments.command == "encode-native-preview-tree":
        result = encode_native_preview_tree(
            arguments.input,
            arguments.output,
            password,
            threads=arguments.threads,
            kdf_log_n=arguments.kdf_log_n,
            max_input_bytes=arguments.max_input_bytes,
            max_entries=arguments.max_entries,
            max_manifest_bytes=arguments.max_manifest_bytes,
            max_path_bytes=arguments.max_path_bytes,
            max_total_file_bytes=arguments.max_total_file_bytes,
        )
    elif arguments.command == "decode-native-preview-tree":
        result = decode_native_preview_tree(
            arguments.archive,
            arguments.output,
            password,
            max_output_bytes=arguments.max_output_bytes,
            max_encoded_bytes=arguments.max_encoded_bytes,
            max_segments=arguments.max_segments,
            max_records=arguments.max_records,
            max_expansion_ratio=arguments.max_expansion_ratio,
            max_archive_bytes=arguments.max_archive_bytes,
            max_data_records=arguments.max_data_records,
            max_kdf_log_n=arguments.max_kdf_log_n,
            max_entries=arguments.max_entries,
            max_manifest_bytes=arguments.max_manifest_bytes,
            max_path_bytes=arguments.max_path_bytes,
            max_total_file_bytes=arguments.max_total_file_bytes,
        )
    elif arguments.command == "inspect-native-preview-tree":
        result = inspect_native_preview_tree(
            arguments.archive,
            password,
            max_output_bytes=arguments.max_output_bytes,
            max_encoded_bytes=arguments.max_encoded_bytes,
            max_segments=arguments.max_segments,
            max_records=arguments.max_records,
            max_expansion_ratio=arguments.max_expansion_ratio,
            max_archive_bytes=arguments.max_archive_bytes,
            max_data_records=arguments.max_data_records,
            max_kdf_log_n=arguments.max_kdf_log_n,
            max_entries=arguments.max_entries,
            max_manifest_bytes=arguments.max_manifest_bytes,
            max_path_bytes=arguments.max_path_bytes,
            max_total_file_bytes=arguments.max_total_file_bytes,
        )
    elif arguments.command == "benchmark":
        result = benchmark_path(
            arguments.input,
            password,
            chunk_size=arguments.chunk_size,
            padding_size=arguments.padding_size,
            kdf_log_n=arguments.kdf_log_n,
            cdc_min_size=arguments.cdc_min_size,
            cdc_max_size=arguments.cdc_max_size,
            profile=arguments.profile,
            archive_format=arguments.format,
            compare=arguments.compare,
        )
    else:
        raise AssertionError(f"unhandled command: {arguments.command}")
    _print_result(arguments.command, result, arguments.json)


def main(argv: list[str] | None = None) -> int:
    arguments_list = list(sys.argv[1:] if argv is None else argv)

    def is_literal_password_option(argument: str) -> bool:
        option = argument.partition("=")[0]
        return option != "--password-env" and option.lower().startswith(("-p", "--p"))

    command_probe_index = 1 if arguments_list[:1] == ["--"] else 0
    first_argument_is_legacy_command = bool(
        len(arguments_list) > command_probe_index
        and arguments_list[command_probe_index] in _LEGACY_COMMANDS
    )
    native_command_index = (
        None
        if first_argument_is_legacy_command
        else next(
            (
                index
                for index, argument in enumerate(arguments_list)
                if argument in _NATIVE_PREVIEW_COMMANDS
            ),
            None,
        )
    )
    sentinel_index = (
        None
        if native_command_index is None
        else next(
            (
                index
                for index, argument in enumerate(arguments_list)
                if index > native_command_index and argument == "--"
            ),
            None,
        )
    )
    scan_end = (
        sentinel_index
        if native_command_index is not None
        and sentinel_index is not None
        and native_command_index < sentinel_index
        else len(arguments_list)
    )
    if native_command_index is not None and any(
        is_literal_password_option(argument) for argument in arguments_list[:scan_end]
    ):
        print(f"msc: error: {_NATIVE_LITERAL_PASSWORD_ERROR}", file=sys.stderr)
        return 2
    parser = build_parser()
    parser_arguments = arguments_list[1:] if arguments_list[:1] == ["--"] else arguments_list
    contains_literal_password_token = native_command_index is not None and any(
        is_literal_password_option(argument) for argument in arguments_list
    )
    if native_command_index is not None:
        # Native parse failures never replay raw argv because an unknown token
        # can itself contain a secret. Successful parsing still permits a
        # legitimate dash-prefixed path after ``--``.
        try:
            with redirect_stderr(io.StringIO()):
                arguments = parser.parse_args(parser_arguments)
        except SystemExit as error:
            if error.code == 2:
                message = (
                    _NATIVE_LITERAL_PASSWORD_ERROR
                    if contains_literal_password_token
                    else _NATIVE_ARGUMENT_ERROR
                )
                print(f"msc: error: {message}", file=sys.stderr)
                return 2
            raise
    else:
        arguments = parser.parse_args(parser_arguments)
    try:
        _run(arguments)
    except (MosaicError, OSError, ValueError) as error:
        print(f"msc: error: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
