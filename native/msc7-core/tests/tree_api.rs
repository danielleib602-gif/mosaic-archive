use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use mosaic_msc7_core::{
    AuthenticatedDecodeOptions, AuthenticatedEncodeOptions, DecodeOptions, EncodeOptions, Error,
    TreeDecodeOptions, TreeEncodeOptions, decode_authenticated_tree, encode_authenticated_tree,
    inspect_authenticated_tree,
};

const PASSWORD: &[u8] = b"tree preview password";
const WRONG_PASSWORD: &[u8] = b"incorrect tree preview password";
const FAST_KDF_LOG_N: u8 = 14;

fn encode_options() -> TreeEncodeOptions {
    TreeEncodeOptions {
        authenticated: AuthenticatedEncodeOptions {
            core: EncodeOptions {
                threads: 2,
                ..EncodeOptions::default()
            },
            kdf_log_n: FAST_KDF_LOG_N,
        },
        ..TreeEncodeOptions::default()
    }
}

fn decode_options() -> TreeDecodeOptions {
    TreeDecodeOptions {
        authenticated: AuthenticatedDecodeOptions {
            core: DecodeOptions {
                ..DecodeOptions::default()
            },
            ..AuthenticatedDecodeOptions::default()
        },
        ..TreeDecodeOptions::default()
    }
}

fn authenticated_inner(inner: &[u8]) -> io::Result<Vec<u8>> {
    let mut archive = Vec::new();
    mosaic_msc7_core::encode_authenticated(
        inner,
        &mut archive,
        PASSWORD,
        AuthenticatedEncodeOptions {
            kdf_log_n: FAST_KDF_LOG_N,
            ..AuthenticatedEncodeOptions::default()
        },
    )
    .map_err(io::Error::other)?;
    Ok(archive)
}

fn files_under(root: &Path) -> io::Result<Vec<(PathBuf, Vec<u8>)>> {
    let mut pending = vec![(root.to_path_buf(), PathBuf::new())];
    let mut files = Vec::new();
    while let Some((directory, relative)) = pending.pop() {
        let mut entries = fs::read_dir(directory)?
            .map(|entry| entry.map(|entry| entry.path()))
            .collect::<io::Result<Vec<_>>>()?;
        entries.sort();
        for entry in entries {
            let name = entry
                .file_name()
                .ok_or_else(|| io::Error::other("tree entry has no name"))?;
            let child_relative = relative.join(name);
            let metadata = fs::symlink_metadata(&entry)?;
            if metadata.is_dir() {
                pending.push((entry, child_relative));
            } else {
                files.push((child_relative, fs::read(entry)?));
            }
        }
    }
    files.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(files)
}

fn assert_invalid_input(error: Error) {
    match error {
        Error::Io(error) => assert_eq!(error.kind(), io::ErrorKind::InvalidInput),
        other => panic!("expected invalid-input I/O error, got {other}"),
    }
}

#[test]
fn authenticated_tree_round_trips_unicode_empty_directories_and_deduplication() -> io::Result<()> {
    let workspace = tempfile::tempdir()?;
    let source = workspace.path().join("source tree 🧩");
    let archive = workspace.path().join("tree.m7a");
    let destination = workspace.path().join("restored tree");
    fs::create_dir_all(source.join("資料/空"))?;
    fs::create_dir_all(source.join("repeat"))?;
    let repeated = b"same tree data across different files\0".repeat(40_000);
    fs::write(source.join("repeat/first.bin"), &repeated)?;
    fs::write(source.join("資料/second.bin"), &repeated)?;
    fs::write(source.join("empty"), b"")?;

    let encoded = encode_authenticated_tree(&source, &archive, PASSWORD, encode_options())
        .expect("tree should encode");
    let inspected = inspect_authenticated_tree(&archive, PASSWORD, decode_options())
        .expect("tree should inspect");
    let decoded = decode_authenticated_tree(&archive, &destination, PASSWORD, decode_options())
        .expect("tree should decode");

    assert_eq!(files_under(&source)?, files_under(&destination)?);
    assert!(destination.join("資料/空").is_dir());
    assert_eq!(encoded.file_count, 3);
    assert_eq!(encoded.directory_count, 3);
    assert_eq!(encoded.total_file_bytes, (repeated.len() * 2) as u64);
    assert_eq!(
        encoded.archive.archive_bytes,
        inspected.archive.archive_bytes
    );
    assert_eq!(encoded.archive.archive_bytes, decoded.archive.archive_bytes);
    assert_eq!(encoded.manifest_bytes, inspected.manifest_bytes);
    Ok(())
}

#[test]
fn file_edges_recover_duplicate_binary_files_with_unrelated_neighbors() -> io::Result<()> {
    let workspace = tempfile::tempdir()?;
    let source = workspace.path().join("source");
    let archive = workspace.path().join("tree.m7a");
    let destination = workspace.path().join("restored");
    fs::create_dir(&source)?;
    let mut state = 0x1234_5678_9abc_def0_u64;
    let block: Vec<u8> = (0..mosaic_msc7_core::AVG_CHUNK_SIZE)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect();
    fs::write(source.join("1"), b"first prefix")?;
    fs::write(source.join("2"), &block)?;
    fs::write(source.join("3"), b"a different prefix")?;
    fs::write(source.join("4"), &block)?;
    fs::write(source.join("5"), &block)?;
    let mut shifted = b"updated local metadata\n".to_vec();
    shifted.extend_from_slice(&block);
    fs::write(source.join("6"), shifted)?;
    let stats = encode_authenticated_tree(&source, &archive, PASSWORD, encode_options())
        .expect("duplicate tree should encode");
    assert!(stats.archive.core.deduplicated_records >= 3);
    assert!(stats.archive.archive_bytes < block.len() as u64 + 8192);
    decode_authenticated_tree(&archive, &destination, PASSWORD, decode_options())
        .expect("file boundaries must survive restoration");
    assert_eq!(files_under(&source)?, files_under(&destination)?);
    Ok(())
}

#[test]
fn authentication_failure_preserves_existing_tree_destination() -> io::Result<()> {
    let workspace = tempfile::tempdir()?;
    let source = workspace.path().join("source");
    let archive = workspace.path().join("tree.m7a");
    let destination = workspace.path().join("existing");
    fs::create_dir(&source)?;
    fs::write(source.join("payload"), b"authenticated tree payload")?;
    fs::create_dir(&destination)?;
    fs::write(destination.join("sentinel"), b"preserve me")?;
    encode_authenticated_tree(&source, &archive, PASSWORD, encode_options())
        .expect("tree should encode");

    decode_authenticated_tree(&archive, &destination, WRONG_PASSWORD, decode_options())
        .expect_err("wrong password must fail");

    assert_eq!(fs::read(destination.join("sentinel"))?, b"preserve me");
    assert_eq!(fs::read_dir(workspace.path())?.count(), 3);
    Ok(())
}

#[test]
fn tree_output_must_be_new_and_archive_cannot_be_inside_source() -> io::Result<()> {
    let workspace = tempfile::tempdir()?;
    let source = workspace.path().join("source");
    fs::create_dir(&source)?;
    fs::write(source.join("payload"), b"source data")?;
    let inside = source.join("archive.m7a");

    assert_invalid_input(
        encode_authenticated_tree(&source, &inside, PASSWORD, encode_options())
            .expect_err("archive must not be written inside its source tree"),
    );

    let existing_destination = workspace.path().join("existing-destination");
    fs::create_dir(&existing_destination)?;
    assert_invalid_input(
        decode_authenticated_tree(
            &workspace.path().join("missing.m7a"),
            &existing_destination,
            PASSWORD,
            decode_options(),
        )
        .expect_err("tree extraction must not merge into an existing directory"),
    );
    Ok(())
}

#[test]
fn tree_encoder_rejects_links_and_portability_collisions() -> io::Result<()> {
    let workspace = tempfile::tempdir()?;
    let source = workspace.path().join("source");
    #[cfg(not(windows))]
    let archive = workspace.path().join("tree.m7a");
    fs::create_dir(&source)?;
    #[cfg(not(windows))]
    for reserved_name in ["CON.txt", "CONIN$.txt", "CONOUT$"] {
        let reserved = source.join(reserved_name);
        fs::write(&reserved, b"reserved on Windows")?;
        assert!(encode_authenticated_tree(&source, &archive, PASSWORD, encode_options()).is_err());
        assert!(!archive.exists());
        fs::remove_file(reserved)?;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        fs::write(source.join("real"), b"target")?;
        symlink("real", source.join("alias"))?;
        assert!(encode_authenticated_tree(&source, &archive, PASSWORD, encode_options()).is_err());
        assert!(!archive.exists());
    }
    Ok(())
}

#[test]
fn tree_limits_fail_before_archive_publication() -> io::Result<()> {
    let workspace = tempfile::tempdir()?;
    let source = workspace.path().join("source");
    let archive = workspace.path().join("tree.m7a");
    fs::create_dir(&source)?;
    fs::write(source.join("payload"), b"more than one byte")?;
    let options = TreeEncodeOptions {
        max_total_file_bytes: 1,
        ..encode_options()
    };

    assert!(encode_authenticated_tree(&source, &archive, PASSWORD, options).is_err());
    assert!(!archive.exists());
    assert_eq!(fs::read_dir(workspace.path())?.count(), 1);
    Ok(())
}

#[test]
fn authenticated_but_unsafe_manifest_is_rejected_before_extraction() -> io::Result<()> {
    let workspace = tempfile::tempdir()?;
    let archive = workspace.path().join("unsafe.m7a");
    let destination = workspace.path().join("restored");
    for path in [
        "../escaped",
        "CON.txt",
        "CONIN$.txt",
        "C:/escape",
        "missing/parent/file",
    ] {
        let mut manifest = Vec::new();
        manifest.extend_from_slice(&[1, 0, 0, 0]);
        manifest.extend_from_slice(&(path.len() as u32).to_le_bytes());
        manifest.extend_from_slice(&0_u64.to_le_bytes());
        manifest.extend_from_slice(path.as_bytes());
        let mut inner = vec![0_u8; 32];
        inner[..4].copy_from_slice(b"M7T0");
        inner[4..6].copy_from_slice(&1_u16.to_le_bytes());
        inner[8..12].copy_from_slice(&1_u32.to_le_bytes());
        inner[16..24].copy_from_slice(&(manifest.len() as u64).to_le_bytes());
        inner.extend_from_slice(&manifest);
        fs::write(&archive, authenticated_inner(&inner)?)?;

        assert!(matches!(
            decode_authenticated_tree(&archive, &destination, PASSWORD, decode_options()),
            Err(Error::InvalidFormat(_))
        ));
        assert!(!destination.exists());
        assert!(!workspace.path().join("escaped").exists());
        assert_eq!(fs::read_dir(workspace.path())?.count(), 1);
    }
    Ok(())
}

#[test]
fn authenticated_file_digest_failure_removes_staging_tree() -> io::Result<()> {
    let workspace = tempfile::tempdir()?;
    let archive = workspace.path().join("bad-digest.m7a");
    let destination = workspace.path().join("restored");
    let path = b"payload";
    let content = b"tree payload";
    let mut manifest = Vec::new();
    manifest.extend_from_slice(&[2, 0, 0, 0]);
    manifest.extend_from_slice(&(path.len() as u32).to_le_bytes());
    manifest.extend_from_slice(&(content.len() as u64).to_le_bytes());
    manifest.extend_from_slice(path);
    let mut inner = vec![0_u8; 32];
    inner[..4].copy_from_slice(b"M7T0");
    inner[4..6].copy_from_slice(&1_u16.to_le_bytes());
    inner[8..12].copy_from_slice(&1_u32.to_le_bytes());
    inner[12..16].copy_from_slice(&1_u32.to_le_bytes());
    inner[16..24].copy_from_slice(&(manifest.len() as u64).to_le_bytes());
    inner[24..32].copy_from_slice(&(content.len() as u64).to_le_bytes());
    inner.extend_from_slice(&manifest);
    inner.extend_from_slice(content);
    inner.extend_from_slice(&[0; 32]);
    fs::write(&archive, authenticated_inner(&inner)?)?;

    assert!(matches!(
        decode_authenticated_tree(&archive, &destination, PASSWORD, decode_options()),
        Err(Error::InvalidFormat(_))
    ));
    assert!(!destination.exists());
    assert_eq!(fs::read_dir(workspace.path())?.count(), 1);
    Ok(())
}

#[cfg(unix)]
#[test]
fn tree_cli_encodes_more_entries_than_the_open_file_limit() -> io::Result<()> {
    let workspace = tempfile::tempdir()?;
    let source = workspace.path().join("source");
    let archive = workspace.path().join("tree.m7a");
    fs::create_dir(&source)?;
    let mut directory = source.clone();
    for _ in 0..72 {
        fs::write(directory.join("z"), b"payload")?;
        directory.push("a");
        fs::create_dir(&directory)?;
    }

    // Set the limit in a child only. Pass every path as a positional argument.
    let output = std::process::Command::new("/bin/sh")
        .args(["-c", "ulimit -n 64 && exec \"$@\"", "mosaic-low-fd"])
        .arg(env!("CARGO_BIN_EXE_mosaic-msc7-lab"))
        .args([
            "encode-tree-auth",
            "--password-env",
            "MOSAIC_TREE_TEST_PASSWORD",
            "--threads",
            "1",
            "--kdf-log-n",
            "14",
        ])
        .env("MOSAIC_TREE_TEST_PASSWORD", "tree preview password")
        .arg(&source)
        .arg(&archive)
        .output()?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stats = inspect_authenticated_tree(&archive, PASSWORD, decode_options())
        .expect("the low-descriptor tree must authenticate");
    assert_eq!(stats.file_count, 72);
    assert_eq!(stats.directory_count, 72);
    assert_eq!(stats.total_file_bytes, 72 * 7);
    Ok(())
}

#[cfg(unix)]
#[test]
fn encoder_rejects_casefold_collisions_and_hardlink_archive_aliases() -> io::Result<()> {
    let workspace = tempfile::tempdir()?;
    let source = workspace.path().join("source");
    let archive = workspace.path().join("tree.m7a");
    fs::create_dir(&source)?;
    fs::write(source.join("Readme"), b"one")?;
    // Case-insensitive filesystems cannot create this pair.
    if !source.join("README").try_exists()? {
        fs::write(source.join("README"), b"two")?;
        assert!(encode_authenticated_tree(&source, &archive, PASSWORD, encode_options()).is_err());
        assert!(!archive.exists());
        fs::remove_file(source.join("README"))?;
    }
    fs::remove_file(source.join("Readme"))?;
    let payload = source.join("payload");
    fs::write(&payload, b"must not be replaced")?;
    fs::hard_link(&payload, &archive)?;
    assert_invalid_input(
        encode_authenticated_tree(&source, &archive, PASSWORD, encode_options())
            .expect_err("archive hardlink must not alias a tree file"),
    );
    assert_eq!(fs::read(&payload)?, b"must not be replaced");
    Ok(())
}
