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
fn authenticated_tree_round_trips_unicode_empty_directories_and_deduplication() -> io::Result<()>
{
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
    assert_eq!(encoded.archive.archive_bytes, inspected.archive.archive_bytes);
    assert_eq!(encoded.archive.archive_bytes, decoded.archive.archive_bytes);
    assert_eq!(encoded.manifest_bytes, inspected.manifest_bytes);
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
    let archive = workspace.path().join("tree.m7a");
    fs::create_dir(&source)?;
    fs::write(source.join("CON.txt"), b"reserved on Windows")?;

    assert!(encode_authenticated_tree(&source, &archive, PASSWORD, encode_options()).is_err());
    assert!(!archive.exists());
    fs::remove_file(source.join("CON.txt"))?;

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
