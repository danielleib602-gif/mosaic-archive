use std::collections::{HashMap, HashSet};
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use same_file::Handle;
use sha2::{Digest, Sha256};
use tempfile::{NamedTempFile, TempDir};
use unicode_casefold::UnicodeCaseFold;
use unicode_normalization::UnicodeNormalization;

use crate::{
    AuthenticatedDecodeOptions, AuthenticatedEncodeOptions, AuthenticatedStats, Error, Result,
    decode_authenticated, encode_authenticated,
};

const TREE_MAGIC: [u8; 4] = *b"M7T0";
const TREE_VERSION: u16 = 1;
const TREE_HEADER_SIZE: usize = 32;
const MANIFEST_ENTRY_SIZE: usize = 16;
const FILE_DIGEST_SIZE: usize = 32;
const DIRECTORY_KIND: u8 = 1;
const FILE_KIND: u8 = 2;

/// Default maximum number of files and directories carried by a tree archive.
pub const DEFAULT_MAX_TREE_ENTRIES: u32 = 100_000;
/// Default memory bound for the canonical tree manifest.
pub const DEFAULT_MAX_TREE_MANIFEST_BYTES: u64 = 64 * 1024 * 1024;
/// Default maximum UTF-8 bytes in one archive-relative path.
pub const DEFAULT_MAX_TREE_PATH_BYTES: u32 = 4096;
/// Default sum of regular-file bytes carried by a tree archive.
pub const DEFAULT_MAX_TREE_TOTAL_FILE_BYTES: u64 = 8 * 1024 * 1024 * 1024;

/// Options for encoding a directory tree inside the authenticated M7A0 preview.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TreeEncodeOptions {
    /// Compression and authenticated-envelope options.
    pub authenticated: AuthenticatedEncodeOptions,
    /// Maximum total number of files and directories.
    pub max_entries: u32,
    /// Maximum serialized manifest size before any archive is published.
    pub max_manifest_bytes: u64,
    /// Maximum UTF-8 bytes in a single relative path.
    pub max_path_bytes: u32,
    /// Maximum sum of regular-file lengths.
    pub max_total_file_bytes: u64,
}

impl Default for TreeEncodeOptions {
    fn default() -> Self {
        Self {
            authenticated: AuthenticatedEncodeOptions::default(),
            max_entries: DEFAULT_MAX_TREE_ENTRIES,
            max_manifest_bytes: DEFAULT_MAX_TREE_MANIFEST_BYTES,
            max_path_bytes: DEFAULT_MAX_TREE_PATH_BYTES,
            max_total_file_bytes: DEFAULT_MAX_TREE_TOTAL_FILE_BYTES,
        }
    }
}

/// Resource limits for decoding and inspecting authenticated tree previews.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TreeDecodeOptions {
    /// Authenticated-envelope and inner-compression limits.
    pub authenticated: AuthenticatedDecodeOptions,
    /// Maximum total number of files and directories.
    pub max_entries: u32,
    /// Maximum serialized manifest size allocated by the decoder.
    pub max_manifest_bytes: u64,
    /// Maximum UTF-8 bytes in a single relative path.
    pub max_path_bytes: u32,
    /// Maximum sum of regular-file lengths accepted by the decoder.
    pub max_total_file_bytes: u64,
}

impl Default for TreeDecodeOptions {
    fn default() -> Self {
        Self {
            authenticated: AuthenticatedDecodeOptions::default(),
            max_entries: DEFAULT_MAX_TREE_ENTRIES,
            max_manifest_bytes: DEFAULT_MAX_TREE_MANIFEST_BYTES,
            max_path_bytes: DEFAULT_MAX_TREE_PATH_BYTES,
            max_total_file_bytes: DEFAULT_MAX_TREE_TOTAL_FILE_BYTES,
        }
    }
}

/// Tree-level counts and the exact enclosing authenticated archive statistics.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TreeStats {
    /// Statistics for the M7A0 envelope and M7R0 compressed tree stream.
    pub archive: AuthenticatedStats,
    /// Number of regular files.
    pub file_count: u32,
    /// Number of explicit directories (excluding the implicit root).
    pub directory_count: u32,
    /// Sum of regular-file bytes.
    pub total_file_bytes: u64,
    /// Serialized manifest bytes, excluding the fixed tree header.
    pub manifest_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum EntryKind {
    Directory,
    File,
}

struct TreeEntry {
    kind: EntryKind,
    path: String,
    size: u64,
    modified: Option<SystemTime>,
    identity: Handle,
}

impl TreeEntry {
    fn absolute_path(&self, root: &Path) -> PathBuf {
        root.join(self.path.replace('/', std::path::MAIN_SEPARATOR_STR))
    }
}

fn invalid_input(message: &'static str) -> Error {
    Error::Io(io::Error::new(io::ErrorKind::InvalidInput, message))
}

fn invalid_data(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn normalize_tree_decode_error(error: Error) -> Error {
    match error {
        Error::Io(error) if error.kind() == io::ErrorKind::InvalidData => {
            Error::InvalidFormat("tree manifest, content, or file digest is invalid")
        }
        other => other,
    }
}

fn validate_limits(max_entries: u32, max_manifest_bytes: u64, max_path_bytes: u32) -> Result<()> {
    if max_entries == 0 || max_manifest_bytes < MANIFEST_ENTRY_SIZE as u64 || max_path_bytes == 0 {
        return Err(Error::InvalidOptions(
            "tree entry, manifest, and path limits must fit at least one entry",
        ));
    }
    Ok(())
}

fn metadata_time(metadata: &Metadata) -> Option<SystemTime> {
    metadata.modified().ok()
}

fn require_directory(path: &Path, metadata: &Metadata) -> Result<()> {
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(invalid_input(
            "tree root and entries must be real directories or files",
        ));
    }
    if !path.exists() {
        return Err(invalid_input("tree path disappeared during traversal"));
    }
    Ok(())
}

fn validate_component(component: &str) -> bool {
    if component.is_empty()
        || component == "."
        || component == ".."
        || component.len() > 255
        || component.ends_with(['.', ' '])
        || component.chars().any(|character| {
            character.is_control()
                || matches!(
                    character,
                    '<' | '>' | ':' | '"' | '|' | '?' | '*' | '\\' | '/'
                )
        })
        || component.nfc().ne(component.chars())
    {
        return false;
    }

    let stem = component
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end_matches(['.', ' ']);
    let folded: String = stem.case_fold().collect();
    let reserved = matches!(
        folded.as_str(),
        "con" | "prn" | "aux" | "nul" | "conin$" | "conout$"
    ) || matches!(
        folded.as_str(),
        "com¹" | "com²" | "com³" | "lpt¹" | "lpt²" | "lpt³"
    ) || (folded.len() == 4
        && (folded.starts_with("com") || folded.starts_with("lpt"))
        && folded.as_bytes()[3].is_ascii_digit()
        && folded.as_bytes()[3] != b'0');
    !reserved
}

fn validate_relative_path(path: &str, max_path_bytes: u32) -> bool {
    path.len() <= max_path_bytes as usize
        && !path.starts_with('/')
        && path.split('/').all(validate_component)
        && path.nfc().eq(path.chars())
}

fn push_entry(
    path: &Path,
    relative: &str,
    metadata: Metadata,
    entries: &mut Vec<TreeEntry>,
    options: TreeEncodeOptions,
    total_file_bytes: &mut u64,
) -> Result<()> {
    if entries.len() >= options.max_entries as usize
        || !validate_relative_path(relative, options.max_path_bytes)
    {
        return Err(invalid_input(
            "tree entry count or portable path limit is exceeded",
        ));
    }
    let (kind, size) = if metadata.is_dir() {
        (EntryKind::Directory, 0)
    } else if metadata.is_file() {
        let size = metadata.len();
        *total_file_bytes = total_file_bytes
            .checked_add(size)
            .ok_or(Error::InvalidOptions("tree file-byte total overflows"))?;
        if *total_file_bytes > options.max_total_file_bytes {
            return Err(invalid_input("tree total-file-byte limit is exceeded"));
        }
        (EntryKind::File, size)
    } else {
        return Err(invalid_input(
            "symbolic links and special tree entries are unsupported",
        ));
    };
    let identity = Handle::from_path(path)?;
    entries.push(TreeEntry {
        kind,
        path: relative.to_owned(),
        size,
        modified: metadata_time(&metadata),
        identity,
    });
    Ok(())
}

fn visit_directory(
    directory: &Path,
    relative: &str,
    entries: &mut Vec<TreeEntry>,
    options: TreeEncodeOptions,
    total_file_bytes: &mut u64,
) -> Result<()> {
    let mut children = Vec::new();
    for child in fs::read_dir(directory)? {
        if entries.len().saturating_add(children.len()) >= options.max_entries as usize {
            return Err(invalid_input("tree entry-count limit is exceeded"));
        }
        children.push(child?);
    }
    children.sort_by_key(|entry| entry.file_name());
    for child in children {
        let name = child
            .file_name()
            .into_string()
            .map_err(|_| invalid_input("tree paths must be valid UTF-8"))?;
        if !validate_component(&name) {
            return Err(invalid_input("tree contains a non-portable path component"));
        }
        let child_path = child.path();
        let metadata = fs::symlink_metadata(&child_path)?;
        let child_relative = if relative.is_empty() {
            name
        } else {
            format!("{relative}/{name}")
        };
        push_entry(
            &child_path,
            &child_relative,
            metadata.clone(),
            entries,
            options,
            total_file_bytes,
        )?;
        if metadata.is_dir() {
            visit_directory(
                &child_path,
                &child_relative,
                entries,
                options,
                total_file_bytes,
            )?;
        }
    }
    Ok(())
}

fn scan_tree(root: &Path, options: TreeEncodeOptions) -> Result<(Vec<TreeEntry>, u64)> {
    validate_limits(
        options.max_entries,
        options.max_manifest_bytes,
        options.max_path_bytes,
    )?;
    let root_metadata = fs::symlink_metadata(root)?;
    require_directory(root, &root_metadata)?;
    let root = fs::canonicalize(root)?;
    let mut entries = Vec::new();
    let mut total_file_bytes = 0_u64;
    visit_directory(&root, "", &mut entries, options, &mut total_file_bytes)?;
    entries.sort_by(|left, right| left.path.as_bytes().cmp(right.path.as_bytes()));
    validate_entry_set(&entries, options.max_path_bytes)?;
    Ok((entries, total_file_bytes))
}

fn validate_entry_set(entries: &[TreeEntry], max_path_bytes: u32) -> Result<()> {
    let mut exact = HashMap::with_capacity(entries.len());
    let mut portable = HashSet::with_capacity(entries.len());
    let mut previous: Option<&str> = None;
    for entry in entries {
        if !validate_relative_path(&entry.path, max_path_bytes)
            || previous.is_some_and(|prior| prior.as_bytes() >= entry.path.as_bytes())
        {
            return Err(invalid_input(
                "tree paths are not unique canonical UTF-8 paths",
            ));
        }
        let folded: String = entry.path.case_fold().nfc().collect();
        if !portable.insert(folded) || exact.insert(entry.path.as_str(), entry.kind).is_some() {
            return Err(invalid_input("tree contains a portable path collision"));
        }
        previous = Some(&entry.path);
    }
    for entry in entries {
        let mut parent = Path::new(&entry.path).parent();
        while let Some(directory) = parent {
            if directory.as_os_str().is_empty() {
                break;
            }
            let parent_text = directory.to_str().unwrap_or_default().replace('\\', "/");
            if exact.get(parent_text.as_str()) != Some(&EntryKind::Directory) {
                return Err(invalid_input(
                    "every tree path parent must be an explicit directory",
                ));
            }
            parent = directory.parent();
        }
    }
    Ok(())
}

fn checked_tree_stream_size(manifest_bytes: u64, files: u32, file_bytes: u64) -> Result<u64> {
    (TREE_HEADER_SIZE as u64)
        .checked_add(manifest_bytes)
        .and_then(|bytes| bytes.checked_add(file_bytes))
        .and_then(|bytes| bytes.checked_add(u64::from(files) * FILE_DIGEST_SIZE as u64))
        .ok_or(Error::InvalidOptions(
            "tree serialized byte count overflows",
        ))
}

fn make_manifest(
    entries: &[TreeEntry],
    total_file_bytes: u64,
    options: TreeEncodeOptions,
) -> Result<(Vec<u8>, Vec<u8>, u32)> {
    if entries.len() > u32::MAX as usize {
        return Err(invalid_input("tree entry count exceeds the format limit"));
    }
    let mut manifest = Vec::new();
    let mut files = 0_u32;
    for entry in entries {
        let path = entry.path.as_bytes();
        let path_len = u32::try_from(path.len())
            .map_err(|_| invalid_input("tree path length exceeds the format limit"))?;
        let next = manifest
            .len()
            .checked_add(MANIFEST_ENTRY_SIZE)
            .and_then(|size| size.checked_add(path.len()))
            .ok_or(Error::InvalidOptions("tree manifest size overflows"))?;
        if next as u64 > options.max_manifest_bytes {
            return Err(invalid_input("tree manifest-byte limit is exceeded"));
        }
        manifest.try_reserve(next - manifest.len()).map_err(|_| {
            Error::Io(io::Error::other(
                "unable to reserve bounded tree manifest memory",
            ))
        })?;
        manifest.push(match entry.kind {
            EntryKind::Directory => DIRECTORY_KIND,
            EntryKind::File => {
                files += 1;
                FILE_KIND
            }
        });
        manifest.extend_from_slice(&[0, 0, 0]);
        manifest.extend_from_slice(&path_len.to_le_bytes());
        manifest.extend_from_slice(&entry.size.to_le_bytes());
        manifest.extend_from_slice(path);
    }
    if files as usize
        + entries
            .iter()
            .filter(|entry| entry.kind == EntryKind::Directory)
            .count()
        != entries.len()
    {
        return Err(Error::Codec("tree entry count is inconsistent"));
    }
    let mut header = vec![0_u8; TREE_HEADER_SIZE];
    header[..4].copy_from_slice(&TREE_MAGIC);
    header[4..6].copy_from_slice(&TREE_VERSION.to_le_bytes());
    header[8..12].copy_from_slice(&(entries.len() as u32).to_le_bytes());
    header[12..16].copy_from_slice(&files.to_le_bytes());
    header[16..24].copy_from_slice(&(manifest.len() as u64).to_le_bytes());
    header[24..32].copy_from_slice(&total_file_bytes.to_le_bytes());
    let mut prefix = header;
    prefix.try_reserve(manifest.len()).map_err(|_| {
        Error::Io(io::Error::other(
            "unable to reserve bounded tree stream prefix",
        ))
    })?;
    prefix.extend_from_slice(&manifest);
    let total_stream = checked_tree_stream_size(manifest.len() as u64, files, total_file_bytes)?;
    if total_stream > options.authenticated.core.max_input_bytes {
        return Err(invalid_input(
            "tree stream exceeds the compression input-byte limit",
        ));
    }
    Ok((prefix, manifest, files))
}

fn canonical_output_path(output: &Path, root: &Path) -> Result<(PathBuf, PathBuf)> {
    let parent = output
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let canonical_parent = fs::canonicalize(parent)?;
    if !fs::metadata(&canonical_parent)?.is_dir() {
        return Err(invalid_input("tree archive parent must be a directory"));
    }
    let name = output
        .file_name()
        .ok_or_else(|| invalid_input("tree archive output must have a file name"))?;
    let canonical_output = canonical_parent.join(name);
    if is_within_tree(&canonical_output, root) {
        return Err(invalid_input(
            "tree archive cannot be inside its source tree",
        ));
    }
    Ok((canonical_parent, canonical_output))
}

fn is_within_tree(path: &Path, root: &Path) -> bool {
    if path.starts_with(root) {
        return true;
    }
    #[cfg(windows)]
    {
        let path: String = path
            .to_string_lossy()
            .replace('/', "\\")
            .case_fold()
            .nfc()
            .collect();
        let root: String = root
            .to_string_lossy()
            .replace('/', "\\")
            .case_fold()
            .nfc()
            .collect();
        let root = root.trim_end_matches('\\');
        path == root || path.starts_with(&format!("{root}\\"))
    }
    #[cfg(not(windows))]
    false
}

fn reject_archive_alias(path: &Path, entries: &[TreeEntry]) -> Result<()> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(invalid_input(
            "existing tree archive output must be a regular file",
        ));
    }
    let output = OpenOptions::new().read(true).open(path)?;
    let output_identity = Handle::from_file(output)?;
    if entries
        .iter()
        .any(|entry| entry.identity == output_identity)
    {
        return Err(invalid_input("tree archive output aliases a source file"));
    }
    Ok(())
}

fn snapshots_match(before: &[TreeEntry], after: &[TreeEntry]) -> bool {
    before.len() == after.len()
        && before.iter().zip(after).all(|(before, after)| {
            before.kind == after.kind
                && before.path == after.path
                && before.size == after.size
                && before.modified == after.modified
                && before.identity == after.identity
        })
}

struct ActiveInputFile {
    file: File,
    remaining: u64,
    hasher: Sha256,
}

struct TreeReader<'a> {
    root: &'a Path,
    entries: &'a [TreeEntry],
    prefix: Vec<u8>,
    prefix_offset: usize,
    entry_index: usize,
    active: Option<ActiveInputFile>,
    digest: Option<[u8; FILE_DIGEST_SIZE]>,
    digest_offset: usize,
}

impl<'a> TreeReader<'a> {
    fn new(root: &'a Path, entries: &'a [TreeEntry], prefix: Vec<u8>) -> Self {
        Self {
            root,
            entries,
            prefix,
            prefix_offset: 0,
            entry_index: 0,
            active: None,
            digest: None,
            digest_offset: 0,
        }
    }

    fn open_current(&self, entry: &TreeEntry) -> io::Result<File> {
        let path = entry.absolute_path(self.root);
        let metadata = fs::symlink_metadata(&path)?;
        if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.len() != entry.size
        {
            return Err(invalid_data("tree source changed after its metadata scan"));
        }
        let file = File::open(&path)?;
        if !file.metadata()?.is_file()
            || Handle::from_file(file.try_clone()?)? != entry.identity
            || Handle::from_path(&path)? != entry.identity
        {
            return Err(invalid_data(
                "tree source file identity changed during encoding",
            ));
        }
        Ok(file)
    }

    fn verify_current(&self, entry: &TreeEntry, file: &File) -> io::Result<()> {
        let metadata = file.metadata()?;
        let path = entry.absolute_path(self.root);
        if !metadata.is_file()
            || metadata.len() != entry.size
            || metadata_time(&metadata) != entry.modified
            || Handle::from_file(file.try_clone()?)? != entry.identity
            || Handle::from_path(&path)? != entry.identity
        {
            return Err(invalid_data(
                "tree source file changed while it was encoded",
            ));
        }
        Ok(())
    }
}

impl Read for TreeReader<'_> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        if self.prefix_offset < self.prefix.len() {
            let count = output
                .len()
                .min(self.prefix.len().saturating_sub(self.prefix_offset));
            output[..count]
                .copy_from_slice(&self.prefix[self.prefix_offset..self.prefix_offset + count]);
            self.prefix_offset += count;
            return Ok(count);
        }
        loop {
            if let Some(digest) = self.digest {
                let count = output.len().min(FILE_DIGEST_SIZE - self.digest_offset);
                output[..count]
                    .copy_from_slice(&digest[self.digest_offset..self.digest_offset + count]);
                self.digest_offset += count;
                if self.digest_offset == FILE_DIGEST_SIZE {
                    self.digest = None;
                    self.digest_offset = 0;
                    self.entry_index += 1;
                }
                return Ok(count);
            }
            if self.entry_index >= self.entries.len() {
                return Ok(0);
            }
            let entry = &self.entries[self.entry_index];
            if entry.kind == EntryKind::Directory {
                self.entry_index += 1;
                continue;
            }
            if self.active.is_none() {
                self.active = Some(ActiveInputFile {
                    file: self.open_current(entry)?,
                    remaining: entry.size,
                    hasher: Sha256::new(),
                });
            }
            let output_limit = output.len().min(64 * 1024);
            let active = self.active.as_mut().expect("active tree file was opened");
            if active.remaining != 0 {
                let requested =
                    output_limit.min(usize::try_from(active.remaining).unwrap_or(usize::MAX));
                let count = active.file.read(&mut output[..requested])?;
                if count == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "tree source file became shorter during encoding",
                    ));
                }
                active.remaining -= count as u64;
                active.hasher.update(&output[..count]);
                return Ok(count);
            }
            let mut extra = [0_u8; 1];
            if active.file.read(&mut extra)? != 0 {
                return Err(invalid_data("tree source file grew during encoding"));
            }
            let completed = self.active.take().expect("active tree file exists");
            self.verify_current(entry, &completed.file)?;
            self.digest = Some(completed.hasher.finalize().into());
            self.digest_offset = 0;
        }
    }
}

/// Encode a regular-file directory tree into a transactionally published M7A0 archive.
///
/// The `M7T0` inner stream contains a bounded canonical manifest, file bytes in
/// manifest order, and a SHA-256 digest after each file. The enclosing M7A0
/// authentication remains non-stable preview framing. Symlinks, special files,
/// non-NFC paths, Windows-reserved names, and portable case-fold collisions are
/// rejected. The source is metadata-scanned before and after its single content
/// pass; output is published only when both snapshots agree.
pub fn encode_authenticated_tree(
    source: &Path,
    output: &Path,
    password: &[u8],
    options: TreeEncodeOptions,
) -> Result<TreeStats> {
    let root = fs::canonicalize(source)?;
    let root_metadata = fs::symlink_metadata(source)?;
    require_directory(source, &root_metadata)?;
    let (entries, total_file_bytes) = scan_tree(&root, options)?;
    let (parent, archive_path) = canonical_output_path(output, &root)?;
    reject_archive_alias(&archive_path, &entries)?;
    let (prefix, manifest, files) = make_manifest(&entries, total_file_bytes, options)?;
    let mut temporary = NamedTempFile::new_in(&parent)?;
    let archive = {
        let mut writer = io::BufWriter::new(temporary.as_file_mut());
        let archive = encode_authenticated(
            TreeReader::new(&root, &entries, prefix),
            &mut writer,
            password,
            options.authenticated,
        )?;
        writer.flush()?;
        archive
    };
    temporary.as_file().sync_all()?;
    let (after, after_total) = scan_tree(&root, options)?;
    if after_total != total_file_bytes || !snapshots_match(&entries, &after) {
        return Err(invalid_input(
            "tree source topology or metadata changed during encoding",
        ));
    }
    reject_archive_alias(&archive_path, &entries)?;
    temporary
        .persist(&archive_path)
        .map_err(|error| Error::Io(error.error))?;
    sync_parent(&parent)?;
    let directory_count = entries
        .iter()
        .filter(|entry| entry.kind == EntryKind::Directory)
        .count() as u32;
    Ok(TreeStats {
        archive,
        file_count: files,
        directory_count,
        total_file_bytes,
        manifest_bytes: manifest.len() as u64,
    })
}

#[cfg(unix)]
fn sync_parent(path: &Path) -> io::Result<()> {
    File::open(path)?.sync_all()
}

#[cfg(not(unix))]
fn sync_parent(_path: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn sync_staged_tree(root: &Path, entries: &[(EntryKind, String, u64)]) -> io::Result<()> {
    for (kind, path, _) in entries.iter().rev() {
        if *kind == EntryKind::Directory {
            File::open(root.join(path))?.sync_all()?;
        }
    }
    File::open(root)?.sync_all()
}

#[cfg(not(unix))]
fn sync_staged_tree(_root: &Path, _entries: &[(EntryKind, String, u64)]) -> io::Result<()> {
    Ok(())
}

struct ParsedHeader {
    entry_count: u32,
    file_count: u32,
    manifest_bytes: usize,
    total_file_bytes: u64,
}

fn parse_header(bytes: &[u8], options: TreeDecodeOptions) -> io::Result<ParsedHeader> {
    if bytes.len() != TREE_HEADER_SIZE
        || bytes[..4] != TREE_MAGIC
        || u16::from_le_bytes([bytes[4], bytes[5]]) != TREE_VERSION
        || bytes[6..8] != [0, 0]
    {
        return Err(invalid_data(
            "tree header magic, version, or reserved flags are invalid",
        ));
    }
    let entry_count = u32::from_le_bytes(bytes[8..12].try_into().expect("fixed header slice"));
    let file_count = u32::from_le_bytes(bytes[12..16].try_into().expect("fixed header slice"));
    let manifest_bytes_u64 =
        u64::from_le_bytes(bytes[16..24].try_into().expect("fixed header slice"));
    let total_file_bytes =
        u64::from_le_bytes(bytes[24..32].try_into().expect("fixed header slice"));
    if entry_count > options.max_entries
        || file_count > entry_count
        || manifest_bytes_u64 > options.max_manifest_bytes
        || total_file_bytes > options.max_total_file_bytes
        || manifest_bytes_u64 < u64::from(entry_count) * MANIFEST_ENTRY_SIZE as u64
    {
        return Err(invalid_data(
            "tree manifest or content exceeds caller limits",
        ));
    }
    let manifest_bytes = usize::try_from(manifest_bytes_u64)
        .map_err(|_| invalid_data("tree manifest length cannot fit memory"))?;
    Ok(ParsedHeader {
        entry_count,
        file_count,
        manifest_bytes,
        total_file_bytes,
    })
}

fn parse_manifest(
    bytes: &[u8],
    header: &ParsedHeader,
    options: TreeDecodeOptions,
) -> io::Result<Vec<(EntryKind, String, u64)>> {
    let mut entries = Vec::new();
    entries
        .try_reserve_exact(header.entry_count as usize)
        .map_err(|_| io::Error::other("unable to reserve bounded tree entry table"))?;
    let mut exact = HashMap::with_capacity(header.entry_count as usize);
    let mut portable = HashSet::with_capacity(header.entry_count as usize);
    let mut offset = 0_usize;
    let mut files = 0_u32;
    let mut total_file_bytes = 0_u64;
    let mut previous: Option<String> = None;
    for _ in 0..header.entry_count {
        let end = offset
            .checked_add(MANIFEST_ENTRY_SIZE)
            .ok_or_else(|| invalid_data("tree manifest offset overflows"))?;
        let fixed = bytes
            .get(offset..end)
            .ok_or_else(|| invalid_data("tree manifest entry is truncated"))?;
        let kind = match fixed[0] {
            DIRECTORY_KIND => EntryKind::Directory,
            FILE_KIND => EntryKind::File,
            _ => return Err(invalid_data("tree manifest entry kind is unsupported")),
        };
        if fixed[1..4] != [0, 0, 0] {
            return Err(invalid_data("tree manifest reserved bytes are nonzero"));
        }
        let path_len = u32::from_le_bytes(fixed[4..8].try_into().expect("fixed entry slice"));
        let size = u64::from_le_bytes(fixed[8..16].try_into().expect("fixed entry slice"));
        if path_len == 0 || path_len > options.max_path_bytes {
            return Err(invalid_data("tree path length exceeds caller limits"));
        }
        let path_end = end
            .checked_add(path_len as usize)
            .ok_or_else(|| invalid_data("tree path offset overflows"))?;
        let path = std::str::from_utf8(
            bytes
                .get(end..path_end)
                .ok_or_else(|| invalid_data("tree path bytes are truncated"))?,
        )
        .map_err(|_| invalid_data("tree path is not valid UTF-8"))?
        .to_owned();
        if !validate_relative_path(&path, options.max_path_bytes)
            || previous
                .as_ref()
                .is_some_and(|prior| prior.as_bytes() >= path.as_bytes())
        {
            return Err(invalid_data(
                "tree paths are unsafe or not canonically ordered",
            ));
        }
        if (kind == EntryKind::Directory && size != 0)
            || (kind == EntryKind::File && {
                files += 1;
                total_file_bytes = total_file_bytes
                    .checked_add(size)
                    .ok_or_else(|| invalid_data("tree file-byte total overflows"))?;
                total_file_bytes > options.max_total_file_bytes
            })
        {
            return Err(invalid_data(
                "tree entry sizes are inconsistent or exceed limits",
            ));
        }
        let folded: String = path.case_fold().nfc().collect();
        if !portable.insert(folded) || exact.insert(path.clone(), kind).is_some() {
            return Err(invalid_data(
                "tree manifest contains a portable path collision",
            ));
        }
        previous = Some(path.clone());
        entries.push((kind, path, size));
        offset = path_end;
    }
    if offset != bytes.len()
        || files != header.file_count
        || total_file_bytes != header.total_file_bytes
    {
        return Err(invalid_data(
            "tree manifest counts or lengths are inconsistent",
        ));
    }
    for (_, path, _) in &entries {
        let mut parent = Path::new(path).parent();
        while let Some(directory) = parent {
            if directory.as_os_str().is_empty() {
                break;
            }
            let parent_text = directory.to_str().unwrap_or_default().replace('\\', "/");
            if exact.get(&parent_text) != Some(&EntryKind::Directory) {
                return Err(invalid_data(
                    "tree manifest omits a path's parent directory",
                ));
            }
            parent = directory.parent();
        }
    }
    Ok(entries)
}

struct ActiveOutputFile {
    file: Option<File>,
    remaining: u64,
    hasher: Sha256,
}

struct TreeSink {
    options: TreeDecodeOptions,
    stage: Option<TempDir>,
    header_bytes: Vec<u8>,
    header: Option<ParsedHeader>,
    manifest: Vec<u8>,
    entries: Vec<(EntryKind, String, u64)>,
    entry_index: usize,
    active: Option<ActiveOutputFile>,
    digest: Vec<u8>,
    finished: bool,
}

impl TreeSink {
    fn new(options: TreeDecodeOptions, stage: Option<TempDir>) -> Result<Self> {
        validate_limits(
            options.max_entries,
            options.max_manifest_bytes,
            options.max_path_bytes,
        )?;
        Ok(Self {
            options,
            stage,
            header_bytes: Vec::with_capacity(TREE_HEADER_SIZE),
            header: None,
            manifest: Vec::new(),
            entries: Vec::new(),
            entry_index: 0,
            active: None,
            digest: Vec::with_capacity(FILE_DIGEST_SIZE),
            finished: false,
        })
    }

    fn initialize_manifest(&mut self) -> io::Result<()> {
        let header = parse_header(&self.header_bytes, self.options)?;
        self.manifest
            .try_reserve_exact(header.manifest_bytes)
            .map_err(|_| io::Error::other("unable to reserve bounded tree manifest"))?;
        self.header = Some(header);
        Ok(())
    }

    fn accept_manifest(&mut self) -> io::Result<()> {
        let header = self.header.as_ref().expect("tree header parsed");
        self.entries = parse_manifest(&self.manifest, header, self.options)?;
        if let Some(stage) = &self.stage {
            for (kind, path, _) in &self.entries {
                if *kind == EntryKind::Directory {
                    fs::create_dir_all(stage.path().join(path))?;
                }
            }
        }
        Ok(())
    }

    fn open_output_file(&self, path: &str) -> io::Result<Option<File>> {
        let Some(stage) = &self.stage else {
            return Ok(None);
        };
        let path = stage.path().join(path);
        let parent = path
            .parent()
            .ok_or_else(|| invalid_data("tree file path has no parent"))?;
        if !parent.is_dir() {
            return Err(invalid_data("tree file parent directory is missing"));
        }
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map(Some)
    }

    fn finish_file(&mut self) -> io::Result<()> {
        let active = self.active.as_mut().expect("active output file exists");
        let expected: [u8; FILE_DIGEST_SIZE] = active.hasher.clone().finalize().into();
        if self.digest.as_slice() != expected {
            return Err(invalid_data("tree file digest does not match its content"));
        }
        if let Some(file) = active.file.take() {
            file.sync_all()?;
        }
        self.active = None;
        self.digest.clear();
        self.entry_index += 1;
        Ok(())
    }

    fn feed_payload(&mut self, mut input: &[u8]) -> io::Result<()> {
        while !input.is_empty() {
            if self.header.is_none() {
                let count = (TREE_HEADER_SIZE - self.header_bytes.len()).min(input.len());
                self.header_bytes.extend_from_slice(&input[..count]);
                input = &input[count..];
                if self.header_bytes.len() == TREE_HEADER_SIZE {
                    self.initialize_manifest()?;
                }
                continue;
            }
            let header = self.header.as_ref().expect("tree header parsed");
            if self.manifest.len() < header.manifest_bytes {
                let count = (header.manifest_bytes - self.manifest.len()).min(input.len());
                self.manifest.extend_from_slice(&input[..count]);
                input = &input[count..];
                if self.manifest.len() == header.manifest_bytes {
                    self.accept_manifest()?;
                }
                continue;
            }
            while self.entry_index < self.entries.len()
                && self.entries[self.entry_index].0 == EntryKind::Directory
            {
                self.entry_index += 1;
            }
            if self.entry_index >= self.entries.len() {
                return Err(invalid_data("trailing bytes follow the tree file payloads"));
            }
            let (_, path, size) = &self.entries[self.entry_index];
            if self.active.is_none() {
                self.active = Some(ActiveOutputFile {
                    file: self.open_output_file(path)?,
                    remaining: *size,
                    hasher: Sha256::new(),
                });
            }
            let active = self
                .active
                .as_mut()
                .expect("active output file initialized");
            if active.remaining != 0 {
                let count = usize::try_from(active.remaining)
                    .unwrap_or(usize::MAX)
                    .min(input.len());
                if let Some(file) = &mut active.file {
                    file.write_all(&input[..count])?;
                }
                active.hasher.update(&input[..count]);
                active.remaining -= count as u64;
                input = &input[count..];
                continue;
            }
            let count = (FILE_DIGEST_SIZE - self.digest.len()).min(input.len());
            self.digest.extend_from_slice(&input[..count]);
            input = &input[count..];
            if self.digest.len() == FILE_DIGEST_SIZE {
                self.finish_file()?;
            }
        }
        Ok(())
    }

    fn finish(&mut self) -> Result<()> {
        let Some(header) = &self.header else {
            return Err(Error::InvalidFormat("tree header is truncated"));
        };
        while self.entry_index < self.entries.len()
            && self.entries[self.entry_index].0 == EntryKind::Directory
        {
            self.entry_index += 1;
        }
        if self.manifest.len() != header.manifest_bytes
            || self.entry_index != self.entries.len()
            || self.active.is_some()
            || !self.digest.is_empty()
            || self.finished
        {
            return Err(Error::InvalidFormat(
                "tree content or file digest is truncated",
            ));
        }
        self.finished = true;
        Ok(())
    }

    fn stats(&self, archive: AuthenticatedStats) -> Result<TreeStats> {
        let header = self
            .header
            .as_ref()
            .ok_or(Error::InvalidFormat("tree header is missing"))?;
        let directory_count = self
            .entries
            .iter()
            .filter(|entry| entry.0 == EntryKind::Directory)
            .count() as u32;
        Ok(TreeStats {
            archive,
            file_count: header.file_count,
            directory_count,
            total_file_bytes: header.total_file_bytes,
            manifest_bytes: header.manifest_bytes as u64,
        })
    }
}

impl Write for TreeSink {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        self.feed_payload(input)?;
        Ok(input.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if let Some(active) = &mut self.active
            && let Some(file) = &mut active.file
        {
            file.flush()?;
        }
        Ok(())
    }
}

fn open_archive(path: &Path) -> Result<File> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(invalid_input("tree archive input must be a regular file"));
    }
    let file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(invalid_input(
            "tree archive input changed to a non-regular file",
        ));
    }
    Ok(file)
}

fn new_destination_stage(destination: &Path) -> Result<(PathBuf, TempDir)> {
    match fs::symlink_metadata(destination) {
        Ok(_) => {
            return Err(invalid_input(
                "tree extraction destination must not already exist",
            ));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let parent = destination
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let canonical_parent = fs::canonicalize(parent)?;
    if !fs::metadata(&canonical_parent)?.is_dir() {
        return Err(invalid_input("tree extraction parent must be a directory"));
    }
    let name = destination
        .file_name()
        .ok_or_else(|| invalid_input("tree extraction destination must have a file name"))?;
    let destination = canonical_parent.join(name);
    let stage = tempfile::Builder::new()
        .prefix(".mosaic-tree-stage-")
        .tempdir_in(&canonical_parent)?;
    Ok((destination, stage))
}

/// Decode an authenticated tree into a new sibling staging directory, then atomically publish it.
///
/// A destination that exists at either validation point is rejected and never
/// merged into. The directory becomes visible only after outer authentication,
/// the canonical manifest, every per-file digest, and physical EOF are verified.
/// Callers sharing the destination parent must serialize competing publishers.
pub fn decode_authenticated_tree(
    input: &Path,
    destination: &Path,
    password: &[u8],
    options: TreeDecodeOptions,
) -> Result<TreeStats> {
    let (destination, stage) = new_destination_stage(destination)?;
    let archive_file = open_archive(input)?;
    let mut sink = TreeSink::new(options, Some(stage))?;
    let archive = decode_authenticated(
        BufReader::new(archive_file),
        &mut sink,
        password,
        options.authenticated,
    )
    .map_err(normalize_tree_decode_error)?;
    sink.finish()?;
    let stats = sink.stats(archive)?;
    let stage = sink
        .stage
        .take()
        .expect("extraction staging directory exists");
    sync_staged_tree(stage.path(), &sink.entries)?;
    match fs::symlink_metadata(&destination) {
        Ok(_) => {
            return Err(invalid_input(
                "tree extraction destination appeared during decode",
            ));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    fs::rename(stage.path(), &destination)?;
    sync_parent(
        destination
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new(".")),
    )?;
    Ok(stats)
}

/// Authenticate, decompress, and validate a tree archive without extracting it.
pub fn inspect_authenticated_tree(
    input: &Path,
    password: &[u8],
    options: TreeDecodeOptions,
) -> Result<TreeStats> {
    let archive_file = open_archive(input)?;
    let mut sink = TreeSink::new(options, None)?;
    let archive = decode_authenticated(
        BufReader::new(archive_file),
        &mut sink,
        password,
        options.authenticated,
    )
    .map_err(normalize_tree_decode_error)?;
    sink.finish()?;
    sink.stats(archive)
}
