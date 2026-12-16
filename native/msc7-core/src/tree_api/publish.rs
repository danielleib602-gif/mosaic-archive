use std::io;
use std::path::Path;

use tempfile::TempDir;

pub(super) fn directory(stage: TempDir, destination: &Path) -> io::Result<()> {
    // A competing writer can create an empty directory after the final check.
    // Never retry with plain rename if the filesystem lacks exclusive rename.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        use rustix::fs::{CWD, RenameFlags, renameat_with};
        renameat_with(CWD, stage.path(), CWD, destination, RenameFlags::NOREPLACE)?;
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    std::fs::rename(stage.path(), destination)?;

    // The old staging name is now free for reuse. Disarm its path-based cleanup.
    let _ = stage.keep();
    Ok(())
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod tests {
    use std::fs;
    use std::os::unix::fs::{MetadataExt, symlink};

    use super::*;

    #[test]
    fn late_empty_directory_is_preserved_and_staging_is_cleaned() -> io::Result<()> {
        let parent = tempfile::tempdir()?;
        let stage = TempDir::new_in(parent.path())?;
        let old_stage = stage.path().to_owned();
        fs::write(old_stage.join("payload"), b"private")?;
        let destination = parent.path().join("restored");
        fs::create_dir(&destination)?;
        let original = fs::metadata(&destination)?;

        assert!(directory(stage, &destination).is_err());
        assert_eq!(fs::metadata(&destination)?.ino(), original.ino());
        assert!(fs::read_dir(&destination)?.next().is_none());
        assert!(!old_stage.try_exists()?);
        Ok(())
    }

    #[test]
    fn late_dangling_symlink_is_preserved() -> io::Result<()> {
        let parent = tempfile::tempdir()?;
        let stage = TempDir::new_in(parent.path())?;
        let destination = parent.path().join("restored");
        let target = parent.path().join("missing");
        symlink(&target, &destination)?;

        assert!(directory(stage, &destination).is_err());
        assert_eq!(fs::read_link(&destination)?, target);
        assert!(!target.try_exists()?);
        Ok(())
    }
}
