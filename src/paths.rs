//! Where circuitchat keeps files on disk.
//!
//! Nothing is written unless it has to be: the data directory is only used
//! with --persist, and the files directory only when you receive or export
//! files.

use directories::{ProjectDirs, UserDirs};
use std::error::Error;
use std::path::PathBuf;

fn project_dirs() -> Result<ProjectDirs, Box<dyn Error>> {
    ProjectDirs::from("", "", "circuitchat")
        .ok_or_else(|| "could not determine your home directory".into())
}

/// Encrypted history and Tor state, used only with --persist.
/// Linux: ~/.local/share/circuitchat, Windows: %LOCALAPPDATA%\circuitchat\data,
/// macOS: ~/Library/Application Support/circuitchat.
pub fn data_dir() -> Result<PathBuf, Box<dyn Error>> {
    Ok(project_dirs()?.data_local_dir().to_path_buf())
}

pub fn db_path() -> Result<PathBuf, Box<dyn Error>> {
    Ok(data_dir()?.join("circuitchat.db"))
}

pub fn tor_state_dir() -> Result<PathBuf, Box<dyn Error>> {
    Ok(data_dir()?.join("state"))
}

pub fn tor_cache_dir() -> Result<PathBuf, Box<dyn Error>> {
    Ok(data_dir()?.join("cache"))
}

/// Received files and chat exports. This is a dedicated folder inside the
/// user's downloads folder, never the downloads folder itself, because the
/// panic wipe deletes it whole.
pub fn files_dir() -> Result<PathBuf, Box<dyn Error>> {
    match UserDirs::new().and_then(|u| u.download_dir().map(|d| d.to_path_buf())) {
        Some(downloads) => Ok(downloads.join("circuitchat")),
        None => Ok(data_dir()?.join("files")),
    }
}

pub fn exports_dir() -> Result<PathBuf, Box<dyn Error>> {
    Ok(files_dir()?.join("exports"))
}

const LEGACY_MARKER: &str = "circuitchat.toml";
const LEGACY_STATE: &[&str] = &["circuitchat.toml", "circuitchat.db", "state", "cache"];
const LEGACY_FILES: &[&str] = &["downloads", "exports"];

/// Before 2.1, circuitchat kept everything next to its executable. Every
/// version before 2.1 created circuitchat.toml there on its first run, so
/// that file marks the folder as one circuitchat used.
pub fn legacy_dir() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?.to_path_buf();
    dir.join(LEGACY_MARKER).exists().then_some(dir)
}

/// Files and folders left behind by circuitchat before 2.1 that still exist.
/// With `include_files`, also the received files and exports folders.
pub fn legacy_items(include_files: bool) -> Vec<PathBuf> {
    let Some(dir) = legacy_dir() else {
        return Vec::new();
    };
    let files: &[&str] = if include_files { LEGACY_FILES } else { &[] };
    LEGACY_STATE
        .iter()
        .chain(files)
        .map(|name| dir.join(name))
        .filter(|p| p.exists())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    // The panic wipe deletes files_dir() and data_dir() whole, so neither may
    // ever be a folder the user keeps other things in.
    #[test]
    fn wiped_folders_are_circuitchat_specific() {
        let files = files_dir().unwrap();
        assert_eq!(files.file_name().unwrap(), "circuitchat");
        if let Some(downloads) = UserDirs::new().and_then(|u| u.download_dir().map(|d| d.to_path_buf())) {
            assert_ne!(files, downloads);
            assert_eq!(files.parent().unwrap(), downloads);
        }
        let data = data_dir().unwrap();
        assert!(
            data.components().any(|c| c.as_os_str() == "circuitchat"),
            "{}",
            data.display()
        );
        println!("data: {}\nfiles: {}", data.display(), files.display());
    }
}
