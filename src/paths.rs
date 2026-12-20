//! Where circuitchat keeps files on disk.
//!
//! Nothing is written unless it has to be. A profile (--profile, or
//! --persist for the "default" profile) keeps its own onion address,
//! encrypted history, settings and bridges in its own folder. Tor's
//! directory cache is public data shared by all profiles. The files
//! directory is only used when you receive or export files.

use directories::{ProjectDirs, UserDirs};
use std::error::Error;
use std::path::PathBuf;

fn project_dirs() -> Result<ProjectDirs, Box<dyn Error>> {
    ProjectDirs::from("", "", "circuitchat")
        .ok_or_else(|| "could not determine your home directory".into())
}

/// Holds the profiles.
/// Linux: ~/.local/share/circuitchat, Windows: %LOCALAPPDATA%\circuitchat\data,
/// macOS: ~/Library/Application Support/circuitchat.
pub fn data_dir() -> Result<PathBuf, Box<dyn Error>> {
    Ok(project_dirs()?.data_local_dir().to_path_buf())
}

pub const DEFAULT_PROFILE: &str = "default";

/// Profile names become folder names, so only allow characters that are
/// safe everywhere and cannot point outside the profiles folder.
pub fn is_valid_profile_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

pub fn profiles_dir() -> Result<PathBuf, Box<dyn Error>> {
    Ok(data_dir()?.join("profiles"))
}

pub fn profile_dir(name: &str) -> Result<PathBuf, Box<dyn Error>> {
    if !is_valid_profile_name(name) {
        return Err(format!(
            "invalid profile name '{}': use up to 32 letters, digits, - or _",
            name
        )
        .into());
    }
    Ok(profiles_dir()?.join(name))
}

pub fn profile_db_path(name: &str) -> Result<PathBuf, Box<dyn Error>> {
    Ok(profile_dir(name)?.join("circuitchat.db"))
}

/// Tor state: guard relays and the onion service key, i.e. the address.
pub fn profile_tor_state_dir(name: &str) -> Result<PathBuf, Box<dyn Error>> {
    Ok(profile_dir(name)?.join("state"))
}

/// Names of existing profiles, sorted.
pub fn list_profiles() -> Result<Vec<String>, Box<dyn Error>> {
    list_profiles_in(&profiles_dir()?)
}

fn list_profiles_in(dir: &std::path::Path) -> Result<Vec<String>, Box<dyn Error>> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut names: Vec<String> = std::fs::read_dir(dir)?
        .flatten()
        .filter(|e| e.path().is_dir())
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| is_valid_profile_name(n))
        .collect();
    names.sort();
    Ok(names)
}

/// A profile's own Tor cache, used instead of the shared one when it uses
/// bridges: Tor's cache records the bridges it connects through.
pub fn profile_tor_cache_dir(name: &str) -> Result<PathBuf, Box<dyn Error>> {
    Ok(profile_dir(name)?.join("cache"))
}

/// The shared Tor cache, ready to use. It only ever holds the public relay
/// list: sessions with bridges keep their own. 2.2 to 2.4 also used it with
/// bridges, so a cache from before this marker existed is deleted once.
pub fn shared_tor_cache() -> Result<PathBuf, Box<dyn Error>> {
    let dir = tor_cache_dir()?;
    prepare_shared_cache(&dir)?;
    Ok(dir)
}

const SHARED_CACHE_MARKER: &str = "circuitchat-no-bridges";

fn prepare_shared_cache(dir: &std::path::Path) -> Result<(), Box<dyn Error>> {
    let marker = dir.join(SHARED_CACHE_MARKER);
    if dir.exists() && !marker.exists() {
        std::fs::remove_dir_all(dir)?;
    }
    std::fs::create_dir_all(dir)?;
    if !marker.exists() {
        std::fs::write(&marker, b"")?;
    }
    Ok(())
}

/// Tor's directory cache: the public list of relays. Shared by profiles
/// without bridges, and by temporary sessions with --keep-tor-cache.
/// Linux: ~/.cache/circuitchat, Windows: %LOCALAPPDATA%\circuitchat\cache,
/// macOS: ~/Library/Caches/circuitchat.
pub fn tor_cache_dir() -> Result<PathBuf, Box<dyn Error>> {
    Ok(project_dirs()?.cache_dir().to_path_buf())
}

/// 2.1 kept a single identity directly in the data folder. Move it into the
/// "default" profile, which is what --persist now uses. Returns the new
/// location if anything was moved.
pub fn migrate_2_1_layout() -> Result<Option<PathBuf>, Box<dyn Error>> {
    migrate_2_1_layout_in(&data_dir()?, profile_dir(DEFAULT_PROFILE)?)
}

fn migrate_2_1_layout_in(
    data: &std::path::Path,
    target: PathBuf,
) -> Result<Option<PathBuf>, Box<dyn Error>> {
    let old_db = data.join("circuitchat.db");
    let old_state = data.join("state");
    if !old_db.exists() && !old_state.exists() {
        return Ok(None);
    }
    if target.exists() {
        return Ok(None);
    }
    std::fs::create_dir_all(&target)?;
    if old_db.exists() {
        std::fs::rename(&old_db, target.join("circuitchat.db"))?;
    }
    if old_state.exists() {
        std::fs::rename(&old_state, target.join("state"))?;
    }
    // 2.1's per-identity copy of the public directory cache; now shared.
    let _ = std::fs::remove_dir_all(data.join("cache"));
    Ok(Some(target))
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
        for dir in [data_dir().unwrap(), tor_cache_dir().unwrap()] {
            assert!(
                dir.components().any(|c| c.as_os_str() == "circuitchat"),
                "{}",
                dir.display()
            );
        }
    }

    #[test]
    fn profile_names_cannot_escape_the_profiles_folder() {
        for bad in ["", "..", "../x", "a/b", "a\\b", "C:", "a b", ".hidden", &"x".repeat(33)] {
            assert!(!is_valid_profile_name(bad), "{:?}", bad);
            assert!(profile_dir(bad).is_err());
        }
        for good in ["default", "alice", "work-2", "a_b", "X"] {
            assert!(is_valid_profile_name(good));
            assert_eq!(profile_dir(good).unwrap().parent().unwrap(), profiles_dir().unwrap());
        }
    }

    #[test]
    fn list_profiles_lists_valid_folders_sorted() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["work", "alice", "bad name"] {
            std::fs::create_dir(dir.path().join(name)).unwrap();
        }
        std::fs::write(dir.path().join("stray-file"), b"").unwrap();
        assert_eq!(list_profiles_in(dir.path()).unwrap(), vec!["alice", "work"]);
        assert!(list_profiles_in(&dir.path().join("missing")).unwrap().is_empty());
    }

    #[test]
    fn migrates_2_1_data_into_the_default_profile_once() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path();
        std::fs::write(data.join("circuitchat.db"), b"db").unwrap();
        std::fs::create_dir_all(data.join("state/keystore")).unwrap();
        std::fs::create_dir_all(data.join("cache")).unwrap();
        let target = data.join("profiles").join(DEFAULT_PROFILE);

        let moved = migrate_2_1_layout_in(data, target.clone()).unwrap();
        assert_eq!(moved.as_deref(), Some(target.as_path()));
        assert_eq!(std::fs::read(target.join("circuitchat.db")).unwrap(), b"db");
        assert!(target.join("state/keystore").is_dir());
        assert!(!data.join("circuitchat.db").exists());
        assert!(!data.join("state").exists());
        assert!(!data.join("cache").exists());

        assert_eq!(migrate_2_1_layout_in(data, target).unwrap(), None);
    }

    #[test]
    fn migration_never_overwrites_an_existing_default_profile() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path();
        std::fs::write(data.join("circuitchat.db"), b"old").unwrap();
        let target = data.join("profiles").join(DEFAULT_PROFILE);
        std::fs::create_dir_all(&target).unwrap();
        std::fs::write(target.join("circuitchat.db"), b"new").unwrap();

        assert_eq!(migrate_2_1_layout_in(data, target.clone()).unwrap(), None);
        assert_eq!(std::fs::read(target.join("circuitchat.db")).unwrap(), b"new");
        assert_eq!(std::fs::read(data.join("circuitchat.db")).unwrap(), b"old");
    }

    #[test]
    fn an_old_shared_cache_is_replaced_once() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache");
        std::fs::create_dir_all(&cache).unwrap();
        std::fs::write(cache.join("dir.sqlite3"), b"may list bridges").unwrap();

        prepare_shared_cache(&cache).unwrap();
        assert!(!cache.join("dir.sqlite3").exists());
        assert!(cache.join(SHARED_CACHE_MARKER).exists());

        std::fs::write(cache.join("dir.sqlite3"), b"relays only").unwrap();
        prepare_shared_cache(&cache).unwrap();
        assert!(cache.join("dir.sqlite3").exists());

        let fresh = dir.path().join("fresh");
        prepare_shared_cache(&fresh).unwrap();
        assert!(fresh.join(SHARED_CACHE_MARKER).exists());
    }
}
