//! Pluggable transports: the separate programs that obfs4, webtunnel,
//! snowflake and similar bridges need, mainly lyrebird. circuitchat does
//! not ship one; it uses the first it finds next to itself, on the PATH, or
//! in a Tor Browser installed in its usual place.

use std::path::{Path, PathBuf};

/// Programs and the transports each provides, in order of preference.
const PROGRAMS: &[(&str, &[&str])] = &[
    (
        "lyrebird",
        &["obfs2", "obfs3", "obfs4", "meek_lite", "scramblesuit", "webtunnel", "snowflake"],
    ),
    ("obfs4proxy", &["obfs2", "obfs3", "obfs4", "meek_lite", "scramblesuit"]),
    ("snowflake-client", &["snowflake"]),
];

/// Where Tor Browser keeps its transports, relative to the home folder.
const TOR_BROWSER: &[&str] = &[
    // Windows, installed on the desktop (the default)
    "Desktop/Tor Browser/Browser/TorBrowser/Tor/PluggableTransports",
    // Linux, unpacked into the home folder
    "tor-browser/Browser/TorBrowser/Tor/PluggableTransports",
];

/// The transport a bridge line uses, or None for a plain bridge.
pub fn transport_of(line: &str) -> Option<&str> {
    let first = line.split_whitespace().next()?;
    match first.parse::<std::net::SocketAddr>() {
        Ok(_) => None,
        Err(_) => Some(first),
    }
}

/// Whether any known program provides this transport.
pub fn is_known(transport: &str) -> bool {
    PROGRAMS.iter().any(|(_, provides)| provides.contains(&transport))
}

/// Finds a program that provides `transport`.
pub fn find(transport: &str) -> Option<PathBuf> {
    find_in(transport, &search_dirs())
}

/// Says what to install when no program for `transport` was found.
pub fn missing(transport: &str) -> String {
    let programs: Vec<&str> = PROGRAMS
        .iter()
        .filter(|(_, provides)| provides.contains(&transport))
        .map(|(name, _)| *name)
        .collect();
    format!(
        "{} bridges need {}, which was not found: put it next to circuitchat or on your PATH, or install Tor Browser",
        transport,
        programs.join(" or ")
    )
}

fn find_in(transport: &str, dirs: &[PathBuf]) -> Option<PathBuf> {
    for (program, provides) in PROGRAMS {
        if !provides.contains(&transport) {
            continue;
        }
        let file = format!("{}{}", program, std::env::consts::EXE_SUFFIX);
        for dir in dirs {
            let path = dir.join(&file);
            if path.is_file() {
                return Some(path);
            }
        }
    }
    None
}

fn search_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(dir) = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(Path::to_path_buf))
    {
        dirs.push(dir);
    }
    if let Some(path) = std::env::var_os("PATH") {
        dirs.extend(std::env::split_paths(&path));
    }
    if let Some(base) = directories::BaseDirs::new() {
        dirs.extend(TOR_BROWSER.iter().map(|rel| base.home_dir().join(rel)));
    }
    if cfg!(target_os = "macos") {
        dirs.push("/Applications/Tor Browser.app/Contents/MacOS/Tor/PluggableTransports".into());
    }
    dirs
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exe(name: &str) -> String {
        format!("{}{}", name, std::env::consts::EXE_SUFFIX)
    }

    #[test]
    fn transport_names() {
        assert_eq!(transport_of("obfs4 192.0.2.1:80 AAAA cert=x iat-mode=0"), Some("obfs4"));
        assert_eq!(transport_of("192.0.2.1:443 4352E58420E68F5F40BF7C74FADDCCD9D1349413"), None);
        assert_eq!(transport_of("[2001:db8::1]:443 AAAA"), None);
        assert!(is_known("obfs4") && is_known("snowflake") && is_known("webtunnel"));
        assert!(!is_known("conjure"));
    }

    #[test]
    fn finds_the_preferred_program_in_the_first_folder_that_has_it() {
        let first = tempfile::tempdir().unwrap();
        let second = tempfile::tempdir().unwrap();
        std::fs::write(second.path().join(exe("lyrebird")), b"").unwrap();
        std::fs::write(first.path().join(exe("obfs4proxy")), b"").unwrap();
        std::fs::write(first.path().join(exe("snowflake-client")), b"").unwrap();
        let dirs = vec![first.path().to_path_buf(), second.path().to_path_buf()];

        // lyrebird is preferred even though obfs4proxy is in an earlier folder
        assert_eq!(find_in("obfs4", &dirs), Some(second.path().join(exe("lyrebird"))));
        assert_eq!(find_in("snowflake", &dirs), Some(second.path().join(exe("lyrebird"))));
        std::fs::remove_file(second.path().join(exe("lyrebird"))).unwrap();
        assert_eq!(find_in("obfs4", &dirs), Some(first.path().join(exe("obfs4proxy"))));
        assert_eq!(find_in("snowflake", &dirs), Some(first.path().join(exe("snowflake-client"))));
        assert_eq!(find_in("webtunnel", &dirs), None);
        assert_eq!(find_in("conjure", &dirs), None);
    }

    #[test]
    fn missing_names_what_to_install() {
        assert!(missing("obfs4").starts_with("obfs4 bridges need lyrebird or obfs4proxy"));
        assert!(missing("webtunnel").starts_with("webtunnel bridges need lyrebird,"));
    }
}
