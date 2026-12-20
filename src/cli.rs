//! Command-line parsing. circuitchat has no config file: anything that has
//! to be decided before Tor starts is a flag, and everything else has a
//! private default.

pub const USAGE: &str = "\
usage: circuitchat                  (start screen: pick a profile)
       circuitchat (listen | initiate <onion_addr>) [options]
       circuitchat --profiles | --reset [--profile <name>] | --version | --help

options:
  --profile <name>   use a saved profile: its own onion address, encrypted
                     history, settings and bridges (created on first use)
  --persist          same as --profile default
  --no-auth          don't use a session password
  --bridge <line>    connect to tor through a bridge (repeat for more bridges);
                     with a profile, replaces its saved bridges
  --no-bridges       don't use a profile's saved bridges, and forget them
  --timeout <mins>   end the session with a secure wipe after <mins> minutes
  --keep-tor-cache   temporary sessions: keep tor's public list of relays
                     between runs, for a faster start (profiles always do)

without a profile the session is temporary: nothing is saved.
--profiles lists your profiles. --reset deletes all profiles and tor's
cache, or with --profile, just that profile.";

#[derive(Debug, PartialEq)]
pub enum Mode {
    Listen,
    Initiate(String),
}

#[derive(Debug, PartialEq)]
pub struct Options {
    pub mode: Mode,
    /// None for a temporary session.
    pub profile: Option<String>,
    pub auth: bool,
    pub bridges: Vec<String>,
    pub no_bridges: bool,
    pub timeout_mins: u64,
    pub keep_tor_cache: bool,
}

#[derive(Debug, PartialEq)]
pub enum Command {
    /// No arguments: show the start screen.
    Launch,
    Run(Options),
    ListProfiles,
    Reset { profile: Option<String> },
    Version,
    Help,
}

/// Checks a v3 onion address and puts it in the form Tor expects: lower
/// case, with ".onion". A mistyped address would otherwise be retried
/// forever, since it looks just like an offline peer.
pub fn normalize_onion(addr: &str) -> Result<String, String> {
    let addr = addr.trim().to_ascii_lowercase();
    let name = addr.strip_suffix(".onion").unwrap_or(&addr);
    let valid = name.len() == 56
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || ('2'..='7').contains(&c));
    if valid {
        Ok(format!("{}.onion", name))
    } else {
        Err(format!(
            "'{}' is not an onion address: expected 56 letters and digits 2-7, ending in .onion",
            addr
        ))
    }
}

/// Checks a bridge line the way Tor will read it, and that the program a
/// transport bridge needs is installed, so problems show up before Tor
/// starts instead of after.
pub fn check_bridge(line: &str) -> Result<String, String> {
    check_bridge_with(line, crate::transports::find)
}

fn check_bridge_with(
    line: &str,
    find: impl Fn(&str) -> Option<std::path::PathBuf>,
) -> Result<String, String> {
    // Lines copied from a torrc start with "Bridge".
    let line = line.trim();
    let line = line.strip_prefix("Bridge ").unwrap_or(line).trim();
    line.parse::<arti_client::config::BridgeConfigBuilder>()
        .map_err(|e| format!("not a valid bridge line: {}", e))?;
    if let Some(transport) = crate::transports::transport_of(line) {
        if !crate::transports::is_known(transport) {
            return Err(format!("{} bridges are not supported", transport));
        }
        if find(transport).is_none() {
            return Err(crate::transports::missing(transport));
        }
    }
    Ok(line.to_string())
}

/// Parses the arguments after the program name.
pub fn parse(args: &[String]) -> Result<Command, String> {
    if args.is_empty() {
        return Ok(Command::Launch);
    }
    let mut mode = None;
    let mut profile: Option<String> = None;
    let mut persist = false;
    let mut auth = true;
    let mut bridges = Vec::new();
    let mut no_bridges = false;
    let mut timeout_mins = 0;
    let mut keep_tor_cache = false;
    let mut reset = false;
    let mut list = false;

    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--help" | "-h" => return Ok(Command::Help),
            "--version" | "-V" => return Ok(Command::Version),
            "--reset" => reset = true,
            "--profiles" => list = true,
            "--persist" => persist = true,
            "--profile" => {
                let name = iter.next().ok_or("--profile needs a name")?;
                if !crate::paths::is_valid_profile_name(name) {
                    return Err(format!(
                        "invalid profile name '{}': use up to 32 letters, digits, - or _",
                        name
                    ));
                }
                profile = Some(name.clone());
            }
            "--no-auth" => auth = false,
            "--no-bridges" => no_bridges = true,
            "--keep-tor-cache" => keep_tor_cache = true,
            "--bridge" => {
                let line = iter.next().ok_or("--bridge needs a bridge line")?;
                bridges.push(check_bridge(line)?);
            }
            "--timeout" => {
                let value = iter.next().ok_or("--timeout needs a number of minutes")?;
                timeout_mins = value
                    .parse()
                    .map_err(|_| format!("--timeout: '{}' is not a number of minutes", value))?;
            }
            flag if flag.starts_with('-') => return Err(format!("unknown option: {}", flag)),
            "listen" if mode.is_none() => mode = Some(Mode::Listen),
            "initiate" if mode.is_none() => {
                let addr = iter.next().ok_or("initiate needs the peer's onion address")?;
                mode = Some(Mode::Initiate(normalize_onion(addr)?));
            }
            other => return Err(format!("unexpected argument: {}", other)),
        }
    }

    if persist && profile.is_none() {
        profile = Some(crate::paths::DEFAULT_PROFILE.to_string());
    }
    if reset || list {
        if mode.is_some() {
            return Err("--reset and --profiles cannot be combined with listen or initiate".into());
        }
        if reset && list {
            return Err("--reset and --profiles cannot be used together".into());
        }
        return Ok(if reset {
            Command::Reset { profile }
        } else {
            Command::ListProfiles
        });
    }

    let mode = mode.ok_or("choose listen or initiate")?;
    if no_bridges && !bridges.is_empty() {
        return Err("--bridge and --no-bridges cannot be used together".into());
    }
    Ok(Command::Run(Options {
        mode,
        profile,
        auth,
        bridges,
        no_bridges,
        timeout_mins,
        keep_tor_cache,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_str(s: &str) -> Result<Command, String> {
        let args: Vec<String> = s.split_whitespace().map(String::from).collect();
        parse(&args)
    }

    const ADDR: &str = "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion";

    const BRIDGE_1: &str = "192.0.2.1:443 4352E58420E68F5F40BF7C74FADDCCD9D1349413";
    const BRIDGE_2: &str = "192.0.2.2:9001 0123456789ABCDEF0123456789ABCDEF01234567";

    fn run(s: &str) -> Options {
        match parse_str(s) {
            Ok(Command::Run(o)) => o,
            other => panic!("expected options, got {:?}", other),
        }
    }

    #[test]
    fn defaults_are_private() {
        let o = run("listen");
        assert_eq!(o.mode, Mode::Listen);
        assert_eq!(o.profile, None);
        assert!(o.auth);
        assert!(o.bridges.is_empty());
        assert!(!o.no_bridges);
        assert_eq!(o.timeout_mins, 0);
        assert!(!o.keep_tor_cache);
        assert!(run("listen --keep-tor-cache").keep_tor_cache);
    }

    #[test]
    fn flags_can_come_before_or_after_the_mode() {
        let o = run("--persist initiate pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion --no-auth --timeout 15");
        assert_eq!(o.mode, Mode::Initiate(ADDR.into()));
        assert_eq!(o.profile.as_deref(), Some("default"));
        assert!(!o.auth);
        assert_eq!(o.timeout_mins, 15);
    }

    #[test]
    fn bridges_can_be_repeated() {
        let args: Vec<String> = ["listen", "--bridge", BRIDGE_1, "--bridge", BRIDGE_2]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let Ok(Command::Run(o)) = parse(&args) else {
            panic!("expected options");
        };
        assert_eq!(o.bridges, vec![BRIDGE_1, BRIDGE_2]);
    }

    #[test]
    fn bridge_lines_are_checked() {
        assert_eq!(check_bridge(&format!("  {} ", BRIDGE_1)), Ok(BRIDGE_1.into()));
        assert!(check_bridge("1.2.3.4:443 AAAA").is_err());
        assert!(check_bridge("[2001:db8::1]:443 4352E58420E68F5F40BF7C74FADDCCD9D1349413").is_ok());
        assert_eq!(check_bridge(&format!("Bridge {}", BRIDGE_1)), Ok(BRIDGE_1.into()));

        let obfs4 = "obfs4 192.0.2.3:80 0123456789ABCDEF0123456789ABCDEF01234567 cert=AAAA iat-mode=0";
        let installed = |_: &str| Some(std::path::PathBuf::from("lyrebird"));
        let missing = |_: &str| None;
        assert_eq!(check_bridge_with(obfs4, installed), Ok(obfs4.into()));
        assert!(check_bridge_with(obfs4, missing).unwrap_err().contains("need lyrebird"));
        let conjure = "conjure 192.0.2.4:80 0123456789ABCDEF0123456789ABCDEF01234567";
        assert!(check_bridge_with(conjure, installed).unwrap_err().contains("not supported"));
        assert!(check_bridge("").is_err());
        assert!(parse_str("listen --bridge nonsense").is_err());
    }

    #[test]
    fn profiles() {
        assert_eq!(run("listen --profile alice").profile.as_deref(), Some("alice"));
        assert_eq!(run("listen --persist --profile alice").profile.as_deref(), Some("alice"));
        assert_eq!(parse_str("--profiles"), Ok(Command::ListProfiles));
        assert_eq!(
            parse_str("--reset --profile alice"),
            Ok(Command::Reset { profile: Some("alice".into()) })
        );
        assert!(parse_str("listen --profile ../evil").is_err());
        assert!(parse_str("listen --profile").is_err());
        assert!(parse_str("--reset listen").is_err());
        assert!(parse_str("--reset --profiles").is_err());
    }

    #[test]
    fn standalone_commands() {
        assert_eq!(parse_str("--reset"), Ok(Command::Reset { profile: None }));
        assert_eq!(parse_str("--version"), Ok(Command::Version));
        assert_eq!(parse_str("listen --help"), Ok(Command::Help));
    }

    #[test]
    fn onion_addresses_are_checked_and_normalized() {
        assert_eq!(normalize_onion(ADDR), Ok(ADDR.into()));
        assert_eq!(normalize_onion(" PG6MMJIYJMCRSSLVYKFWNNTLARU7P5SVN6Y2YMMJU6NUBXNDF4PSCRYD "), Ok(ADDR.into()));
        assert_eq!(normalize_onion("pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd"), Ok(ADDR.into()));
        for bad in ["", "abc.onion", "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscry.onion", "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscry1.onion", "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.com"] {
            assert!(normalize_onion(bad).is_err(), "{}", bad);
        }
        assert!(parse_str("initiate abc.onion").is_err());
    }

    #[test]
    fn no_arguments_opens_the_start_screen() {
        assert_eq!(parse_str(""), Ok(Command::Launch));
    }

    #[test]
    fn errors() {
        assert!(parse_str("--no-auth").is_err());
        assert!(parse_str("initiate").is_err());
        assert!(parse_str("listen --timeout").is_err());
        assert!(parse_str("listen --timeout soon").is_err());
        assert!(parse_str("listen --bridge").is_err());
        assert!(parse_str("listen --persit").is_err());
        assert!(parse_str("listen listen").is_err());
        assert!(parse_str("listen initiate x.onion").is_err());
        assert!(parse_str("listen --no-bridges --bridge x").is_err());
    }
}
