//! Preferences remembered between runs. Only with --persist: they are stored
//! as one encrypted row in the history database, so without --persist
//! nothing is written and every session starts from the private defaults.
//!
//! The format is one item per line, so a newer or older version can read
//! what it understands and skip the rest:
//!
//!     settings typing=1 receipts=0 message_sound=0 mention_sound=1
//!     bridge <bridge line>
//!     peer <onion address last connected to>

use crate::storage::Storage;
use crate::tui::Settings;

#[derive(Debug, Default, PartialEq)]
pub struct Prefs {
    pub settings: Settings,
    pub bridges: Vec<String>,
    /// The address this profile last connected to, offered by the start
    /// screen. Encrypted like everything else in the profile.
    pub peer: Option<String>,
}

impl Prefs {
    /// Missing or unreadable preferences fall back to the defaults.
    pub fn load(storage: &Storage) -> Prefs {
        match storage.load_prefs() {
            Ok(Some(data)) => Prefs::decode(&String::from_utf8_lossy(&data)),
            _ => Prefs::default(),
        }
    }

    pub fn save(&self, storage: &Storage) -> Result<(), Box<dyn std::error::Error>> {
        storage.save_prefs(self.encode().as_bytes())
    }

    fn encode(&self) -> String {
        let s = &self.settings;
        let mut out = format!(
            "settings typing={} receipts={} message_sound={} mention_sound={}\n",
            s.typing_indicators as u8, s.read_receipts as u8, s.message_sound as u8, s.mention_sound as u8
        );
        for line in &self.bridges {
            out.push_str("bridge ");
            out.push_str(line);
            out.push('\n');
        }
        if let Some(ref peer) = self.peer {
            out.push_str("peer ");
            out.push_str(peer);
            out.push('\n');
        }
        out
    }

    fn decode(text: &str) -> Prefs {
        let mut prefs = Prefs::default();
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("settings ") {
                for pair in rest.split_whitespace() {
                    let Some((key, value)) = pair.split_once('=') else {
                        continue;
                    };
                    let on = value == "1";
                    match key {
                        "typing" => prefs.settings.typing_indicators = on,
                        "receipts" => prefs.settings.read_receipts = on,
                        "message_sound" => prefs.settings.message_sound = on,
                        "mention_sound" => prefs.settings.mention_sound = on,
                        _ => {}
                    }
                }
            } else if let Some(peer) = line.strip_prefix("peer ") {
                prefs.peer = crate::cli::normalize_onion(peer).ok();
            } else if let Some(bridge) = line.strip_prefix("bridge ") {
                if !bridge.trim().is_empty() {
                    prefs.bridges.push(bridge.to_string());
                }
            }
        }
        prefs
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let prefs = Prefs {
            settings: Settings {
                typing_indicators: true,
                read_receipts: false,
                message_sound: false,
                mention_sound: true,
            },
            bridges: vec![
                "192.0.2.1:443 4352E58420E68F5F40BF7C74FADDCCD9D1349413".into(),
                "obfs4 192.0.2.2:80 0123 cert=abc iat-mode=0".into(),
            ],
            peer: Some("pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion".into()),
        };
        assert_eq!(Prefs::decode(&prefs.encode()), prefs);
    }

    #[test]
    fn decode_skips_what_it_does_not_understand() {
        let prefs = Prefs::decode(
            "settings typing=1 future_option=1 receipts=x\nsomething new\nbridge 192.0.2.1:443 AAAA\nbridge   \n",
        );
        assert!(prefs.settings.typing_indicators);
        assert!(!prefs.settings.read_receipts);
        assert_eq!(prefs.bridges, vec!["192.0.2.1:443 AAAA"]);
    }

    #[test]
    fn empty_is_default() {
        assert_eq!(Prefs::decode(""), Prefs::default());
    }
}
