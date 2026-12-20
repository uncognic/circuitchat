use argon2::Argon2;
use chacha20poly1305::aead::{Aead, Generate, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::Rng;
use rusqlite::Connection;
use std::error::Error;
use std::io::Write;
use std::path::PathBuf;
use zeroize::Zeroize;

fn derive_key(passphrase: &str, salt: &[u8; 16]) -> Result<[u8; 32], Box<dyn Error>> {
    let mut key = [0u8; 32];
    Argon2::default()
        .hash_password_into(passphrase.as_bytes(), salt, &mut key)
        .map_err(|e| format!("key derivation failed: {}", e))?;
    Ok(key)
}

fn encrypt(key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let nonce = XNonce::generate();
    let ciphertext = cipher
        .encrypt(&nonce, plaintext)
        .map_err(|e| format!("encryption failed: {}", e))?;

    let mut out = Vec::with_capacity(nonce.len() + ciphertext.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

fn decrypt(key: &[u8; 32], data: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    if data.len() < 24 {
        return Err("ciphertext too short".into());
    }
    let (nonce_bytes, ct) = data.split_at(24);
    let nonce = XNonce::try_from(nonce_bytes).map_err(|_| "invalid nonce")?;
    let cipher = XChaCha20Poly1305::new(key.into());
    let plaintext = cipher
        .decrypt(&nonce, ct)
        .map_err(|_| "decryption failed, wrong passphrase?")?;
    Ok(plaintext)
}

pub struct Storage {
    conn: Connection,
    key: [u8; 32],
    path: PathBuf,
}

impl Storage {
    pub fn open(passphrase: &str) -> Result<Self, Box<dyn Error>> {
        Self::open_at(db_path()?, passphrase)
    }

    fn open_at(db_path: PathBuf, passphrase: &str) -> Result<Self, Box<dyn Error>> {
        if let Some(dir) = db_path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let is_new = !db_path.exists();
        let conn = Connection::open(&db_path)?;

        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS meta (
                 id    INTEGER PRIMARY KEY CHECK (id = 1),
                 salt  BLOB NOT NULL,
                 check_blob BLOB NOT NULL
             );

             CREATE TABLE IF NOT EXISTS messages (
                 id        INTEGER PRIMARY KEY AUTOINCREMENT,
                 direction TEXT NOT NULL CHECK (direction IN ('sent', 'received')),
                 content   BLOB NOT NULL,
                 timestamp INTEGER NOT NULL
             );

             CREATE TABLE IF NOT EXISTS prefs (
                 id   INTEGER PRIMARY KEY CHECK (id = 1),
                 data BLOB NOT NULL
             );",
        )?;

        let key = if is_new {
            let mut salt = [0u8; 16];
            rand::rng().fill_bytes(&mut salt);
            let key = derive_key(passphrase, &salt)?;

            let check = encrypt(&key, b"circuitchat")?;
            conn.execute(
                "INSERT INTO meta (id, salt, check_blob) VALUES (1, ?1, ?2)",
                rusqlite::params![salt.as_slice(), check],
            )?;
            key
        } else {
            let (salt_vec, check_blob): (Vec<u8>, Vec<u8>) = conn.query_row(
                "SELECT salt, check_blob FROM meta WHERE id = 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;

            let salt: [u8; 16] = salt_vec
                .try_into()
                .map_err(|_| "corrupt salt in database")?;
            let key = derive_key(passphrase, &salt)?;

            decrypt(&key, &check_blob)?;
            key
        };

        Ok(Storage {
            conn,
            key,
            path: db_path,
        })
    }

    pub fn save_message(
        &self,
        direction: MessageDirection,
        content: &[u8],
    ) -> Result<(), Box<dyn Error>> {
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs() as i64;

        let encrypted = encrypt(&self.key, content)?;

        self.conn.execute(
            "INSERT INTO messages (direction, content, timestamp) VALUES (?1, ?2, ?3)",
            rusqlite::params![direction.as_str(), encrypted, timestamp],
        )?;

        Ok(())
    }

    pub fn load_history(&self) -> Result<Vec<Message>, Box<dyn Error>> {
        let mut stmt = self
            .conn
            .prepare("SELECT direction, content, timestamp FROM messages ORDER BY timestamp ASC, id ASC")?;

        let rows: Vec<(String, Vec<u8>, i64)> = stmt
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
            .collect::<Result<Vec<_>, _>>()?;

        let mut messages = Vec::with_capacity(rows.len());
        for (direction, encrypted, timestamp) in rows {
            let content = decrypt(&self.key, &encrypted)?;
            messages.push(Message {
                direction: MessageDirection::from_str(&direction),
                content,
                timestamp,
            });
        }

        Ok(messages)
    }

    pub fn wipe(mut self) {
        let _ = self
            .conn
            .execute_batch("DELETE FROM messages; DELETE FROM prefs; DELETE FROM meta; VACUUM;");

        self.key.zeroize();

        drop(self.conn);
        if self.path.exists() {
            let _ = zero_and_delete_file(&self.path);
        }
    }
    /// Saved preferences, stored encrypted as a single opaque row.
    pub fn save_prefs(&self, data: &[u8]) -> Result<(), Box<dyn Error>> {
        let encrypted = encrypt(&self.key, data)?;
        self.conn.execute(
            "INSERT INTO prefs (id, data) VALUES (1, ?1)
             ON CONFLICT(id) DO UPDATE SET data = excluded.data",
            rusqlite::params![encrypted],
        )?;
        Ok(())
    }

    pub fn load_prefs(&self) -> Result<Option<Vec<u8>>, Box<dyn Error>> {
        let row: Option<Vec<u8>> = match self
            .conn
            .query_row("SELECT data FROM prefs WHERE id = 1", [], |row| row.get(0))
        {
            Ok(data) => Some(data),
            Err(rusqlite::Error::QueryReturnedNoRows) => None,
            Err(e) => return Err(e.into()),
        };
        row.map(|data| decrypt(&self.key, &data)).transpose()
    }

    pub fn search_history(&self, term: &str) -> Result<Vec<Message>, Box<dyn Error>> {
    let mut statement = self.conn.prepare(
        "SELECT direction, content, timestamp FROM messages ORDER BY timestamp ASC, id ASC"
    )?;

    let rows: Vec<(String, Vec<u8>, i64)> = statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
        .collect::<Result<Vec<_>, _>>()?;

    let mut matches = Vec::new();
    for (direction, encrypted, timestamp) in rows {
        let content = decrypt(&self.key, &encrypted)?;
        let text = String::from_utf8_lossy(&content).to_string();
        if text.to_lowercase().contains(&term.to_lowercase()) {
            matches.push(Message {
                direction: MessageDirection::from_str(&direction),
                content,
                timestamp,
            });
        }
    }
    Ok(matches)
}
}

pub fn zero_and_delete_file(path: &std::path::Path) -> Result<(), Box<dyn Error>> {
    let len = std::fs::metadata(path)?.len() as usize;
    if len > 0 {
        let mut f = std::fs::OpenOptions::new().write(true).open(path)?;
        let chunk = vec![0u8; 4096];
        let mut remaining = len;
        while remaining > 0 {
            let to_write = std::cmp::min(chunk.len(), remaining);
            f.write_all(&chunk[..to_write])?;
            remaining -= to_write;
        }
        f.sync_all()?;
    }
    std::fs::remove_file(path)?;
    Ok(())
}
pub fn clear_history(storage: Option<Storage>) -> Result<(), Box<dyn Error>> {
    let storage = storage.ok_or("no storage available")?;
    storage.conn.execute("DELETE FROM messages", [])?;
    Ok(())
}

pub fn db_path() -> Result<PathBuf, Box<dyn Error>> {
    crate::paths::db_path()
}

pub struct Message {
    pub direction: MessageDirection,
    pub content: Vec<u8>,
    pub timestamp: i64,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum MessageDirection {
    Sent,
    Received,
    System,
}

impl MessageDirection {
    fn as_str(&self) -> &'static str {
        match self {
            MessageDirection::Sent => "sent",
            MessageDirection::Received => "received",
            MessageDirection::System => "system",
        }
    }

    fn from_str(s: &str) -> Self {
        match s {
            "sent" => MessageDirection::Sent,
            "system" => MessageDirection::System,
            _ => MessageDirection::Received,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = [7u8; 32];

    fn temp_db() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("circuitchat.db");
        (dir, path)
    }

    #[test]
    fn encrypt_decrypt_roundtrip() {
        let blob = encrypt(&KEY, b"hello over tor").unwrap();
        assert_eq!(decrypt(&KEY, &blob).unwrap(), b"hello over tor");
    }

    #[test]
    fn encrypt_uses_a_fresh_nonce_each_time() {
        let a = encrypt(&KEY, b"same").unwrap();
        let b = encrypt(&KEY, b"same").unwrap();
        assert_ne!(a[..24], b[..24]);
    }

    #[test]
    fn decrypt_with_wrong_key_fails() {
        let blob = encrypt(&KEY, b"secret").unwrap();
        assert!(decrypt(&[8u8; 32], &blob).is_err());
    }

    #[test]
    fn decrypt_rejects_tampered_ciphertext() {
        let mut blob = encrypt(&KEY, b"secret").unwrap();
        let last = blob.len() - 1;
        blob[last] ^= 0x01;
        assert!(decrypt(&KEY, &blob).is_err());
    }

    #[test]
    fn decrypt_rejects_input_shorter_than_nonce() {
        assert!(decrypt(&KEY, &[0u8; 23]).is_err());
    }

    // The next two tests pin outputs of the current implementation. If either
    // fails after a dependency upgrade, databases written by earlier versions
    // can no longer be opened.
    #[test]
    fn derive_key_is_stable() {
        let key = derive_key("hunter2", &[1u8; 16]).unwrap();
        assert_eq!(
            hex::encode(key),
            "90826dbae92d150295d5b25b78caebcf1d2165810a02e684befd74dd7d8c33c7"
        );
    }

    #[test]
    fn decrypts_blob_written_by_earlier_version() {
        let blob = hex::decode(
            "13d3dab167db34dd74b978b2a7829376dcaeccc4b4a7332ff1f3ac4eca57f55ba26c88e18c58c0b65a0af8342509e2870bbc44",
        )
        .unwrap();
        assert_eq!(decrypt(&KEY, &blob).unwrap(), b"circuitchat");
    }

    #[test]
    fn history_survives_reopen_in_order() {
        let (_dir, path) = temp_db();
        {
            let s = Storage::open_at(path.clone(), "pass").unwrap();
            for msg in ["one", "two", "three"] {
                s.save_message(MessageDirection::Sent, msg.as_bytes()).unwrap();
            }
            s.save_message(MessageDirection::Received, b"four").unwrap();
        }
        let s = Storage::open_at(path, "pass").unwrap();
        let got: Vec<_> = s
            .load_history()
            .unwrap()
            .into_iter()
            .map(|m| (m.direction, String::from_utf8(m.content).unwrap()))
            .collect();
        assert_eq!(
            got,
            vec![
                (MessageDirection::Sent, "one".to_string()),
                (MessageDirection::Sent, "two".to_string()),
                (MessageDirection::Sent, "three".to_string()),
                (MessageDirection::Received, "four".to_string()),
            ]
        );
    }

    #[test]
    fn history_is_not_stored_in_plaintext() {
        let (_dir, path) = temp_db();
        {
            let s = Storage::open_at(path.clone(), "pass").unwrap();
            s.save_message(MessageDirection::Sent, b"meet at the old bridge").unwrap();
        }
        let raw = std::fs::read(&path).unwrap();
        let needle = b"old bridge";
        assert!(!raw.windows(needle.len()).any(|w| w == needle));
    }

    #[test]
    fn reopen_with_wrong_passphrase_fails() {
        let (_dir, path) = temp_db();
        drop(Storage::open_at(path.clone(), "right").unwrap());
        assert!(Storage::open_at(path, "wrong").is_err());
    }

    #[test]
    fn search_is_case_insensitive() {
        let (_dir, path) = temp_db();
        let s = Storage::open_at(path, "pass").unwrap();
        s.save_message(MessageDirection::Sent, b"Hello World").unwrap();
        s.save_message(MessageDirection::Received, b"something else").unwrap();
        let hits = s.search_history("hello").unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].content, b"Hello World");
    }

    #[test]
    fn prefs_roundtrip_encrypted_and_survive_clearing_history() {
        let (_dir, path) = temp_db();
        {
            let s = Storage::open_at(path.clone(), "pass").unwrap();
            assert_eq!(s.load_prefs().unwrap(), None);
            s.save_prefs(b"first").unwrap();
            s.save_prefs(b"bridge 192.0.2.1:443 SECRETFINGERPRINT").unwrap();
            s.save_message(MessageDirection::Sent, b"hi").unwrap();
            clear_history(Some(s)).unwrap();
        }
        let raw = std::fs::read(&path).unwrap();
        let needle = b"SECRETFINGERPRINT";
        assert!(!raw.windows(needle.len()).any(|w| w == needle));

        let s = Storage::open_at(path, "pass").unwrap();
        assert_eq!(
            s.load_prefs().unwrap().as_deref(),
            Some(&b"bridge 192.0.2.1:443 SECRETFINGERPRINT"[..])
        );
        assert!(s.load_history().unwrap().is_empty());
    }

    #[test]
    fn wipe_deletes_the_database_file() {
        let (_dir, path) = temp_db();
        let s = Storage::open_at(path.clone(), "pass").unwrap();
        s.save_message(MessageDirection::Sent, b"gone").unwrap();
        s.wipe();
        assert!(!path.exists());
    }
}
