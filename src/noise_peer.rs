use argon2::Argon2;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use std::error::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

const AUTH_NONE: u8 = 0x00;
const AUTH_REQUIRED: u8 = 0x01;
const AUTH_REJECTED: u8 = 0xFF;
const AUTH_SALT_PREFIX: &[u8] = b"circuitchat-auth-v2";
const INITIATOR_LABEL: &[u8] = b"circuitchat-auth-v2-initiator";
const RESPONDER_LABEL: &[u8] = b"circuitchat-auth-v2-responder";
const INCOMPATIBLE: &str = "the peer may be running an incompatible circuitchat version";

pub struct NoisePeer<T> {
    stream: T,
    transport: snow::TransportState,
    read_buf: Vec<u8>,
    handshake_hash: Vec<u8>,
    pub session_fingerprint: String,
}

impl<T: AsyncRead + AsyncWrite + Unpin> NoisePeer<T> {
    pub async fn connect(mut stream: T, pattern: &str) -> Result<Self, Box<dyn Error>> {
        let params: snow::params::NoiseParams = pattern.parse()?;
        let mut initiator = snow::Builder::new(params).build_initiator()?;

        let mut out_msg = vec![0u8; 65535];
        let len = initiator.write_message(&[], &mut out_msg)?;
        send_frame(&mut stream, &out_msg[..len]).await?;

        let in_msg = recv_frame(&mut stream).await?;
        let mut tmp = vec![0u8; 65535];
        initiator.read_message(&in_msg, &mut tmp)?;

        let handshake_hash = initiator.get_handshake_hash().to_vec();
        let fingerprint = crate::fingerprint::derive_fingerprint(&handshake_hash);

        let transport = initiator.into_transport_mode()?;
        Ok(NoisePeer {
            stream,
            transport,
            read_buf: Vec::new(),
            handshake_hash,
            session_fingerprint: fingerprint,
        })
    }

    pub async fn accept(mut stream: T, pattern: &str) -> Result<Self, Box<dyn Error>> {
        let params: snow::params::NoiseParams = pattern.parse()?;
        let mut responder = snow::Builder::new(params).build_responder()?;

        let in_msg = recv_frame(&mut stream).await?;
        let mut tmp = vec![0u8; 65535];
        responder.read_message(&in_msg, &mut tmp)?;

        let mut out_msg = vec![0u8; 65535];
        let len = responder.write_message(&[], &mut out_msg)?;
        send_frame(&mut stream, &out_msg[..len]).await?;

        let handshake_hash = responder.get_handshake_hash().to_vec();
        let fingerprint = crate::fingerprint::derive_fingerprint(&handshake_hash);

        let transport = responder.into_transport_mode()?;
        Ok(NoisePeer {
            stream,
            transport,
            read_buf: Vec::new(),
            handshake_hash,
            session_fingerprint: fingerprint,
        })
    }

    pub async fn send(&mut self, plaintext: &[u8]) -> Result<(), Box<dyn Error>> {
        let mut out = vec![0u8; plaintext.len() + 16];
        let len = self.transport.write_message(plaintext, &mut out)?;
        send_frame(&mut self.stream, &out[..len]).await?;
        Ok(())
    }

    pub async fn recv(&mut self) -> Result<Vec<u8>, Box<dyn Error>> {
        while self.read_buf.len() < 4 {
            let mut tmp = [0u8; 4096];
            let n = self.stream.read(&mut tmp).await?;
            if n == 0 {
                return Err("connection closed".into());
            }
            self.read_buf.extend_from_slice(&tmp[..n]);
        }

        let frame_len = u32::from_be_bytes(self.read_buf[..4].try_into().unwrap()) as usize;
        if frame_len > 65535 {
            return Err("frame too large".into());
        }

        let total = 4 + frame_len;

        while self.read_buf.len() < total {
            let mut tmp = [0u8; 4096];
            let n = self.stream.read(&mut tmp).await?;
            if n == 0 {
                return Err("connection closed mid-frame".into());
            }
            self.read_buf.extend_from_slice(&tmp[..n]);
        }

        let ct = self.read_buf[4..total].to_vec();
        self.read_buf.drain(..total);

        let mut pt = vec![0u8; ct.len()];
        let len = self.transport.read_message(&ct, &mut pt)?;
        pt.truncate(len);
        Ok(pt)
    }

    // Password auth runs inside the Noise transport. Both proofs are derived
    // from this session's handshake hash, so they cannot be replayed or
    // relayed into another session. The initiator proves first; the responder
    // only sends its proof after checking the initiator's.
    pub async fn auth_responder(&mut self, password: Option<&str>) -> Result<(), Box<dyn Error>> {
        let Some(pw) = password else {
            self.send(&[AUTH_NONE]).await?;
            return Ok(());
        };
        self.send(&[AUTH_REQUIRED]).await?;
        let key = derive_auth_key(pw, &self.handshake_hash)?;

        let their_proof = self.recv().await?;
        if auth_mac(&key, INITIATOR_LABEL)
            .verify_slice(&their_proof)
            .is_err()
        {
            self.send(&[AUTH_REJECTED]).await?;
            return Err("peer failed authentication".into());
        }
        self.send(&auth_mac(&key, RESPONDER_LABEL).finalize().into_bytes())
            .await?;
        Ok(())
    }

    pub async fn auth_initiator(&mut self, password: Option<&str>) -> Result<(), Box<dyn Error>> {
        let flag = self
            .recv()
            .await
            .map_err(|e| format!("could not read auth request ({}); {}", e, INCOMPATIBLE))?;
        match flag.as_slice() {
            [AUTH_NONE] => Ok(()),
            [AUTH_REQUIRED] => {
                let pw = Zeroizing::new(match password {
                    Some(p) => p.to_string(),
                    None => rpassword::prompt_password("peer requires a password: ")?,
                });
                let key = derive_auth_key(&pw, &self.handshake_hash)?;
                self.send(&auth_mac(&key, INITIATOR_LABEL).finalize().into_bytes())
                    .await?;

                let their_proof = self.recv().await?;
                if their_proof == [AUTH_REJECTED] {
                    return Err("authentication rejected by peer".into());
                }
                auth_mac(&key, RESPONDER_LABEL)
                    .verify_slice(&their_proof)
                    .map_err(|_| "peer failed authentication")?;
                Ok(())
            }
            _ => Err(format!("unexpected auth message; {}", INCOMPATIBLE).into()),
        }
    }
}

async fn send_frame<W: AsyncWrite + Unpin>(
    stream: &mut W,
    data: &[u8],
) -> Result<(), Box<dyn Error>> {
    let len = (data.len() as u32).to_be_bytes();
    stream.write_all(&len).await?;
    stream.write_all(data).await?;
    stream.flush().await?;
    Ok(())
}

async fn recv_frame<R: AsyncRead + Unpin>(stream: &mut R) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut lenb = [0u8; 4];
    stream.read_exact(&mut lenb).await?;
    let len = u32::from_be_bytes(lenb) as usize;
    if len > 65535 {
        return Err("frame too large".into());
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    Ok(buf)
}
fn derive_auth_key(
    password: &str,
    handshake_hash: &[u8],
) -> Result<Zeroizing<[u8; 32]>, Box<dyn Error>> {
    let salt = [AUTH_SALT_PREFIX, handshake_hash].concat();
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::default()
        .hash_password_into(password.as_bytes(), &salt, key.as_mut())
        .map_err(|e| format!("auth key derivation failed: {}", e))?;
    Ok(key)
}

fn auth_mac(key: &[u8; 32], label: &[u8]) -> Hmac<Sha256> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(label);
    mac
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::DuplexStream;

    async fn connected_pair() -> (NoisePeer<DuplexStream>, NoisePeer<DuplexStream>) {
        let (a, b) = tokio::io::duplex(1 << 17);
        let (init, resp) = tokio::join!(
            NoisePeer::connect(a, crate::PATTERN),
            NoisePeer::accept(b, crate::PATTERN)
        );
        (init.unwrap(), resp.unwrap())
    }

    #[tokio::test]
    async fn handshake_gives_both_sides_the_same_fingerprint() {
        let (init, resp) = connected_pair().await;
        assert_eq!(init.session_fingerprint, resp.session_fingerprint);
        assert_eq!(init.session_fingerprint.split('-').count(), 6);
    }

    #[tokio::test]
    async fn each_session_gets_a_new_fingerprint() {
        let (a, _a) = connected_pair().await;
        let (b, _b) = connected_pair().await;
        assert_ne!(a.session_fingerprint, b.session_fingerprint);
    }

    #[tokio::test]
    async fn messages_roundtrip_in_both_directions() {
        let (mut init, mut resp) = connected_pair().await;
        let big = vec![0xAB; 60_000];
        for msg in [&b"hi"[..], b"", &big] {
            init.send(msg).await.unwrap();
            assert_eq!(resp.recv().await.unwrap(), msg);
            resp.send(msg).await.unwrap();
            assert_eq!(init.recv().await.unwrap(), msg);
        }
    }

    #[tokio::test]
    async fn back_to_back_frames_are_split_correctly() {
        let (mut init, mut resp) = connected_pair().await;
        for i in 0..3u8 {
            init.send(&[i; 10]).await.unwrap();
        }
        for i in 0..3u8 {
            assert_eq!(resp.recv().await.unwrap(), vec![i; 10]);
        }
    }

    #[tokio::test]
    async fn forged_frame_is_rejected() {
        let (mut init, mut resp) = connected_pair().await;
        send_frame(&mut init.stream, &[0u8; 32]).await.unwrap();
        assert!(resp.recv().await.is_err());
    }

    #[tokio::test]
    async fn oversized_frames_are_rejected() {
        let (mut a, mut b) = tokio::io::duplex(64);
        a.write_all(&65_536u32.to_be_bytes()).await.unwrap();
        assert!(recv_frame(&mut b).await.is_err());

        let (mut init, mut resp) = connected_pair().await;
        init.stream.write_all(&65_536u32.to_be_bytes()).await.unwrap();
        assert!(resp.recv().await.is_err());
    }

    #[tokio::test]
    async fn auth_passes_with_matching_password() {
        let (mut init, mut resp) = connected_pair().await;
        let (i, r) = tokio::join!(
            init.auth_initiator(Some("pw")),
            resp.auth_responder(Some("pw"))
        );
        i.unwrap();
        r.unwrap();

        init.send(b"after auth").await.unwrap();
        assert_eq!(resp.recv().await.unwrap(), b"after auth");
    }

    #[tokio::test]
    async fn auth_fails_on_both_sides_with_wrong_password() {
        let (mut init, mut resp) = connected_pair().await;
        let (i, r) = tokio::join!(
            init.auth_initiator(Some("guess")),
            resp.auth_responder(Some("pw"))
        );
        assert!(i.is_err());
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn auth_is_skipped_when_responder_has_no_password() {
        let (mut init, mut resp) = connected_pair().await;
        let (i, r) = tokio::join!(init.auth_initiator(Some("pw")), resp.auth_responder(None));
        i.unwrap();
        r.unwrap();
    }

    #[tokio::test]
    async fn proof_from_another_session_is_rejected() {
        let (old_init, _old_resp) = connected_pair().await;
        let old_key = derive_auth_key("pw", &old_init.handshake_hash).unwrap();
        let stale = auth_mac(&old_key, INITIATOR_LABEL).finalize().into_bytes();

        let (mut init, mut resp) = connected_pair().await;
        let replay = async {
            assert_eq!(init.recv().await.unwrap(), [AUTH_REQUIRED]);
            init.send(&stale).await.unwrap();
            init.recv().await.unwrap()
        };
        let (reply, r) = tokio::join!(replay, resp.auth_responder(Some("pw")));
        assert!(r.is_err());
        assert_eq!(reply, [AUTH_REJECTED]);
    }

    #[tokio::test]
    async fn pre_v2_responder_gives_a_clear_error() {
        let (mut init, mut resp) = connected_pair().await;
        // 1.x responders sent the auth flag as a raw, unencrypted frame.
        send_frame(&mut resp.stream, &[0x01]).await.unwrap();
        let err = init.auth_initiator(Some("pw")).await.unwrap_err();
        assert!(err.to_string().contains(INCOMPATIBLE), "{}", err);
    }

    // Pins the proof derivation. If this fails after a dependency upgrade,
    // password auth breaks between versions.
    #[test]
    fn auth_proof_is_stable() {
        let key = derive_auth_key("hunter2", &[0x11; 32]).unwrap();
        let proof = auth_mac(&key, INITIATOR_LABEL).finalize().into_bytes();
        assert_eq!(
            hex::encode(proof),
            "1581a1760ecdb1ec3b741588589e337c141d4f0977cc7f3d8c43f4d1c6239eb8"
        );
    }
}
