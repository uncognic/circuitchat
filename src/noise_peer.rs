use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use spake2::{Ed25519Group, Identity, Password, Spake2};
use std::error::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

const AUTH_NONE: u8 = 0x00;
const AUTH_REQUIRED: u8 = 0x01;
const AUTH_REJECTED: u8 = 0xFF;
const INITIATOR_ID: &[u8] = b"circuitchat/2 initiator ";
const RESPONDER_ID: &[u8] = b"circuitchat/2 responder ";
const INITIATOR_LABEL: &[u8] = b"circuitchat-auth-v2-confirm-initiator";
const RESPONDER_LABEL: &[u8] = b"circuitchat-auth-v2-confirm-responder";

// Sent as the payload of each side's Noise handshake message. 1.x sent empty
// payloads, so peers older than 2.0 are refused before any session starts.
const PROTOCOL_MAJOR: u8 = 2;
const MIN_PEER_MAJOR: u8 = 2;
const HELLO_PREFIX: &[u8] = b"circuitchat/";
const OUTDATED_PEER: &str = "the peer is running circuitchat older than 2.0, which is no longer supported for security reasons";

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
        let len = initiator.write_message(&hello(), &mut out_msg)?;
        send_frame(&mut stream, &out_msg[..len]).await?;

        let in_msg = recv_frame(&mut stream).await?;
        let mut tmp = vec![0u8; 65535];
        let n = initiator.read_message(&in_msg, &mut tmp)?;
        check_peer_hello(&tmp[..n])?;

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
        let n = responder.read_message(&in_msg, &mut tmp)?;
        check_peer_hello(&tmp[..n])?;

        let mut out_msg = vec![0u8; 65535];
        let len = responder.write_message(&hello(), &mut out_msg)?;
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

    // Password auth is a SPAKE2 exchange inside the Noise transport. Each
    // connection gives an attacker at most one password guess: nothing sent
    // can be checked against guesses offline. Both identities include this
    // session's handshake hash, so the exchange cannot be relayed into another
    // session. Each side then proves it derived the same key, initiator first.
    pub async fn auth_responder(&mut self, password: Option<&str>) -> Result<(), Box<dyn Error>> {
        let Some(pw) = password else {
            self.send(&[AUTH_NONE]).await?;
            return Ok(());
        };
        self.send(&[AUTH_REQUIRED]).await?;

        let (id_a, id_b) = auth_identities(&self.handshake_hash);
        let (spake, our_msg) =
            Spake2::<Ed25519Group>::start_b(&Password::new(pw.as_bytes()), &id_a, &id_b);
        let their_msg = self.recv().await?;
        self.send(&our_msg).await?;

        let key = match spake.finish(&their_msg) {
            Ok(k) => Zeroizing::new(k),
            Err(_) => {
                self.send(&[AUTH_REJECTED]).await?;
                return Err("peer sent an invalid auth message".into());
            }
        };

        let their_confirm = self.recv().await?;
        if auth_mac(&key, INITIATOR_LABEL)
            .verify_slice(&their_confirm)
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
        let flag = self.recv().await?;
        match flag.as_slice() {
            // A peer that skips auth while we expect it could be anyone,
            // including a man in the middle, so refuse instead of continuing.
            [AUTH_NONE] if password.is_some() => Err(
                "the peer did not ask for a password, but you have auth enabled; refusing to connect"
                    .into(),
            ),
            [AUTH_NONE] => Ok(()),
            [AUTH_REQUIRED] => {
                let pw = Zeroizing::new(match password {
                    Some(p) => p.to_string(),
                    None => rpassword::prompt_password("peer requires a password: ")?,
                });
                let (id_a, id_b) = auth_identities(&self.handshake_hash);
                let (spake, our_msg) =
                    Spake2::<Ed25519Group>::start_a(&Password::new(pw.as_bytes()), &id_a, &id_b);
                self.send(&our_msg).await?;

                let their_msg = self.recv().await?;
                let key = Zeroizing::new(
                    spake
                        .finish(&their_msg)
                        .map_err(|_| "peer sent an invalid auth message")?,
                );
                self.send(&auth_mac(&key, INITIATOR_LABEL).finalize().into_bytes())
                    .await?;

                let their_confirm = self.recv().await?;
                if their_confirm == [AUTH_REJECTED] {
                    return Err("authentication rejected by peer (wrong password?)".into());
                }
                auth_mac(&key, RESPONDER_LABEL)
                    .verify_slice(&their_confirm)
                    .map_err(|_| "peer failed authentication")?;
                Ok(())
            }
            _ => Err("unexpected auth message".into()),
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
fn hello() -> Vec<u8> {
    [HELLO_PREFIX, &[PROTOCOL_MAJOR]].concat()
}

fn check_peer_hello(payload: &[u8]) -> Result<(), Box<dyn Error>> {
    match payload.strip_prefix(HELLO_PREFIX) {
        Some([major, ..]) if *major >= MIN_PEER_MAJOR => Ok(()),
        _ => Err(OUTDATED_PEER.into()),
    }
}

fn auth_identities(handshake_hash: &[u8]) -> (Identity, Identity) {
    (
        Identity::new(&[INITIATOR_ID, handshake_hash].concat()),
        Identity::new(&[RESPONDER_ID, handshake_hash].concat()),
    )
}

fn auth_mac(key: &[u8], label: &[u8]) -> Hmac<Sha256> {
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
    async fn auth_is_skipped_when_neither_side_has_a_password() {
        let (mut init, mut resp) = connected_pair().await;
        let (i, r) = tokio::join!(init.auth_initiator(None), resp.auth_responder(None));
        i.unwrap();
        r.unwrap();
    }

    #[tokio::test]
    async fn initiator_with_password_refuses_peer_that_skips_auth() {
        let (mut init, mut resp) = connected_pair().await;
        let (i, r) = tokio::join!(init.auth_initiator(Some("pw")), resp.auth_responder(None));
        assert!(i.is_err());
        r.unwrap();
    }

    // Plays the 1.x side of the handshake: empty payloads.
    fn v1_handshake_state(initiator: bool) -> snow::HandshakeState {
        let builder = snow::Builder::new(crate::PATTERN.parse().unwrap());
        if initiator {
            builder.build_initiator().unwrap()
        } else {
            builder.build_responder().unwrap()
        }
    }

    #[tokio::test]
    async fn v1_initiator_is_refused() {
        let (mut a, b) = tokio::io::duplex(1 << 16);
        let mut v1 = v1_handshake_state(true);
        let mut buf = vec![0u8; 1024];
        let len = v1.write_message(&[], &mut buf).unwrap();
        send_frame(&mut a, &buf[..len]).await.unwrap();

        let err = NoisePeer::accept(b, crate::PATTERN).await.err().unwrap();
        assert_eq!(err.to_string(), OUTDATED_PEER);
    }

    #[tokio::test]
    async fn v1_responder_is_refused() {
        let (a, mut b) = tokio::io::duplex(1 << 16);
        let v1_side = async {
            let mut v1 = v1_handshake_state(false);
            let mut buf = vec![0u8; 1024];
            let msg = recv_frame(&mut b).await.unwrap();
            v1.read_message(&msg, &mut buf).unwrap();
            let len = v1.write_message(&[], &mut buf).unwrap();
            send_frame(&mut b, &buf[..len]).await.unwrap();
        };
        let (_, init) = tokio::join!(v1_side, NoisePeer::connect(a, crate::PATTERN));
        assert_eq!(init.err().unwrap().to_string(), OUTDATED_PEER);
    }

    // Plays an attacker who completed SPAKE2 with the responder in one
    // session and replays the messages into a second session.
    #[tokio::test]
    async fn auth_messages_from_another_session_are_rejected() {
        let (mut old_init, mut old_resp) = connected_pair().await;
        let (recorded, _) = tokio::join!(
            async {
                assert_eq!(old_init.recv().await.unwrap(), [AUTH_REQUIRED]);
                let (id_a, id_b) = auth_identities(&old_init.handshake_hash);
                let (spake, msg) =
                    Spake2::<Ed25519Group>::start_a(&Password::new(b"pw"), &id_a, &id_b);
                old_init.send(&msg).await.unwrap();
                let key = spake.finish(&old_init.recv().await.unwrap()).unwrap();
                let confirm = auth_mac(&key, INITIATOR_LABEL).finalize().into_bytes();
                old_init.send(&confirm).await.unwrap();
                (msg, confirm)
            },
            old_resp.auth_responder(Some("pw"))
        );
        let (old_msg, old_confirm) = recorded;

        let (mut init, mut resp) = connected_pair().await;
        let replay = async {
            assert_eq!(init.recv().await.unwrap(), [AUTH_REQUIRED]);
            init.send(&old_msg).await.unwrap();
            init.recv().await.unwrap();
            init.send(&old_confirm).await.unwrap();
            init.recv().await.unwrap()
        };
        let (reply, r) = tokio::join!(replay, resp.auth_responder(Some("pw")));
        assert!(r.is_err());
        assert_eq!(reply, [AUTH_REJECTED]);
    }

    #[tokio::test]
    async fn auth_rejects_malformed_spake_message() {
        let (mut init, mut resp) = connected_pair().await;
        let attacker = async {
            assert_eq!(init.recv().await.unwrap(), [AUTH_REQUIRED]);
            init.send(&[0x41; 5]).await.unwrap();
            init.recv().await.unwrap();
            init.recv().await.unwrap()
        };
        let (reply, r) = tokio::join!(attacker, resp.auth_responder(Some("pw")));
        assert!(r.is_err());
        assert_eq!(reply, [AUTH_REJECTED]);
    }

    // Pins the whole exchange (SPAKE2, identities, confirmation MAC) for fixed
    // randomness. If this fails after a dependency upgrade, password auth
    // breaks between versions.
    #[test]
    fn auth_exchange_is_stable() {
        use rand_chacha::ChaCha20Rng;
        use rand_chacha::rand_core::SeedableRng;

        let (id_a, id_b) = auth_identities(&[0x11; 32]);
        let pw = Password::new(b"hunter2");
        let (a, msg_a) = Spake2::<Ed25519Group>::start_a_with_rng(
            &pw,
            &id_a,
            &id_b,
            ChaCha20Rng::from_seed([1; 32]),
        );
        let (b, msg_b) = Spake2::<Ed25519Group>::start_b_with_rng(
            &pw,
            &id_a,
            &id_b,
            ChaCha20Rng::from_seed([2; 32]),
        );
        let key_a = a.finish(&msg_b).unwrap();
        assert_eq!(key_a, b.finish(&msg_a).unwrap());
        let confirm = auth_mac(&key_a, INITIATOR_LABEL).finalize().into_bytes();
        assert_eq!(
            hex::encode(confirm),
            "96dcd3b21e288d0493fff99b775ff8dbe6c468160792fe04a9e557a790077f81"
        );
    }
}
