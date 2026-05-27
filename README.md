# circuitchat

p2p encrypted messaging over tor in rust. creates ephemeral onion services for chat using the [Noise Protocol Framework](https://noiseprotocol.org/).

- main site: https://circuitchat.1707070.xyz
- onion: http://si52lslgxgqnzom5bsbyr7axyj6r3ykelskahuuf36dxrzrbsppio5qd.onion/

<video src="https://github.com/user-attachments/assets/42a4bd25-fde1-499a-b008-045f01308843" autoplay loop muted playback-inline></video>

## Features
- tor - uses [Arti](https://gitlab.torproject.org/tpo/core/arti)
- e2ee - every session uses `Noise_NN_25519_ChaChaPoly_BLAKE2s`
- scripting/automation - create custom bots for circuitchat with a simple event-driven scripting language (see [docs/ccscript.md](docs/CCSCRIPT.md))
- forward secrecy - ephemeral Noise keys mean past sessions cannot be decrypted even if local data is later compromised
- mutual auth - optional shared password for session authentication (hmac-sha256 over an argon2-derived key)
- file transfer - send and receive files
- encrypted history - optionally persist messages in a local SQLite database encrypted per-message with XChaCha20-Poly1305
- bridge support - configure tor bridges for use in censored networks
- secure wipe - end the session, zero sensitive data in memory and delete all local state with a single command or shortcut
- session fingerprint - verify that the connection has not been intercepted by comparing a shared fingerprint
- session timeout - automatically end the session with a secure wipe after a certain period of time
- convenience features - typing indicators, delivery receipts, away status, message search, peer mentioning, and more


## Quick start
```
usage: {} (initiate <onion_addr> | listen | bot <script.ccscript>) [--reset, --version]
```
