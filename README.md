# circuitchat

p2p encrypted messaging over tor in rust. creates ephemeral onion services for chat using the [Noise Protocol Framework](https://noiseprotocol.org/).

<video src="https://github.com/user-attachments/assets/42a4bd25-fde1-499a-b008-045f01308843" autoplay loop muted playback-inline></video>

## Features
- tor - uses [Arti](https://gitlab.torproject.org/tpo/core/arti)
- e2ee - every session uses `Noise_NN_25519_ChaChaPoly_BLAKE2s`
- forward secrecy - ephemeral Noise keys mean past sessions cannot be decrypted even if local data is later compromised
- mutual auth - optional shared password, checked with SPAKE2 inside the encrypted session: each connection allows at most one guess, nothing can be cracked offline, and the exchange is bound to that session
- file transfer - send and receive files
- encrypted history - optionally persist messages in a local SQLite database encrypted per-message with XChaCha20-Poly1305
- bridge support - configure tor bridges for use in censored networks
- secure wipe - end the session, zero sensitive data in memory and delete all local state with a single command or shortcut
- session fingerprint - verify that the connection has not been intercepted by comparing a shared fingerprint
- session timeout - automatically end the session with a secure wipe after a certain period of time
- convenience features - typing indicators, delivery receipts, away status, message search, peer mentioning, and more


## Quick start
```
circuitchat listen                  # prints your onion address: give it to your peer
circuitchat initiate <onion_addr>   # connect to a peer's address
```
both sides are asked for a session password and must enter the same one, or both run with `--no-auth`.

```
usage: circuitchat (listen | initiate <onion_addr>) [options]
       circuitchat --reset | --version | --help

options:
  --persist          keep your onion address, encrypted history, settings and
                     bridges between runs
  --no-auth          don't use a session password
  --bridge <line>    connect to tor through a bridge (repeat for more bridges);
                     with --persist, replaces the saved bridges
  --no-bridges       don't use saved bridges, and forget them
  --timeout <mins>   end the session with a secure wipe after <mins> minutes
```

## Files
- by default nothing is kept: tor state lives in a temporary directory that is removed on exit
- `--persist` keeps your onion address, encrypted history, settings (alt+s) and bridges in `~/.local/share/circuitchat` (windows: `%LOCALAPPDATA%\circuitchat\data`, macos: `~/Library/Application Support/circuitchat`)
- received files and chat exports go to a `circuitchat` folder inside your downloads folder
- `/panic` or ctrl+w wipes all of the above and exits; `--reset` deletes saved history, settings and tor state
