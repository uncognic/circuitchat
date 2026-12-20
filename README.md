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
- bridge support - configure tor bridges for use in censored networks, with `--bridge` or on the start screen. obfs4, webtunnel and snowflake bridges need [lyrebird](https://gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/lyrebird): circuitchat uses the one next to it, on your PATH, or in Tor Browser (installed on the desktop on windows, in `~/tor-browser` on linux, or in `/Applications` on macos)
- secure wipe - end the session, zero sensitive data in memory and delete all local state with a single command or shortcut
- session fingerprint - verify that the connection has not been intercepted by comparing a shared fingerprint
- session timeout - automatically end the session with a secure wipe after a certain period of time
- convenience features - typing indicators, delivery receipts, away status, message search, peer mentioning, and more


## Quick start
run `circuitchat` without arguments for the start screen: pick a profile or a temporary session, then listen or connect. a profile remembers the address it last connected to.

or use the command line:
```
circuitchat listen                  # prints your onion address: give it to your peer
circuitchat initiate <onion_addr>   # connect to a peer's address
```
both sides are asked for a session password and must enter the same one, or both run with `--no-auth`.

these are temporary sessions: a new address every time, and nothing is saved. for someone you talk to regularly, use a profile: it keeps its own address, encrypted history, settings and bridges.
```
circuitchat listen --profile alice  # same address every time, for alice
circuitchat --profiles              # list your profiles
```

```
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
```

## Files
- temporary sessions keep nothing: tor state lives in a temporary directory that is removed on exit
- profiles live in `~/.local/share/circuitchat/profiles` (windows: `%LOCALAPPDATA%\circuitchat\data\profiles`, macos: `~/Library/Application Support/circuitchat/profiles`), each in its own folder
- tor's directory cache (the public list of relays, so profiles start fast; temporary sessions use it too with `--keep-tor-cache` or the start screen's option) is in `~/.cache/circuitchat` (windows: `%LOCALAPPDATA%\circuitchat\cache`, macos: `~/Library/Caches/circuitchat`). tor's cache also records the bridges it uses, so a session with bridges keeps its own: inside its profile, or temporary
- received files and chat exports go to a `circuitchat` folder inside your downloads folder
- `/panic` or ctrl+w wipes all of the above, every profile included, and exits
- `--reset --profile <name>` deletes one profile; `--reset` deletes all profiles and tor's cache
