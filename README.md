# DeadDrop

> Peer-to-peer file transfer that leaves no trace.

**DeadDrop** sends files directly between two machines — no server, no account, no logs. Files are encrypted end-to-end with ChaCha20-Poly1305. After transfer, nothing remains.

## How it works

```
sender:   deaddrop send secret.zip

          ✦ Transfer options:

            CLI:     deaddrop recv wolf-ghost-echo-delta-cipher-42@192.168.1.5:7749
            Browser: http://192.168.1.5:7750

receiver: opens the browser link → clicks download → done.
          OR runs: deaddrop recv wolf-ghost-echo-delta-cipher-42@192.168.1.5:7749
```

1. Sender runs `deaddrop send <file>` — gets a CLI code + browser link
2. Receiver opens the link in any browser **or** uses the CLI code
3. File transfers directly, encrypted end-to-end
4. Link expires after one download. Nothing is stored anywhere.

## Install

```bash
git clone https://github.com/open-arc/deaddrop
cd deaddrop
cargo build --release
sudo cp target/release/deaddrop /usr/local/bin/
```

## Usage

```bash
# Send a file
deaddrop send document.pdf

# Receive via CLI
deaddrop recv wolf-ghost-echo-delta-cipher-42@192.168.1.5:7749

# Custom ports
deaddrop send video.mp4 --port 9000 --web-port 9001
```

## Security

- **Encryption:** ChaCha20-Poly1305 (256-bit key)
- **Key derivation:** SHA-256 from one-time code
- **Transport:** Direct TCP — no relay, no middleman
- **Web mode:** File decrypted in memory, served once, never written to disk
- **No persistence:** Zero logs, zero history, zero traces

## License

MIT — Open Arc · 2026
