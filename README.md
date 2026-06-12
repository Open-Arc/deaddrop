# DeadDrop

> Peer-to-peer file transfer that leaves no trace.

**DeadDrop** sends files directly between two machines — no server, no account, no logs. Files are encrypted end-to-end with ChaCha20-Poly1305. After transfer, nothing remains.

## How it works

```
sender:   deaddrop send secret.zip
          → wolf-ghost-echo-delta-cipher-42@192.168.1.5:7749

receiver: deaddrop recv wolf-ghost-echo-delta-cipher-42@192.168.1.5:7749
          → secret.zip saved. No traces.
```

1. Sender runs `deaddrop send <file>` — gets a one-time code
2. Receiver runs `deaddrop recv <code>` — file transfers directly
3. Code expires after one use
4. No relay server. No logs. No history.

## Install

### From source (requires Rust)
```bash
git clone https://github.com/open-arc/deaddrop
cd deaddrop
cargo build --release
sudo cp target/release/deaddrop /usr/local/bin/
```

## Usage

```
deaddrop send <FILE> [--port <PORT>]
deaddrop recv <CODE> [--output <DIR>]
```

**Send a file:**
```bash
deaddrop send document.pdf
```

**Receive a file:**
```bash
deaddrop recv wolf-ghost-echo-delta-cipher-42@192.168.1.5:7749
```

**Custom port:**
```bash
deaddrop send video.mp4 --port 9000
```

## Security

- **Encryption:** ChaCha20-Poly1305 (256-bit key)
- **Key derivation:** SHA-256 from one-time code
- **Transport:** Direct TCP — no relay, no middleman
- **No persistence:** Zero disk writes of transfer data

## License

MIT — Open Arc · 2026
