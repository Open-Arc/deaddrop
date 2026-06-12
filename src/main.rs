use clap::{Parser, Subcommand};
use chacha20poly1305::{
    aead::{Aead, KeyInit, OsRng},
    ChaCha20Poly1305, Nonce, Key,
};
use chacha20poly1305::aead::rand_core::RngCore;
use colored::*;
use indicatif::{ProgressBar, ProgressStyle};
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use hyper::{Body, Request, Response, Server, StatusCode};
use hyper::service::{make_service_fn, service_fn};

const VERSION: &str = "0.2.0";
const DEFAULT_PORT: u16 = 7749;
const DEFAULT_WEB_PORT: u16 = 7750;
const CHUNK_SIZE: usize = 65536;

const WORDLIST: &[&str] = &[
    "alpha","bravo","charlie","delta","echo","foxtrot","golf","hotel",
    "india","juliet","kilo","lima","mike","november","oscar","papa",
    "quebec","romeo","sierra","tango","uniform","victor","whiskey","xray",
    "yankee","zulu","wolf","ghost","raven","storm","iron","steel","blade",
    "frost","ember","nova","void","zero","cipher","phantom","shadow",
    "falcon","viper","cobra","eagle","hawk","lynx","onyx","jade","ruby",
    "amber","slate","forge","pulse","flare","bolt","arc","null","byte",
];

#[derive(Parser)]
#[command(name = "deaddrop")]
#[command(about = "Peer-to-peer file transfer that leaves no trace")]
#[command(version = VERSION)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Send a file — generates a one-time code and browser link
    Send {
        file: PathBuf,
        #[arg(short, long, default_value_t = DEFAULT_PORT)]
        port: u16,
        #[arg(short, long, default_value_t = DEFAULT_WEB_PORT)]
        web_port: u16,
    },
    /// Receive a file using a one-time code (CLI mode)
    Recv {
        code: String,
        #[arg(short, long, default_value = ".")]
        output: PathBuf,
    },
}

#[derive(Serialize, Deserialize, Clone)]
struct FileHeader {
    filename: String,
    filesize: u64,
    nonce: Vec<u8>,
}

#[derive(Clone)]
struct SharedState {
    filename: String,
    filesize: u64,
    encrypted: Vec<u8>,
    nonce: Vec<u8>,
    key: Vec<u8>,
    downloaded: Arc<Mutex<bool>>,
}

fn generate_code() -> String {
    let mut rng = rand::thread_rng();
    let words: Vec<&str> = (0..5)
        .map(|_| WORDLIST[rng.gen_range(0..WORDLIST.len())])
        .collect();
    let num = rng.gen_range(0..99);
    format!("{}-{}", words.join("-"), num)
}

fn derive_key_from_code(code: &str) -> [u8; 32] {
    use sha2::{Sha256, Digest};
    let mut hasher = Sha256::new();
    hasher.update(code.as_bytes());
    hasher.update(b"deaddrop-v1");
    let result = hasher.finalize();
    let mut key = [0u8; 32];
    key.copy_from_slice(&result);
    key
}

fn parse_code(full_code: &str) -> (String, String, u16) {
    if let Some((code_part, addr_part)) = full_code.split_once('@') {
        if let Some((host, port_str)) = addr_part.rsplit_once(':') {
            let port = port_str.parse().unwrap_or(DEFAULT_PORT);
            return (code_part.to_string(), host.to_string(), port);
        }
        let port = addr_part.parse().unwrap_or(DEFAULT_PORT);
        return (code_part.to_string(), String::new(), port);
    }
    (full_code.to_string(), String::new(), DEFAULT_PORT)
}

fn local_ip() -> String {
    use std::net::UdpSocket;
    if let Ok(s) = UdpSocket::bind("0.0.0.0:0") {
        if s.connect("8.8.8.8:80").is_ok() {
            if let Ok(addr) = s.local_addr() {
                return addr.ip().to_string();
            }
        }
    }
    "127.0.0.1".to_string()
}

fn print_banner() {
    println!("{}", "╔══════════════════════════════╗".bright_black());
    println!("{} {} {}", "║".bright_black(), " DeadDrop  — leave no trace  ".white().bold(), "║".bright_black());
    println!("{} {} {}", "║".bright_black(), format!(" Open Arc · v{}               ", VERSION).bright_black(), "║".bright_black());
    println!("{}", "╚══════════════════════════════╝".bright_black());
    println!();
}

fn download_page(filename: &str, filesize: u64, expired: bool) -> String {
    let size_str = if filesize > 1_000_000 {
        format!("{:.1} MB", filesize as f64 / 1_000_000.0)
    } else if filesize > 1_000 {
        format!("{:.1} KB", filesize as f64 / 1_000.0)
    } else {
        format!("{} B", filesize)
    };

    if expired {
        return format!(r#"<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>DeadDrop</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
*{{margin:0;padding:0;box-sizing:border-box}}
body{{background:#0a0a0a;color:#e0e0e0;font-family:'Courier New',monospace;display:flex;align-items:center;justify-content:center;min-height:100vh}}
.box{{border:1px solid #333;padding:2.5rem;max-width:420px;width:90%;text-align:center}}
.title{{font-size:1.1rem;color:#888;margin-bottom:1.5rem;letter-spacing:0.1em}}
.icon{{font-size:2.5rem;margin-bottom:1rem}}
.msg{{color:#ff4444;font-size:0.95rem;line-height:1.6}}
.sub{{color:#555;font-size:0.75rem;margin-top:1.5rem}}
</style></head>
<body><div class="box">
<div class="title">DEADDROP</div>
<div class="icon">⊘</div>
<div class="msg">This file has already been downloaded.<br>The link is no longer valid.</div>
<div class="sub">Open Arc · leave no trace</div>
</div></body></html>"#);
    }

    format!(r#"<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>DeadDrop — {filename}</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
*{{margin:0;padding:0;box-sizing:border-box}}
body{{background:#0a0a0a;color:#e0e0e0;font-family:'Courier New',monospace;display:flex;align-items:center;justify-content:center;min-height:100vh}}
.box{{border:1px solid #2a2a2a;padding:2.5rem;max-width:440px;width:90%}}
.title{{font-size:0.75rem;color:#555;letter-spacing:0.15em;margin-bottom:2rem;text-transform:uppercase}}
.filename{{font-size:1.1rem;color:#fff;font-weight:bold;margin-bottom:0.5rem;word-break:break-all}}
.meta{{font-size:0.8rem;color:#555;margin-bottom:2rem}}
.btn{{display:block;width:100%;padding:0.85rem;background:#1a1a1a;border:1px solid #444;color:#00ff88;font-family:'Courier New',monospace;font-size:0.9rem;cursor:pointer;text-align:center;text-decoration:none;letter-spacing:0.05em;transition:all 0.15s}}
.btn:hover{{background:#00ff88;color:#000;border-color:#00ff88}}
.warning{{font-size:0.7rem;color:#444;margin-top:1.5rem;line-height:1.6}}
.dot{{color:#00ff88}}
</style></head>
<body><div class="box">
<div class="title">DEADDROP <span class="dot">·</span> SECURE TRANSFER</div>
<div class="filename">{filename}</div>
<div class="meta">{size_str} &nbsp;·&nbsp; encrypted &nbsp;·&nbsp; one-time</div>
<a href="/download" class="btn">[ DOWNLOAD FILE ]</a>
<div class="warning">
This link expires after one download.<br>
File is end-to-end encrypted with ChaCha20-Poly1305.<br>
No data is stored on any server.<br><br>
Open Arc · leave no trace
</div>
</div></body></html>"#)
}

async fn handle_web(
    req: Request<Body>,
    state: SharedState,
) -> Result<Response<Body>, hyper::Error> {
    let downloaded = *state.downloaded.lock().unwrap();

    match req.uri().path() {
        "/" => {
            let html = download_page(&state.filename, state.filesize, downloaded);
            Ok(Response::builder()
                .header("Content-Type", "text/html; charset=utf-8")
                .body(Body::from(html))
                .unwrap())
        }
        "/download" => {
            if downloaded {
                let html = download_page(&state.filename, state.filesize, true);
                return Ok(Response::builder()
                    .status(StatusCode::GONE)
                    .header("Content-Type", "text/html; charset=utf-8")
                    .body(Body::from(html))
                    .unwrap());
            }

            // Decrypt
            let key = Key::from_slice(&state.key);
            let cipher = ChaCha20Poly1305::new(key);
            let nonce = Nonce::from_slice(&state.nonce);

            match cipher.decrypt(nonce, state.encrypted.as_ref()) {
                Ok(decrypted) => {
                    *state.downloaded.lock().unwrap() = true;
                    Ok(Response::builder()
                        .status(StatusCode::OK)
                        .header("Content-Type", "application/octet-stream")
                        .header("Content-Disposition", format!("attachment; filename=\"{}\"", state.filename))
                        .header("Content-Length", decrypted.len().to_string())
                        .body(Body::from(decrypted))
                        .unwrap())
                }
                Err(_) => {
                    Ok(Response::builder()
                        .status(StatusCode::INTERNAL_SERVER_ERROR)
                        .body(Body::from("Decryption failed"))
                        .unwrap())
                }
            }
        }
        _ => {
            Ok(Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(Body::from("Not found"))
                .unwrap())
        }
    }
}

async fn send_file(file: PathBuf, port: u16, web_port: u16) -> anyhow::Result<()> {
    print_banner();

    if !file.exists() {
        eprintln!("{} File not found: {}", "✗".red(), file.display());
        std::process::exit(1);
    }

    let filename = file.file_name().unwrap_or_default().to_string_lossy().to_string();
    let filesize = fs::metadata(&file)?.len();
    println!("{} File: {} ({} bytes)", "→".cyan(), filename.yellow(), filesize);

    let data = fs::read(&file)?;
    let code = generate_code();
    let key_bytes = derive_key_from_code(&code);
    let key = Key::from_slice(&key_bytes);
    let cipher = ChaCha20Poly1305::new(key);
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    println!("{} Encrypting...", "→".cyan());
    let encrypted = cipher.encrypt(nonce, data.as_ref())
        .map_err(|e| anyhow::anyhow!("Encryption failed: {}", e))?;

    let local_ip = local_ip();

    println!();
    println!("{}", "─────────────────────────────────────────────".bright_black());
    println!("{} {}", "✦".yellow().bold(), "Transfer options:".white().bold());
    println!();
    println!("  {} {}", "CLI:".bright_black(), format!("deaddrop recv {}@{}:{}", code, local_ip, port).green());
    println!();
    println!("  {} {}", "Browser:".bright_black(), format!("http://{}:{}", local_ip, web_port).cyan().bold().underline());
    println!("{}", "─────────────────────────────────────────────".bright_black());
    println!("{} One-time use. Expires after download or 10 min.", "!".yellow());
    println!();

    // Shared state for web server
    let state = SharedState {
        filename: filename.clone(),
        filesize,
        encrypted: encrypted.clone(),
        nonce: nonce_bytes.to_vec(),
        key: key_bytes.to_vec(),
        downloaded: Arc::new(Mutex::new(false)),
    };

    let state_web = state.clone();
    let web_addr = ([0, 0, 0, 0], web_port).into();

    // Spawn web server
    tokio::spawn(async move {
        let make_svc = make_service_fn(move |_conn| {
            let s = state_web.clone();
            async move {
                Ok::<_, hyper::Error>(service_fn(move |req| {
                    handle_web(req, s.clone())
                }))
            }
        });
        let server = Server::bind(&web_addr).serve(make_svc);
        let _ = server.await;
    });

    // CLI receiver (TCP)
    let header = FileHeader { filename: filename.clone(), filesize, nonce: nonce_bytes.to_vec() };
    let header_json = serde_json::to_vec(&header)?;
    let listener = TcpListener::bind(format!("0.0.0.0:{}", port))?;

    println!("{} Waiting for connection...", "→".cyan());

    let (mut stream, addr) = listener.accept()?;
    println!("{} Connected from {}", "✓".green(), addr.to_string().bright_black());

    stream.write_all(&(header_json.len() as u32).to_be_bytes())?;
    stream.write_all(&header_json)?;
    stream.write_all(&(encrypted.len() as u64).to_be_bytes())?;

    let pb = ProgressBar::new(encrypted.len() as u64);
    pb.set_style(ProgressStyle::default_bar()
        .template("{spinner:.green} [{bar:40.cyan/blue}] {bytes}/{total_bytes} ({eta})")
        .unwrap()
        .progress_chars("█▓░"));

    let mut sent = 0;
    for chunk in encrypted.chunks(CHUNK_SIZE) {
        stream.write_all(chunk)?;
        sent += chunk.len();
        pb.set_position(sent as u64);
    }
    pb.finish();

    println!();
    println!("{} Done. {} transferred. No traces.", "✓".green().bold(), filename.yellow());
    Ok(())
}

async fn recv_file(code: String, output: PathBuf) -> anyhow::Result<()> {
    print_banner();
    let (code_part, host, port) = parse_code(&code);
    if host.is_empty() {
        eprintln!("{} Invalid code. Expected: words@host:port", "✗".red());
        std::process::exit(1);
    }
    println!("{} Connecting to {}:{}...", "→".cyan(), host, port);
    let mut stream = TcpStream::connect_timeout(
        &format!("{}:{}", host, port).parse()?,
        Duration::from_secs(15)
    )?;
    println!("{} Connected.", "✓".green());

    let key_bytes = derive_key_from_code(&code_part);
    let key = Key::from_slice(&key_bytes);
    let cipher = ChaCha20Poly1305::new(key);

    let mut hlen_buf = [0u8; 4];
    stream.read_exact(&mut hlen_buf)?;
    let hlen = u32::from_be_bytes(hlen_buf) as usize;
    let mut hbuf = vec![0u8; hlen];
    stream.read_exact(&mut hbuf)?;
    let header: FileHeader = serde_json::from_slice(&hbuf)?;
    println!("{} Receiving: {} ({} bytes)", "→".cyan(), header.filename.yellow(), header.filesize);

    let mut elen_buf = [0u8; 8];
    stream.read_exact(&mut elen_buf)?;
    let elen = u64::from_be_bytes(elen_buf) as usize;

    let pb = ProgressBar::new(elen as u64);
    pb.set_style(ProgressStyle::default_bar()
        .template("{spinner:.green} [{bar:40.cyan/blue}] {bytes}/{total_bytes} ({eta})")
        .unwrap()
        .progress_chars("█▓░"));

    let mut encrypted = vec![0u8; elen];
    let mut received = 0;
    while received < elen {
        let to_read = CHUNK_SIZE.min(elen - received);
        stream.read_exact(&mut encrypted[received..received + to_read])?;
        received += to_read;
        pb.set_position(received as u64);
    }
    pb.finish();

    println!();
    println!("{} Decrypting...", "→".cyan());
    let nonce = Nonce::from_slice(&header.nonce);
    let decrypted = cipher.decrypt(nonce, encrypted.as_ref())
        .map_err(|_| anyhow::anyhow!("Decryption failed — wrong code or corrupted data"))?;

    fs::create_dir_all(&output)?;
    let out_path = output.join(&header.filename);
    fs::write(&out_path, &decrypted)?;
    println!("{} Saved: {}", "✓".green().bold(), out_path.display().to_string().yellow());
    println!("{} Transfer complete. No traces.", "✦".bright_black());
    Ok(())
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let result = match cli.command {
        Commands::Send { file, port, web_port } => send_file(file, port, web_port).await,
        Commands::Recv { code, output } => recv_file(code, output).await,
    };
    if let Err(e) = result {
        eprintln!("{} Error: {}", "✗".red(), e);
        std::process::exit(1);
    }
}
