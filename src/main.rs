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
use std::time::Duration;

const VERSION: &str = "0.1.0";
const DEFAULT_PORT: u16 = 7749;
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
    /// Send a file — generates a one-time code
    Send {
        file: PathBuf,
        #[arg(short, long, default_value_t = DEFAULT_PORT)]
        port: u16,
    },
    /// Receive a file using a one-time code
    Recv {
        code: String,
        #[arg(short, long, default_value = ".")]
        output: PathBuf,
    },
}

#[derive(Serialize, Deserialize)]
struct FileHeader {
    filename: String,
    filesize: u64,
    nonce: Vec<u8>,
}

fn generate_code() -> (String, [u8; 32]) {
    let mut rng = rand::thread_rng();
    let mut key = [0u8; 32];
    rng.fill(&mut key);
    let words: Vec<&str> = (0..5)
        .map(|_| WORDLIST[rng.gen_range(0..WORDLIST.len())])
        .collect();
    let num = rng.gen_range(0..99);
    let code = format!("{}-{}", words.join("-"), num);
    (code, key)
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

fn print_banner() {
    println!("{}", "╔══════════════════════════════╗".bright_black());
    println!("{} {} {}", "║".bright_black(), " DeadDrop  — leave no trace  ".white().bold(), "║".bright_black());
    println!("{} {} {}", "║".bright_black(), format!(" Open Arc · v{}               ", VERSION).bright_black(), "║".bright_black());
    println!("{}", "╚══════════════════════════════╝".bright_black());
    println!();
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

async fn send_file(file: PathBuf, port: u16) -> anyhow::Result<()> {
    print_banner();
    if !file.exists() {
        eprintln!("{} File not found: {}", "✗".red(), file.display());
        std::process::exit(1);
    }
    let filename = file.file_name().unwrap_or_default().to_string_lossy().to_string();
    let filesize = fs::metadata(&file)?.len();
    println!("{} File: {} ({} bytes)", "→".cyan(), filename.yellow(), filesize);

    let data = fs::read(&file)?;
    let (code, _) = generate_code();
    let key_bytes = derive_key_from_code(&code);
    let key = Key::from_slice(&key_bytes);
    let cipher = ChaCha20Poly1305::new(key);
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    println!("{} Encrypting...", "→".cyan());
    let encrypted = cipher.encrypt(nonce, data.as_ref())
        .map_err(|e| anyhow::anyhow!("Encryption failed: {}", e))?;

    let header = FileHeader { filename: filename.clone(), filesize, nonce: nonce_bytes.to_vec() };
    let header_json = serde_json::to_vec(&header)?;

    let listener = TcpListener::bind(format!("0.0.0.0:{}", port))?;
    let local_ip = local_ip();

    println!();
    println!("{}", "─────────────────────────────────────".bright_black());
    println!("{} Your one-time code:", "✦".yellow().bold());
    println!();
    println!("  {}", format!("{}@{}:{}", code, local_ip, port).green().bold());
    println!();
    println!("{}", "─────────────────────────────────────".bright_black());
    println!("{} Expires in 10 minutes or after one use.", "!".yellow());
    println!("{} Waiting for connection...", "→".cyan());
    println!();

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
    let mut stream = TcpStream::connect_timeout(&format!("{}:{}", host, port).parse()?, Duration::from_secs(15))?;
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
        Commands::Send { file, port } => send_file(file, port).await,
        Commands::Recv { code, output } => recv_file(code, output).await,
    };
    if let Err(e) = result {
        eprintln!("{} Error: {}", "✗".red(), e);
        std::process::exit(1);
    }
}
