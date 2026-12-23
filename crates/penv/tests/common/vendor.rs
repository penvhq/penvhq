//! A vendor in this process, and a directory whose commands reach it. A vendor
//! whose address is a setting is asked over loopback http; one with a fixed
//! address is asked over real TLS, through a proxy that answers for it.
#![allow(dead_code)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::Value;

pub const URL: &str = "postgres://FAKE_db_url_0001";
pub const KEY: &str = "sk_test_FAKE0000";
pub const CREDENTIAL: &str = "vendorFAKEcredential01";
/// What only penv.cloud may be shown.
pub const PENV_TOKEN: &str = "pck_FAKE_for_penv_cloud";
pub const PENV_OIDC: &str = "oidcFAKE_for_penv_cloud";

pub const KEYS: &str =
    "\n# @type=string\nDATABASE_URL=\n\n# @type=string(startsWith=sk_)\nAPI_KEY=\n";
pub const PRINT: [&str; 4] = ["run", "--", "sh", "-c"];

#[derive(Clone, Debug)]
pub struct Got {
    pub method: String,
    /// The path and query.
    pub target: String,
    /// The whole request but its body.
    pub head: String,
    pub body: String,
}

/// A status of 0 hangs up with no answer.
pub struct Answer(pub u16, pub String);

pub type Reply = dyn Fn(&Got) -> Answer + Send + Sync;

pub fn ok(body: Value) -> Answer {
    Answer(200, body.to_string())
}

pub struct Fake {
    pub port: u16,
    pub seen: Arc<Mutex<Vec<Got>>>,
    /// The authority a fixed-address vendor's certificate is under.
    pub ca: Option<PathBuf>,
}

impl Fake {
    /// Asked at `http://127.0.0.1:port`.
    pub fn loopback(reply: impl Fn(&Got) -> Answer + Send + Sync + 'static) -> Fake {
        Fake::start(None, Arc::new(reply))
    }

    /// Asked as `host`, which it holds a certificate for.
    pub fn named(host: &str, reply: impl Fn(&Got) -> Answer + Send + Sync + 'static) -> Fake {
        Fake::start(Some(host), Arc::new(reply))
    }

    pub fn start(host: Option<&str>, reply: Arc<Reply>) -> Fake {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (tls, ca) = match host {
            Some(host) => {
                let (config, pem) = certificate(host);
                let file = scratch().join("ca.pem");
                std::fs::write(&file, pem).unwrap();
                (Some((config, format!("CONNECT {host}:443 "))), Some(file))
            }
            None => (None, None),
        };
        let record = seen.clone();
        std::thread::spawn(move || {
            for tcp in listener.incoming().flatten() {
                let (tls, record, reply) = (tls.clone(), record.clone(), reply.clone());
                std::thread::spawn(move || match tls {
                    Some((config, wanted)) => {
                        let Some(tcp) = tunnel(tcp, &wanted) else {
                            return;
                        };
                        let conn = rustls::ServerConnection::new(config).unwrap();
                        let mut tls = rustls::StreamOwned::new(conn, tcp);
                        serve(&mut tls, &record, &*reply);
                        tls.conn.send_close_notify();
                        let _ = tls.flush();
                    }
                    None => serve(&mut { tcp }, &record, &*reply),
                });
            }
        });
        Fake { port, seen, ca }
    }

    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    pub fn requests(&self) -> Vec<Got> {
        self.seen.lock().unwrap().clone()
    }
}

pub fn certificate(host: &str) -> (Arc<rustls::ServerConfig>, String) {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let leaf_key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec![host.to_string()])
        .unwrap()
        .signed_by(&leaf_key, &Issuer::from_params(&ca_params, &ca_key))
        .unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone(), CertificateDer::from(ca.der().to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
        )
        .unwrap();
    (Arc::new(config), ca.pem())
}

/// Answers the CONNECT of a proxied request, if it is for the wanted host.
pub fn tunnel(mut tcp: TcpStream, wanted: &str) -> Option<TcpStream> {
    // Byte by byte, so none of the TLS that follows is read here.
    let mut head = String::new();
    while !head.ends_with("\r\n\r\n") {
        let mut byte = [0u8];
        tcp.read_exact(&mut byte).ok()?;
        head.push(byte[0] as char);
    }
    if !head.starts_with(wanted) {
        let _ = tcp.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
        return None;
    }
    tcp.write_all(b"HTTP/1.1 200 OK\r\n\r\n").ok()?;
    Some(tcp)
}

pub fn serve(stream: &mut (impl Read + Write), seen: &Mutex<Vec<Got>>, reply: &Reply) {
    let mut reader = BufReader::new(&mut *stream);
    let mut head = String::new();
    while !head.ends_with("\r\n\r\n") {
        if reader.read_line(&mut head).unwrap_or(0) == 0 {
            return;
        }
    }
    let length = head
        .lines()
        .find_map(|l| {
            Some(
                l.to_ascii_lowercase()
                    .strip_prefix("content-length:")?
                    .trim()
                    .parse()
                    .unwrap(),
            )
        })
        .unwrap_or(0);
    let mut body = vec![0u8; length];
    reader.read_exact(&mut body).unwrap();
    let mut first = head.split_whitespace();
    let got = Got {
        method: first.next().unwrap_or_default().to_string(),
        target: first.next().unwrap_or_default().to_string(),
        body: String::from_utf8_lossy(&body).into_owned(),
        head,
    };
    seen.lock().unwrap().push(got.clone());
    let Answer(status, body) = reply(&got);
    if status == 0 {
        return;
    }
    let more = match status {
        302 => "Location: http://127.0.0.1:1/elsewhere\r\n",
        _ => "",
    };
    let length = body.len();
    let _ = write!(
        stream,
        "HTTP/1.1 {status} X\r\n{more}Content-Length: {length}\r\nConnection: close\r\n\r\n{body}"
    );
    let _ = stream.flush();
}

pub static COUNTER: AtomicU32 = AtomicU32::new(0);

pub fn scratch() -> PathBuf {
    let count = COUNTER.fetch_add(1, Ordering::Relaxed);
    let name = format!("penv-vendor-{}-{count}", std::process::id());
    let dir = std::env::temp_dir().join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join(".penv")).unwrap();
    dir
}

/// A directory whose schema names `at`, and the variables its commands get.
pub struct Place {
    pub dir: PathBuf,
    pub env: Vec<(String, String)>,
}

impl Place {
    pub fn new(at: &str, env: &[(&str, &str)]) -> Place {
        let dir = scratch();
        std::fs::write(dir.join(".env.schema"), format!("# @penv={at}\n{KEYS}")).unwrap();
        let env = env.iter().map(|(k, v)| (k.to_string(), v.to_string()));
        Place {
            dir,
            env: env.collect(),
        }
    }

    /// Where every request goes through `fake`, under its authority.
    pub fn through(mut self, fake: &Fake) -> Place {
        let ca = fake.ca.as_ref().unwrap().display().to_string();
        self.env.push(("SSL_CERT_FILE".into(), ca));
        self.env.push(("HTTPS_PROXY".into(), fake.url()));
        self
    }

    pub fn with(self, file: &str, text: &str) -> Place {
        std::fs::write(self.dir.join(file), text).unwrap();
        self
    }

    pub fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_penv"));
        command
            .current_dir(&self.dir)
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            // All a machine might prove itself to penv.cloud with. A request to
            // penv.cloud itself would fail at this address.
            .env("PENV_TOKEN", PENV_TOKEN)
            .env("PENV_OIDC_TOKEN", PENV_OIDC)
            .env("PENV_URL", "http://127.0.0.1:1")
            .envs(self.env.iter().cloned())
            .args(args);
        command
    }

    pub fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().unwrap()
    }

    pub fn read(&self, file: &str) -> String {
        std::fs::read_to_string(self.dir.join(file)).unwrap_or_default()
    }
}

pub fn said(out: &Output) -> String {
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    format!("{}{}", text(&out.stdout), text(&out.stderr))
}

#[track_caller]
pub fn exits(out: &Output, code: i32, says: &[&str]) {
    let said = said(out);
    assert_eq!(out.status.code(), Some(code), "{said}");
    for words in says {
        assert!(said.contains(words), "{words:?} is not in {said}");
    }
}

/// Nothing that proves this machine to penv.cloud was in any request.
#[track_caller]
pub fn kept_from_vendor(fake: &Fake) {
    for got in fake.requests() {
        let whole = format!("{}{}", got.head, got.body);
        for secret in [PENV_TOKEN, PENV_OIDC, "x-penv", "X-Penv"] {
            assert!(!whole.contains(secret), "{secret} was sent");
        }
        assert!(
            whole.contains(&format!("user-agent: penv/{}", env!("CARGO_PKG_VERSION"))),
            "{}",
            got.head
        );
    }
}
