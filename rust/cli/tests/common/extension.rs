use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::Ipv4Addr;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

pub(super) fn queue_proposal(
    mut command: Command,
    db: &Path,
    project: &Path,
    settings: &Path,
    arguments: Value,
) -> String {
    let mut child = command
        .args([
            "stdio",
            db.to_str().unwrap(),
            "--workspace",
            project.to_str().unwrap(),
            "--settings",
            settings.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn stdio for extension proposal");
    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);

    let init = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {"name": "ui-test", "version": "1.0"}
        }
    });
    writeln!(stdin, "{init}").unwrap();
    stdin.flush().unwrap();
    let mut line = String::new();
    let n = reader.read_line(&mut line).unwrap();
    assert!(n > 0, "stdio exited during initialize");

    let notif = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
    writeln!(stdin, "{notif}").unwrap();
    stdin.flush().unwrap();

    let call = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "desktop_mcp_manage",
            "arguments": arguments
        }
    });
    writeln!(stdin, "{call}").unwrap();
    stdin.flush().unwrap();
    line.clear();
    let n = reader.read_line(&mut line).unwrap();
    assert!(n > 0, "stdio exited during tools/call");
    let resp: Value = serde_json::from_str(line.trim()).expect("stdio tool call json");
    let text = resp["result"]["content"][0]["text"]
        .as_str()
        .expect("proposal receipt text");
    let receipt: Value = serde_json::from_str(text).expect("receipt json");
    let req_id = receipt["request_id"]
        .as_str()
        .expect("queued request_id")
        .to_owned();

    drop(stdin);
    let _ = child.wait();
    req_id
}

// A real loopback metadata server; the UI and Rust OAuth flow are not mocked.
pub(super) struct OAuthMetadataFixture {
    pub(super) endpoint: String,
    pub(super) requests: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}

impl OAuthMetadataFixture {
    pub(super) fn start() -> Self {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let endpoint = format!("{base}/mcp");
        let stop = Arc::new(AtomicBool::new(false));
        let requests = Arc::new(AtomicU64::new(0));
        let thread_stop = Arc::clone(&stop);
        let thread_requests = Arc::clone(&requests);
        let thread = thread::spawn(move || {
            while !thread_stop.load(Ordering::Relaxed) {
                let (mut stream, _) = match listener.accept() {
                    Ok(connection) => connection,
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                        continue;
                    }
                    Err(err) => panic!("metadata listener: {err}"),
                };
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut request = [0u8; 4096];
                let count = stream.read(&mut request).unwrap();
                let request = String::from_utf8_lossy(&request[..count]);
                let path = request
                    .lines()
                    .next()
                    .unwrap()
                    .split_whitespace()
                    .nth(1)
                    .unwrap();
                thread_requests.fetch_add(1, Ordering::Relaxed);
                let body = match path {
                    "/.well-known/oauth-protected-resource" => {
                        json!({"authorization_servers":[base]})
                    }
                    "/.well-known/oauth-authorization-server" => json!({
                        "issuer":base,
                        "authorization_endpoint":format!("{base}/authorize"),
                        "token_endpoint":format!("{base}/token"),
                        "code_challenge_methods_supported":["S256"]
                    }),
                    _ => panic!("unexpected OAuth fixture request: {path}"),
                }
                .to_string();
                write!(stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()).unwrap();
            }
        });
        Self {
            endpoint,
            requests,
            stop,
            thread: Some(thread),
        }
    }
}

impl Drop for OAuthMetadataFixture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
