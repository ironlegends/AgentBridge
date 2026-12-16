use serde::{Deserialize, Serialize};
use std::io;

pub(super) const MAX_REQUEST: usize = 512 * 1024;
pub(super) const MAX_RECEIPT: usize = 4096;
pub(super) const MAX_MAPPING: usize = 8 * 1024 * 1024;
pub(super) const MAX_OUTPUT: usize = 65_536;
// Frame kinds: correlated receipt, command stdout, command stderr.
const RECEIPT: u8 = 0;
const STDOUT: u8 = 1;
const STDERR: u8 = 2;
/// Private helper role. Its parameters are exactly what the UAC prompt shows.
pub(crate) const HELPER_ROLE: &str = "__terminal-elevated-command-v1";
// Bounded so the consent details stay reviewable as one exact line.
const MAX_PARAMETERS: usize = 2048;

pub(super) fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

pub(super) fn valid_nonce(value: &str) -> bool {
    value.len() == 32 && value.bytes().all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

// Elevation never resolves relative names, UNC/device paths, DOS aliases or
// alternate streams. Native preparation additionally pins physical identity.
fn ordinary_local_path(units: &[u16]) -> bool {
    if units.len() < 3 || units.len() > 32_766 { return false; }
    let Ok(text) = String::from_utf16(units) else { return false; };
    let bytes = text.as_bytes();
    if !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' { return false; }
    if text.len() == 3 { return true; }
    text[3..].split('\\').all(|part| {
        if part.is_empty() || part == "." || part == ".." || part.ends_with('.') || part.ends_with(' ')
            || part.chars().any(|ch| ch.is_control() || "<>:\\\"|?*/".contains(ch)) { return false; }
        let stem = part.split('.').next().unwrap_or("").to_ascii_uppercase();
        if matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$") { return false; }
        !["COM", "LPT"].into_iter().any(|prefix| stem.strip_prefix(prefix).is_some_and(|suffix|
            suffix.chars().count() == 1 && suffix.chars().next().is_some_and(|ch|
                matches!(ch, '1'..='9' | '¹' | '²' | '³'))))
    })
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Request {
    pub version: u32,
    pub nonce: String,
    pub executable: Vec<u16>,
    pub command: Vec<u16>,
    pub cwd: Vec<u16>,
    pub visible: bool,
}

impl Request {
    pub(super) fn validate(&self, nonce: &str) -> io::Result<()> {
        let path = ordinary_local_path;
        if self.version != 1 || !valid_nonce(nonce) || self.nonce != nonce
            || !path(&self.executable) || !path(&self.cwd)
            || self.command.len() < 2 || self.command.len() > 32_767
            || self.command.last() != Some(&0)
            || self.command[..self.command.len() - 1].contains(&0)
            || String::from_utf16(&self.command[..self.command.len() - 1]).is_err()
            || !self.names_executable()
        {
            return Err(invalid("Invalid or uncorrelated elevation request"));
        }
        Ok(())
    }

    // The displayed first token must be the image that CreateProcessW runs.
    // An ordinary path has no quote and no trailing separator to escape.
    fn names_executable(&self) -> bool {
        let line = &self.command[..self.command.len() - 1];
        let mut prefix = vec![34];
        prefix.extend_from_slice(&self.executable);
        prefix.push(34);
        line.starts_with(&prefix) && matches!(line.get(prefix.len()), None | Some(&32))
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Payload {
    pub request: Request,
    pub environment: Vec<u16>,
}

impl Payload {
    pub(super) fn validate(&self, nonce: &str) -> io::Result<()> {
        self.request.validate(nonce)?;
        let block = &self.environment;
        if block.len() < 2 || block.len() > 32_767 || !block.ends_with(&[0, 0]) {
            return Err(invalid("Invalid elevation environment block"));
        }
        if block == &[0, 0] { return Ok(()); }
        let mut names = std::collections::BTreeSet::new();
        for entry in block[..block.len()-2].split(|unit| *unit == 0) {
            let text = String::from_utf16(entry).map_err(|_| invalid("Invalid elevation environment encoding"))?;
            let (name, value) = text.split_once('=').ok_or_else(|| invalid("Invalid elevation environment entry"))?;
            let upper = name.to_ascii_uppercase();
            if !matches!(upper.as_str(), "SYSTEMROOT" | "WINDIR" | "TEMP" | "TMP")
                || !names.insert(upper)
                || !ordinary_local_path(&value.encode_utf16().collect::<Vec<_>>()) {
                return Err(invalid("Unapproved or ambiguous elevation environment entry"));
            }
        }
        Ok(())
    }
}

/// Variables of a Windows environment block ("name=value\0...\0\0"). Entries
/// whose name starts with '=' hold per-drive directories and are dropped.
/// None for an unterminated block or text that is not valid UTF-16.
pub(super) fn environment_entries(block: &[u16]) -> Option<Vec<(String, String)>> {
    let body = block.strip_suffix(&[0, 0])?;
    let mut entries = Vec::new();
    for entry in body.split(|unit| *unit == 0).filter(|entry| !entry.is_empty()) {
        let text = String::from_utf16(entry).ok()?;
        if let Some((name, value)) = text.split_once('=').filter(|(name, _)| !name.is_empty()) {
            entries.push((name.to_owned(), value.to_owned()));
        }
    }
    Some(entries)
}

/// The whole environment of an elevated command: the machine variables that
/// Windows builds without any user profile, TEMP and TMP under the Windows
/// directory, and no current-directory search for programs. Nothing comes
/// from the user's registry variables or from the workstation process.
/// A block built without a token can point USERPROFILE at the default
/// profile, the template of new accounts, so that variable is dropped.
pub(super) fn command_environment(machine: Vec<(String, String)>, windows: &str) -> Vec<(String, String)> {
    const NO_CWD_SEARCH: &str = "NoDefaultCurrentDirectoryInExePath";
    let temp = format!("{}\\Temp", windows.trim_end_matches('\\'));
    let mut environment: Vec<_> = machine.into_iter()
        .filter(|(name, _)| ![NO_CWD_SEARCH, "TEMP", "TMP", "USERPROFILE"].iter()
            .any(|fixed| fixed.eq_ignore_ascii_case(name)))
        .collect();
    environment.extend([(NO_CWD_SEARCH.to_owned(), "1".to_owned()),
        ("TEMP".to_owned(), temp.clone()), ("TMP".to_owned(), temp)]);
    environment
}

/// Absolute ordinary directories of a PATH value, in order. Relative, quoted,
/// UNC, device or unexpanded entries are skipped, never resolved.
pub(super) fn path_directories(value: &str) -> Vec<String> {
    value.split(';').filter_map(|entry| {
        let entry = entry.strip_suffix('\\').filter(|rest| rest.len() > 2).unwrap_or(entry);
        ordinary_local_path(&entry.encode_utf16().collect::<Vec<_>>()).then(|| entry.to_owned())
    }).collect()
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Receipt {
    ConsentPending { version: u32, nonce: String },
    Started { version: u32, nonce: String, command_pid: u32, elevated: bool },
    Failed { version: u32, nonce: String, stage: String, win32_error: Option<u32> },
    Completed { version: u32, nonce: String, command_pid: u32, exit_code: Option<i32>, error: Option<String>, win32_error: Option<u32> },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "phase", rename_all = "snake_case")]
pub(crate) enum Progress {
    Preparing,
    AwaitingConsent,
    Incomplete { command_pid: Option<u32> },
    Started { command_pid: u32 },
    Failed { stage: String, win32_error: Option<u32> },
    Completed { command_pid: u32, exit_code: Option<i32>, error: Option<String>, win32_error: Option<u32> },
}

pub(super) fn frame<T: Serialize>(value: &T, limit: usize) -> io::Result<Vec<u8>> {
    let bytes = serde_json::to_vec(value).map_err(io::Error::other)?;
    if bytes.is_empty() || bytes.len() > limit || bytes.len() > u32::MAX as usize {
        return Err(invalid("Elevation frame exceeds its byte budget"));
    }
    let mut framed = Vec::with_capacity(4 + bytes.len());
    framed.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    framed.extend_from_slice(&bytes);
    Ok(framed)
}

pub(super) fn receipt_frame(value: &Receipt) -> io::Result<Vec<u8>> {
    let mut encoded = vec![RECEIPT];
    encoded.extend(frame(value, MAX_RECEIPT)?);
    Ok(encoded)
}

fn stream_frame(kind: u8, bytes: &[u8]) -> io::Result<Vec<u8>> {
    if bytes.is_empty() || bytes.len() > MAX_OUTPUT { return Err(invalid("Invalid elevation output frame size")); }
    let mut encoded = vec![kind];
    encoded.extend((bytes.len() as u32).to_be_bytes());
    encoded.extend(bytes);
    Ok(encoded)
}

pub(super) fn output_frame(bytes: &[u8]) -> io::Result<Vec<u8>> { stream_frame(STDOUT, bytes) }
pub(super) fn error_frame(bytes: &[u8]) -> io::Result<Vec<u8>> { stream_frame(STDERR, bytes) }

/// Literal command output removed from the framed relay, by stream.
#[derive(Debug, Default, Eq, PartialEq)]
pub(super) struct Output {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}
impl Output {
    pub(super) fn is_empty(&self) -> bool { self.stdout.is_empty() && self.stderr.is_empty() }
}

/// Fields the broker fixes before consent and the helper re-derives after it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct HelperFields {
    pub nonce: String,
    pub broker_pid: u32,
    pub broker_birth: u64,
    pub request_sha256: String,
    pub image_sha256: String,
    pub visible: bool,
}

impl HelperFields {
    fn valid(&self) -> bool {
        valid_nonce(&self.nonce) && self.broker_pid != 0 && self.broker_birth != 0
            && valid_sha256(&self.request_sha256) && valid_sha256(&self.image_sha256)
    }
}

/// The exact helper parameters shown by the UAC consent details. Printable
/// ASCII only: no control, bidirectional, invisible or look-alike character
/// can hide or reorder what the operator approves.
pub(super) fn helper_parameters(fields: &HelperFields, request: &Request) -> io::Result<String> {
    request.validate(&fields.nonce)?;
    if !fields.valid() || request.visible != fields.visible {
        return Err(invalid("Invalid elevation helper fields"));
    }
    let cwd = String::from_utf16(&request.cwd).map_err(|_| invalid("Invalid elevation directory"))?;
    let command = String::from_utf16(&request.command[..request.command.len() - 1])
        .map_err(|_| invalid("Invalid elevation command"))?;
    let text = format!("{HELPER_ROLE} {} {} {} {} {} {} \"{cwd}\" -- {command}", fields.nonce,
        fields.broker_pid, fields.broker_birth, fields.request_sha256, fields.image_sha256,
        if fields.visible { "visible" } else { "hidden" });
    if text.len() > MAX_PARAMETERS || !text.bytes().all(|byte| (0x20..=0x7e).contains(&byte)) {
        return Err(invalid("ELEVATION_DISPLAY_UNSAFE: an administrator request must be at most 2048 printable ASCII characters"));
    }
    Ok(text)
}

/// Reads only the fixed prefix. The caller must rebuild the complete text
/// from the digest-verified request and compare it with the real parameters.
pub(super) fn parse_helper_fields(parameters: &str) -> io::Result<HelperFields> {
    fn number<T: std::str::FromStr + ToString>(text: &str) -> io::Result<T> {
        let value: T = text.parse().map_err(|_| invalid("Malformed elevation helper parameters"))?;
        if value.to_string() != text { return Err(invalid("Malformed elevation helper parameters")); }
        Ok(value)
    }
    let mut parts = parameters.splitn(8, ' ');
    let mut next = || parts.next().ok_or_else(|| invalid("Malformed elevation helper parameters"));
    if next()? != HELPER_ROLE { return Err(invalid("Malformed elevation helper parameters")); }
    let nonce = next()?.to_owned();
    let broker_pid = number(next()?)?;
    let broker_birth = number(next()?)?;
    let request_sha256 = next()?.to_owned();
    let image_sha256 = next()?.to_owned();
    let visible = match next()? {
        "hidden" => false,
        "visible" => true,
        _ => return Err(invalid("Malformed elevation helper parameters")),
    };
    next()?;
    let fields = HelperFields { nonce, broker_pid, broker_birth, request_sha256, image_sha256, visible };
    if !fields.valid() { return Err(invalid("Malformed elevation helper parameters")); }
    Ok(fields)
}

/// The parameters after the program token, delimited as CreateProcessW does.
pub(super) fn parameters_after_program(command_line: &str) -> Option<&str> {
    let rest = match command_line.strip_prefix('"') {
        Some(quoted) => &quoted[quoted.find('"')? + 1..],
        None => &command_line[command_line.find([' ', '\t']).unwrap_or(command_line.len())..],
    };
    let parameters = rest.trim_start_matches([' ', '\t']);
    (parameters.len() < rest.len()).then_some(parameters)
}

pub(super) struct Decoder {
    nonce: String,
    buffer: Vec<u8>,
    pub(super) progress: Progress,
}

impl Decoder {
    pub(super) fn new(nonce: String) -> io::Result<Self> {
        if !valid_nonce(&nonce) { return Err(invalid("Invalid elevation nonce")); }
        Ok(Self { nonce, buffer: Vec::new(), progress: Progress::Preparing })
    }

    fn terminal(&self) -> bool {
        matches!(self.progress, Progress::Failed { .. } | Progress::Completed { .. })
    }

    pub(super) fn feed(&mut self, input: &[u8]) -> io::Result<Output> {
        if matches!(self.progress, Progress::Incomplete { .. }) {
            return Err(invalid("Elevation stream is invalid"));
        }
        let result = self.feed_frames(input);
        if result.is_err() {
            // Do not publish a terminal success from an invalid batch, and
            // never resume parsing a stream after a protocol violation.
            self.invalidate();
        }
        result
    }

    fn feed_frames(&mut self, input: &[u8]) -> io::Result<Output> {
        const HEADER: usize = 5;
        if input.len() > MAX_OUTPUT
            || self.buffer.len().saturating_add(input.len()) > HEADER + 2 * MAX_OUTPUT {
            return Err(invalid("Elevation frame buffer exceeds its byte budget"));
        }
        self.buffer.extend_from_slice(input);
        let mut consumed = 0;
        let mut output = Output::default();
        while consumed < self.buffer.len() {
            if self.terminal() {
                return Err(invalid("Unexpected data after terminal elevation receipt"));
            }
            let frame = &self.buffer[consumed..];
            let limit = match frame[0] {
                RECEIPT => MAX_RECEIPT,
                STDOUT | STDERR if matches!(self.progress, Progress::Started { .. }) => MAX_OUTPUT,
                STDOUT | STDERR => return Err(invalid("Elevation output before verified command start")),
                _ => return Err(invalid("Unknown elevation frame kind")),
            };
            if frame.len() < HEADER { break; }
            let size = u32::from_be_bytes(frame[1..HEADER].try_into().expect("four-byte length")) as usize;
            if size == 0 || size > limit {
                return Err(invalid("Elevation frame exceeds its byte budget"));
            }
            let end = HEADER + size;
            if frame.len() < end { break; }
            if frame[0] == STDOUT {
                output.stdout.extend_from_slice(&frame[HEADER..end]);
            } else if frame[0] == STDERR {
                output.stderr.extend_from_slice(&frame[HEADER..end]);
            } else {
                let receipt: Receipt = serde_json::from_slice(&frame[HEADER..end])
                    .map_err(|_| invalid("Malformed elevation receipt"))?;
                let (version, nonce) = match &receipt {
                    Receipt::ConsentPending { version, nonce }
                    | Receipt::Started { version, nonce, .. }
                    | Receipt::Failed { version, nonce, .. }
                    | Receipt::Completed { version, nonce, .. } => (*version, nonce),
                };
                if version != 1 || nonce != &self.nonce {
                    return Err(invalid("Uncorrelated elevation receipt"));
                }
                self.progress = match receipt {
                    Receipt::ConsentPending { .. } if self.progress == Progress::Preparing =>
                        Progress::AwaitingConsent,
                    Receipt::Started { command_pid, elevated: true, .. }
                        if self.progress == Progress::AwaitingConsent && command_pid > 0 =>
                        Progress::Started { command_pid },
                    Receipt::Failed { stage, win32_error, .. }
                        if matches!(self.progress, Progress::Preparing | Progress::AwaitingConsent)
                            && !stage.is_empty() && stage.len() <= 80
                            && stage.bytes().all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_') =>
                        Progress::Failed { stage, win32_error },
                    Receipt::Completed { command_pid, exit_code, error, win32_error, .. }
                        if matches!(self.progress, Progress::Started { command_pid: started_pid } if started_pid == command_pid)
                            && (exit_code.is_some() || error.as_ref().is_some_and(|message| !message.is_empty()))
                            && error.as_ref().is_none_or(|message| !message.is_empty())
                            && (win32_error.is_none() || error.is_some()) =>
                        Progress::Completed { command_pid, exit_code, error, win32_error },
                    _ => return Err(invalid("Invalid elevation receipt transition")),
                };
            }
            consumed += end;
        }
        // Drain once: many small frames in a single read must not trigger a
        // quadratic series of buffer shifts.
        self.buffer.drain(..consumed);
        Ok(output)
    }

    fn invalidate(&mut self) {
        // A prior start can require cleanup. Only the owned Job authorizes it.
        let command_pid = match self.progress {
            Progress::Started { command_pid } | Progress::Completed { command_pid, .. } => Some(command_pid),
            Progress::Incomplete { command_pid } => command_pid,
            _ => None,
        };
        self.progress = Progress::Incomplete { command_pid };
        self.buffer.clear();
    }

    pub(super) fn eof(&mut self) -> io::Result<()> {
        if self.buffer.is_empty() && self.terminal() { return Ok(()); }
        self.invalidate();
        Err(invalid("Elevation stream ended without a complete terminal receipt"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const NONCE: &str = "0123456789abcdef0123456789abcdef";

    fn pending() -> Vec<u8> {
        receipt_frame(&Receipt::ConsentPending { version: 1, nonce: NONCE.into() }).unwrap()
    }
    fn started() -> Vec<u8> {
        receipt_frame(&Receipt::Started { version: 1, nonce: NONCE.into(), command_pid: 123, elevated: true }).unwrap()
    }
    fn completed() -> Vec<u8> {
        receipt_frame(&Receipt::Completed { version: 1, nonce: NONCE.into(), command_pid: 123,
            exit_code: Some(7), error: None, win32_error: None }).unwrap()
    }
    fn request() -> Request {
        Request { version: 1, nonce: NONCE.into(), executable: "C:\\Windows\\System32\\cmd.exe".encode_utf16().collect(),
            command: "\"C:\\Windows\\System32\\cmd.exe\" /D /C exit 7\0".encode_utf16().collect(),
            cwd: "C:\\work".encode_utf16().collect(), visible: false }
    }

    #[test]
    fn correlated_receipts_are_removed_before_literal_command_output() {
        let mut decoder = Decoder::new(NONCE.into()).unwrap();
        let mut wire = pending(); wire.extend(started());
        wire.extend(output_frame(b"plain stdout\0{\"event\":\"failed\"}\xff").unwrap());
        wire.extend(error_frame(b"plain stderr").unwrap());
        wire.extend(completed());
        let mut output = Output::default();
        for chunk in wire.chunks(3) {
            let relayed = decoder.feed(chunk).unwrap();
            output.stdout.extend(relayed.stdout);
            output.stderr.extend(relayed.stderr);
        }
        assert_eq!(output.stdout, b"plain stdout\0{\"event\":\"failed\"}\xff");
        assert_eq!(output.stderr, b"plain stderr");
        assert_eq!(decoder.progress, Progress::Completed { command_pid: 123, exit_code: Some(7), error: None, win32_error: None });
        decoder.eof().unwrap();
    }

    #[test]
    fn pending_consent_is_distinct_from_command_creation() {
        let mut decoder = Decoder::new(NONCE.into()).unwrap();
        assert_eq!(decoder.progress, Progress::Preparing);
        assert!(decoder.feed(&pending()).unwrap().is_empty());
        assert_eq!(decoder.progress, Progress::AwaitingConsent);
        assert!(decoder.eof().is_err());
        assert!(decoder.feed(&started()).is_err(), "consent channel already lost");
        assert_eq!(decoder.progress, Progress::Incomplete { command_pid: None });
    }

    #[test]
    fn uac_cancellation_preserves_the_native_error_without_claiming_a_command() {
        let mut decoder = Decoder::new(NONCE.into()).unwrap();
        decoder.feed(&pending()).unwrap();
        let failure = Receipt::Failed { version: 1, nonce: NONCE.into(), stage: "UAC_REQUEST".into(), win32_error: Some(1223) };
        assert!(decoder.feed(&receipt_frame(&failure).unwrap()).unwrap().is_empty());
        assert_eq!(decoder.progress, Progress::Failed { stage: "UAC_REQUEST".into(), win32_error: Some(1223) });
        decoder.eof().unwrap();
    }

    #[test]
    fn receipts_require_correlation_and_a_single_ordered_transition() {
        for receipt in [
            Receipt::ConsentPending { version: 2, nonce: NONCE.into() },
            Receipt::ConsentPending { version: 1, nonce: "00000000000000000000000000000000".into() },
            Receipt::Started { version: 1, nonce: NONCE.into(), command_pid: 0, elevated: true },
            Receipt::Started { version: 1, nonce: NONCE.into(), command_pid: 123, elevated: false },
            Receipt::Failed { version: 1, nonce: NONCE.into(), stage: "x".repeat(100), win32_error: None },
        ] {
            let mut decoder = Decoder::new(NONCE.into()).unwrap();
            if matches!(receipt, Receipt::Started { .. }) { decoder.feed(&pending()).unwrap(); }
            assert!(decoder.feed(&receipt_frame(&receipt).unwrap()).is_err());
        }
        let mut decoder = Decoder::new(NONCE.into()).unwrap();
        assert!(decoder.feed(&started()).is_err());
        let mut decoder = Decoder::new(NONCE.into()).unwrap();
        decoder.feed(&pending()).unwrap();
        assert!(decoder.feed(&pending()).is_err());
    }

    #[test]
    fn partial_oversized_unknown_and_trailing_json_headers_fail_closed() {
        for body in [b"{}".to_vec(),
            format!("{{\"event\":\"consent_pending\",\"version\":1,\"nonce\":\"{NONCE}\",\"extra\":1}}").into_bytes(),
            format!("{{\"event\":\"consent_pending\",\"version\":1,\"nonce\":\"{NONCE}\"}}{{}}").into_bytes(),
        ] {
            let mut wire = vec![0]; wire.extend((body.len() as u32).to_be_bytes()); wire.extend(body);
            assert!(Decoder::new(NONCE.into()).unwrap().feed(&wire).is_err());
        }
        for size in [0u32, (MAX_RECEIPT + 1) as u32, u32::MAX] {
            let mut wire = vec![0]; wire.extend(size.to_be_bytes());
            assert!(Decoder::new(NONCE.into()).unwrap().feed(&wire).is_err());
        }
        for length in [0, 1, 3, pending().len() - 1] {
            let mut decoder = Decoder::new(NONCE.into()).unwrap();
            decoder.feed(&pending()[..length]).unwrap();
            assert!(decoder.eof().is_err());
        }
    }

    #[test]
    fn command_output_cannot_forge_completion_and_truncated_relay_is_incomplete() {
        let mut decoder = Decoder::new(NONCE.into()).unwrap();
        decoder.feed(&pending()).unwrap(); decoder.feed(&started()).unwrap();
        assert_eq!(decoder.feed(&output_frame(&completed()).unwrap()).unwrap().stdout, completed());
        assert_eq!(decoder.feed(&error_frame(&completed()).unwrap()).unwrap().stderr, completed());
        assert_eq!(decoder.progress, Progress::Started { command_pid: 123 });
        assert!(decoder.eof().is_err());
        assert!(decoder.feed(&completed()).is_err(), "a truncated relay cannot recover");
        assert_eq!(decoder.progress, Progress::Incomplete { command_pid: Some(123) });
        assert!(decoder.feed(&output_frame(b"late output").unwrap()).is_err());
        assert!(Decoder::new(NONCE.into()).unwrap().feed(&completed()).is_err());
        assert!(Decoder::new(NONCE.into()).unwrap().feed(&output_frame(b"early output").unwrap()).is_err());
        assert!(Decoder::new(NONCE.into()).unwrap().feed(&error_frame(b"early error").unwrap()).is_err());
        assert!(output_frame(&vec![0;65_537]).is_err());
        assert!(error_frame(&[]).is_err());
    }

    #[test]
    fn rejects_unknown_kind_and_phase_invalid_header_immediately() {
        for kind in [3u8, 255] {
            let mut decoder = Decoder::new(NONCE.into()).unwrap();
            assert!(decoder.feed(&[kind]).is_err());
            assert!(decoder.feed(&pending()).is_err());
            assert!(decoder.eof().is_err());
        }
        let mut decoder = Decoder::new(NONCE.into()).unwrap();
        assert!(decoder.feed(&[1, 0, 0, 0, 1]).is_err());
    }

    #[test]
    fn output_boundary_and_split_headers_stay_framed() {
        let payload = vec![0xa5; 65_536];
        let mut wire = pending();
        wire.extend(started());
        wire.extend(output_frame(&payload).unwrap());
        wire.extend(completed());
        for chunk_size in [1, 4, 5, 8192, 65_536] {
            let mut decoder = Decoder::new(NONCE.into()).unwrap();
            let mut output = Vec::new();
            for chunk in wire.chunks(chunk_size) {
                output.extend(decoder.feed(chunk).unwrap().stdout);
            }
            assert_eq!(output, payload);
            decoder.eof().unwrap();
        }
        let mut decoder = Decoder::new(NONCE.into()).unwrap();
        decoder.feed(&pending()).unwrap();
        decoder.feed(&started()).unwrap();
        for size in [0u32, 65_537, u32::MAX] {
            let mut bad = Decoder::new(NONCE.into()).unwrap();
            bad.feed(&pending()).unwrap();
            bad.feed(&started()).unwrap();
            let mut header = vec![1];
            header.extend(size.to_be_bytes());
            assert!(bad.feed(&header).is_err());
            assert!(bad.eof().is_err());
        }
        assert!(decoder.feed(&output_frame(b"witness").unwrap()[..6]).unwrap().is_empty());
        assert!(decoder.eof().is_err());
    }

    #[test]
    fn terminal_receipts_are_correlated_and_no_trailing_data_is_accepted() {
        let invalid_receipts = [
            Receipt::Completed { version: 1, nonce: NONCE.into(), command_pid: 124, exit_code: Some(7), error: None, win32_error: None },
            Receipt::Completed { version: 2, nonce: NONCE.into(), command_pid: 123, exit_code: Some(7), error: None, win32_error: None },
            Receipt::Completed { version: 1, nonce: "f".repeat(32), command_pid: 123, exit_code: Some(7), error: None, win32_error: None },
            Receipt::Failed { version: 1, nonce: NONCE.into(), stage: "LATE_FAILURE".into(), win32_error: None },
        ];
        for receipt in invalid_receipts {
            let mut decoder = Decoder::new(NONCE.into()).unwrap();
            decoder.feed(&pending()).unwrap();
            decoder.feed(&started()).unwrap();
            assert!(decoder.feed(&receipt_frame(&receipt).unwrap()).is_err());
            assert!(decoder.feed(&completed()).is_err());
            assert!(decoder.eof().is_err());
        }
        for trailing in [vec![0], vec![1], vec![2], completed(), output_frame(b"late").unwrap(),
            error_frame(b"late").unwrap()] {
            let mut decoder = Decoder::new(NONCE.into()).unwrap();
            let mut wire = pending(); wire.extend(started()); wire.extend(completed());
            wire.extend(trailing);
            assert!(decoder.feed(&wire).is_err());
            assert_eq!(decoder.progress, Progress::Incomplete { command_pid: Some(123) });
            assert!(decoder.eof().is_err());
        }
        let mut decoder = Decoder::new(NONCE.into()).unwrap();
        decoder.feed(&pending()).unwrap();
        decoder.feed(&started()).unwrap();
        decoder.feed(&completed()).unwrap();
        decoder.eof().unwrap();
        assert!(decoder.feed(&[0]).is_err());
        assert_eq!(decoder.progress, Progress::Incomplete { command_pid: Some(123) });
        assert!(decoder.eof().is_err());
    }

    #[test]
    fn failure_before_start_is_terminal_and_cannot_carry_output() {
        let failure = receipt_frame(&Receipt::Failed { version: 1, nonce: NONCE.into(),
            stage: "BROKER_SETUP".into(), win32_error: Some(5) }).unwrap();
        let mut decoder = Decoder::new(NONCE.into()).unwrap();
        assert!(decoder.feed(&failure).unwrap().is_empty());
        decoder.eof().unwrap();
        assert!(decoder.feed(&output_frame(b"unexpected").unwrap()).is_err());
        assert!(decoder.eof().is_err());
    }

    #[test]
    fn elevated_environment_keeps_only_machine_variables_and_fixed_overrides() {
        let block: Vec<u16> = "=C:=C:\\work\0Path=C:\\Windows\\system32\0temp=C:\\Users\\a\\Temp\0\
            NODEFAULTCURRENTDIRECTORYINEXEPATH=0\0UserProfile=C:\\Users\\Default\0SystemRoot=C:\\Windows\0\0"
            .encode_utf16().collect();
        let machine = environment_entries(&block).unwrap();
        assert_eq!(machine, [("Path", r"C:\Windows\system32"), ("temp", r"C:\Users\a\Temp"),
            ("NODEFAULTCURRENTDIRECTORYINEXEPATH", "0"), ("UserProfile", r"C:\Users\Default"), ("SystemRoot", r"C:\Windows")]
            .map(|(name, value)| (name.to_owned(), value.to_owned())));
        let environment = command_environment(machine, "C:\\Windows\\");
        assert_eq!(environment, [("Path", r"C:\Windows\system32"), ("SystemRoot", r"C:\Windows"),
            ("NoDefaultCurrentDirectoryInExePath", "1"), ("TEMP", r"C:\Windows\Temp"), ("TMP", r"C:\Windows\Temp")]
            .map(|(name, value)| (name.to_owned(), value.to_owned())));
        assert!(environment_entries(&[0, 0]).unwrap().is_empty());
        assert!(environment_entries(&"Path=C:\\\0".encode_utf16().collect::<Vec<_>>()).is_none(), "unterminated");
        assert!(environment_entries(&[0xd800, 61, 0, 0]).is_none(), "unpaired surrogate");
    }

    #[test]
    fn machine_path_lookup_skips_entries_that_are_not_absolute() {
        let value = r"C:\Windows\system32;;relative\bin;.;\\server\share;%SystemRoot%\x;C:\Program Files\PowerShell\7\;C:\;C:tools;\\?\C:\x";
        assert_eq!(path_directories(value), [r"C:\Windows\system32", r"C:\Program Files\PowerShell\7", r"C:\"]);
    }

    #[test]
    fn elevation_request_refuses_relative_device_and_ambiguous_paths() {
        for path in [r"tool.exe", r"C:tool.exe", r"\tool.exe", r"\\server\share\tool.exe",
            r"\\?\C:\tool.exe", r"C:\dir\..\tool.exe", r"C:\dir.\tool.exe",
            r"C:\dir\tool.exe:stream", r"C:\dir\NUL.exe", r"C:\dir\tool.exe "] {
            let mut bad=request(); bad.executable=path.encode_utf16().collect();
            assert!(bad.validate(NONCE).is_err(), "unsafe executable spelling: {path}");
            let mut bad=request(); bad.cwd=path.encode_utf16().collect();
            assert!(bad.validate(NONCE).is_err(), "unsafe cwd spelling: {path}");
        }
        let mut bad=request(); bad.executable=vec![67,58,92,0xd800];
        assert!(bad.validate(NONCE).is_err(), "unpaired UTF-16 is not displayable");
        let mut bad=request(); bad.command=vec![0xd800,0];
        assert!(bad.validate(NONCE).is_err(), "unpaired UTF-16 command is not displayable");
        let mut good=request();good.executable=r"C:\École\program.exe".encode_utf16().collect();
        good.command="\"C:\\École\\program.exe\" /x\0".encode_utf16().collect();
        good.validate(NONCE).unwrap();
    }

    #[test]
    fn launch_request_is_bounded_and_preserves_exact_utf16_command() {
        let good = request(); good.validate(NONCE).unwrap();
        let encoded = frame(&good, MAX_REQUEST).unwrap();
        let copy: Request = serde_json::from_slice(&encoded[4..]).unwrap();
        assert_eq!(copy.command, good.command);
        let mut bad = request(); bad.version = 2; assert!(bad.validate(NONCE).is_err());
        let mut bad = request(); bad.nonce = "0".repeat(32); assert!(bad.validate(NONCE).is_err());
        let mut bad = request(); bad.command = vec![65,0,66,0]; assert!(bad.validate(NONCE).is_err());
        let mut bad = request(); bad.command.pop(); assert!(bad.validate(NONCE).is_err());
        let mut bad = request(); bad.command = vec![65;32768]; bad.command.push(0); assert!(bad.validate(NONCE).is_err());
        let mut bad = request(); bad.cwd.push(0); assert!(bad.validate(NONCE).is_err());
        assert!(frame(&"oversized", 3).is_err());
    }

    #[test]
    fn displayed_first_token_must_be_the_launched_image() {
        for command in ["\"C:\\Windows\\System32\\whoami.exe\" /all\0", "\"C:\\Windows\\System32\\cmd.exe\"x\0",
            "C:\\Windows\\System32\\cmd.exe /D /C exit 7\0", " \"C:\\Windows\\System32\\cmd.exe\"\0"] {
            let mut bad = request(); bad.command = command.encode_utf16().collect();
            assert!(bad.validate(NONCE).is_err(), "{command}");
        }
        let mut bare = request(); bare.command = "\"C:\\Windows\\System32\\cmd.exe\"\0".encode_utf16().collect();
        bare.validate(NONCE).unwrap();
    }

    fn fields() -> HelperFields {
        HelperFields { nonce: NONCE.into(), broker_pid: 4321, broker_birth: 133_000_000_000_000_000,
            request_sha256: "a".repeat(64), image_sha256: "b".repeat(64), visible: false }
    }

    #[test]
    fn helper_parameters_are_exact_printable_and_parsed_back() {
        let text = helper_parameters(&fields(), &request()).unwrap();
        assert_eq!(text, format!("{HELPER_ROLE} {NONCE} 4321 133000000000000000 {} {} hidden \"C:\\work\" -- \"C:\\Windows\\System32\\cmd.exe\" /D /C exit 7",
            "a".repeat(64), "b".repeat(64)));
        assert_eq!(parse_helper_fields(&text).unwrap(), fields());
        for line in [format!("\"C:\\Program Files\\AB\\agent-bridge.exe\" {text}"),
            format!("\"C:\\AB\\agent-bridge.exe\"  \t{text}"), format!("C:\\AB\\agent-bridge.exe {text}")] {
            assert_eq!(parameters_after_program(&line), Some(text.as_str()));
        }
        for line in ["\"C:\\AB\\agent-bridge.exe\"", "\"C:\\AB\\agent-bridge.exe", "C:\\AB\\agent-bridge.exe",
            "\"C:\\AB\\agent-bridge.exe\"x y"] {
            assert_eq!(parameters_after_program(line), None, "{line}");
        }
        let mut visible = fields(); visible.visible = true;
        assert!(helper_parameters(&visible, &request()).is_err(), "mode must match the request");
    }

    #[test]
    fn helper_parameters_refuse_hidden_or_ambiguous_display() {
        for command in ["\"C:\\Windows\\System32\\cmd.exe\" /C echo \u{202e}txt.exe\0",
            "\"C:\\Windows\\System32\\cmd.exe\" /C echo\ttab\0",
            "\"C:\\Windows\\System32\\cmd.exe\" /C echo \u{200b}\0",
            "\"C:\\Windows\\System32\\cmd.exe\" /C echo caf\u{e9}\0"] {
            let mut unsafe_request = request(); unsafe_request.command = command.encode_utf16().collect();
            unsafe_request.validate(NONCE).unwrap();
            assert!(helper_parameters(&fields(), &unsafe_request).is_err(), "{command:?}");
        }
        let mut long = request();
        long.command = format!("\"C:\\Windows\\System32\\cmd.exe\" /C echo {}\0", "x".repeat(2048)).encode_utf16().collect();
        assert!(helper_parameters(&fields(), &long).is_err());
        for (field, value) in [("nonce", "x"), ("pid", "0"), ("birth", "0"), ("sha", "A")] {
            let mut bad = fields();
            match field {
                "nonce" => bad.nonce = value.into(),
                "pid" => bad.broker_pid = 0,
                "birth" => bad.broker_birth = 0,
                _ => bad.request_sha256 = value.repeat(64),
            }
            assert!(helper_parameters(&bad, &request()).is_err(), "{field}");
        }
    }

    #[test]
    fn helper_prefix_parsing_is_strict() {
        let good = helper_parameters(&fields(), &request()).unwrap();
        for bad in [good.replacen(HELPER_ROLE, "__terminal-elevation-broker-v1", 1),
            good.replacen(" 4321 ", " 04321 ", 1), good.replacen(" 4321 ", " +4321 ", 1),
            good.replacen(" 4321 ", "  4321 ", 1), good.replacen(" hidden ", " Hidden ", 1),
            good.replacen(&"a".repeat(64), &"A".repeat(64), 1), good.replacen(NONCE, &NONCE.to_uppercase(), 1),
            format!("{HELPER_ROLE} {NONCE} 4321 1 {} {} hidden", "a".repeat(64), "b".repeat(64)),
            String::new()] {
            assert!(parse_helper_fields(&bad).is_err(), "{bad}");
        }
    }
}
