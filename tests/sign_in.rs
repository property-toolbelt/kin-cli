//! The binary against a Kin of the test's own on 127.0.0.1: what signs in, what is sent,
//! how many codes are asked for, and above all what is not sent a second time. The
//! keychain is files in a temporary home, the mailbox is one file the test's Kin writes
//! the code to, and the clock is the test's (the cargo feature `test-keys`). Every value
//! is invented.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use assert_cmd::assert::Assert;
use assert_cmd::Command;
use serde_json::Value;

const CODE: &str = "123456";
const ACCOUNT: &str = "someone@example.com";

/// What Kin does with the password.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Answer {
    /// Takes it and moves on to the code.
    Code,
    Wrong,
    Locked,
    /// Takes the post and closes the connection without an answer.
    Hang,
    Busy,
}

#[derive(Default)]
struct Seen {
    passwords: Vec<String>,
    codes_sent: usize,
    codes_entered: Vec<String>,
}

struct Kin {
    url: String,
    answer: Arc<Mutex<Answer>>,
    /// Whether a code that is sent reaches the mailbox.
    delivers: Arc<Mutex<bool>>,
    mailbox: PathBuf,
    live: Arc<Mutex<u32>>,
    seen: Arc<Mutex<Seen>>,
}

impl Kin {
    fn start(answer: Answer, mailbox: PathBuf) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let kin = Kin {
            url: format!("http://{}", listener.local_addr().unwrap()),
            answer: Arc::new(Mutex::new(answer)),
            delivers: Arc::new(Mutex::new(true)),
            mailbox,
            live: Arc::new(Mutex::new(1)),
            seen: Arc::default(),
        };
        let state = (
            kin.answer.clone(),
            kin.delivers.clone(),
            kin.mailbox.clone(),
            kin.live.clone(),
            kin.seen.clone(),
        );
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (answer, delivers, mailbox, live, seen) = state.clone();
                let answer = *answer.lock().unwrap();
                let delivers = *delivers.lock().unwrap();
                std::thread::spawn(move || serve(stream, answer, delivers, &mailbox, &live, &seen));
            }
        });
        kin
    }

    fn answers(&self, answer: Answer) {
        *self.answer.lock().unwrap() = answer;
    }

    fn delivers(&self, delivers: bool) {
        *self.delivers.lock().unwrap() = delivers;
    }

    fn end_sessions(&self) {
        *self.live.lock().unwrap() += 1;
    }

    fn sent(&self) -> usize {
        self.seen.lock().unwrap().passwords.len()
    }

    fn codes(&self) -> usize {
        self.seen.lock().unwrap().codes_sent
    }
}

fn form(action: &str, inner: &str) -> String {
    format!(
        r#"<html><form action="{action}" method="post"><input type="hidden" name="authenticity_token" value="dummy-token">{inner}</form></html>"#
    )
}

fn field(body: &str, name: &str) -> String {
    body.split('&')
        .filter_map(|pair| pair.split_once('='))
        .find(|(k, _)| decode(k) == name)
        .map(|(_, v)| decode(v))
        .unwrap_or_default()
}

fn decode(s: &str) -> String {
    let bytes = s.replace('+', " ").into_bytes();
    let (mut out, mut i) = (Vec::new(), 0);
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap();
            out.push(u8::from_str_radix(hex, 16).unwrap());
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).unwrap()
}

fn serve(
    mut stream: TcpStream,
    answer: Answer,
    delivers: bool,
    mailbox: &std::path::Path,
    live: &Mutex<u32>,
    seen: &Mutex<Seen>,
) {
    let mut raw = Vec::new();
    let mut buffer = [0; 4096];
    let (head, body) = loop {
        let n = stream.read(&mut buffer).unwrap_or(0);
        raw.extend_from_slice(&buffer[..n]);
        let text = String::from_utf8_lossy(&raw).to_string();
        let Some((head, body)) = text.split_once("\r\n\r\n") else {
            if n == 0 {
                return;
            }
            continue;
        };
        let length = head
            .lines()
            .filter_map(|l| l.split_once(':'))
            .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
            .map_or(0, |(_, v)| v.trim().parse().unwrap());
        if body.len() >= length || n == 0 {
            break (head.to_string(), body.to_string());
        }
    };
    let session = format!("_bright-policy_session=live{}", live.lock().unwrap());
    let signed_in = head.contains(&session);
    let mut words = head.split(' ');
    let method = words.next().unwrap_or("").to_string();
    let path = words
        .next()
        .unwrap_or("")
        .split('?')
        .next()
        .unwrap()
        .to_string();
    let (mut status, mut extra, mut html) = ("200 OK", String::new(), String::new());
    let redirect = |to: &str| format!("Location: {to}\r\n");
    let sign_in_page = || {
        form(
            "/users/sign_in",
            r#"<input name="user[password]" type="password">"#,
        )
    };
    match (method.as_str(), path.as_str()) {
        ("GET", "/users/sign_in") => html = sign_in_page(),
        ("POST", "/users/sign_in") => {
            seen.lock()
                .unwrap()
                .passwords
                .push(field(&body, "user[password]"));
            match answer {
                Answer::Code => {
                    status = "302 Found";
                    extra = format!(
                        "Set-Cookie: _bright-policy_session=half; path=/\r\n{}",
                        redirect("/users/one_time_password")
                    );
                }
                Answer::Wrong => {
                    html = sign_in_page()
                        + r#"<div class="flash__message">Invalid Email or password.</div>"#
                }
                Answer::Locked => {
                    html = sign_in_page()
                        + r#"<div class="flash__message">Your account is locked.</div>"#
                }
                Answer::Hang => return,
                Answer::Busy => status = "503 Service Unavailable",
            }
        }
        ("GET", "/users/one_time_password") => {
            html = form(
                "/users/one_time_password",
                r#"<label>Send code to email</label><input type="radio" name="otp_method" value="email">"#,
            )
        }
        ("POST", "/users/one_time_password") => {
            seen.lock().unwrap().codes_sent += 1;
            if delivers {
                std::fs::write(mailbox, CODE).unwrap();
            }
            status = "302 Found";
            extra = redirect("/users/verify_one_time_password?otp_contact=s%2A%2A%2A");
        }
        ("GET", "/users/verify_one_time_password") => {
            html = form("/users/verify_one_time_password", "")
        }
        ("POST", "/users/verify_one_time_password") => {
            let code = field(&body, "otp_attempt");
            seen.lock().unwrap().codes_entered.push(code.clone());
            if code == CODE {
                status = "302 Found";
                extra = format!(
                    "Set-Cookie: {session}; path=/\r\n{}",
                    redirect("/kin_portal")
                );
            } else {
                html = form("/users/verify_one_time_password", "")
                    + r#"<div class="flash__message">Invalid code.</div>"#;
            }
        }
        ("GET", p) if p.starts_with("/kin_portal") && signed_in => {
            html = std::fs::read_to_string(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/portal.html"
            ))
            .unwrap()
        }
        _ => {
            status = "302 Found";
            extra = redirect("/users/sign_in");
        }
    }
    let _ = write!(
        stream,
        "HTTP/1.1 {status}\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{html}",
        html.len()
    );
}

/// A home with `kin` set up for `kin`: the profile `home`, its username and its
/// password stored, signed out.
struct Home {
    dir: tempfile::TempDir,
    portal: String,
    mailbox: PathBuf,
}

impl Home {
    fn new(kin: &Kin, with_mailbox: bool) -> Self {
        let home = Home {
            dir: tempfile::tempdir().unwrap(),
            portal: kin.url.clone(),
            mailbox: kin.mailbox.clone(),
        };
        home.kin(&["profiles", "add", "home"]).success();
        home.kin(&["--profile", "home", "config", "set", "username", ACCOUNT])
            .success();
        home.kin_with(
            &["--profile", "home", "auth", "set-credential", "--stdin"],
            "dummy-one\n",
        )
        .success();
        if with_mailbox {
            home.kin(&["--profile", "home", "config", "set", "mailbox", "gro:test"])
                .success();
        }
        home
    }

    fn command(&self, now: Option<u64>) -> Command {
        let mut command = Command::cargo_bin("kin").unwrap();
        command
            .current_dir(self.dir.path())
            .env("HOME", self.dir.path())
            .env("XDG_CONFIG_HOME", self.dir.path().join(".config"))
            .env("KIN_TEST_KEYS", "1")
            .env("KIN_TEST_PORTAL", &self.portal)
            .env("KIN_TEST_MAILBOX", &self.mailbox)
            .env_remove("KIN_PASSWORD")
            .env_remove("KIN_TEST_NOW");
        if let Some(now) = now {
            command.env("KIN_TEST_NOW", now.to_string());
        }
        command
    }

    fn kin(&self, args: &[&str]) -> Assert {
        self.kin_with(args, "")
    }

    fn kin_with(&self, args: &[&str], stdin: &str) -> Assert {
        self.command(None).args(args).write_stdin(stdin).assert()
    }

    /// A read as `home` at `now`: the exit code and the error's reason.
    fn read_at(&self, now: Option<u64>) -> (i32, String) {
        let out = self
            .command(now)
            .args(["--profile", "home", "--json", "policies", "list"])
            .assert();
        let out = out.get_output();
        let v: Value = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
        let reason = v["error"]["reason"].as_str().unwrap_or("").to_string();
        (out.status.code().unwrap(), reason)
    }

    fn read(&self) -> (i32, String) {
        self.read_at(None)
    }
}

fn kin_with_mailbox(answer: Answer) -> (Kin, tempfile::TempDir) {
    let mail = tempfile::tempdir().unwrap();
    let kin = Kin::start(answer, mail.path().join("code"));
    (kin, mail)
}

fn text(assert: &Assert) -> String {
    let out = assert.get_output();
    String::from_utf8_lossy(&[out.stdout.clone(), out.stderr.clone()].concat()).to_string()
}

/// Without a terminal and with no mailbox, a read whose session lapsed sends nothing
/// and has no code sent; nor does `auth login --non-interactive`.
#[test]
fn without_a_mailbox_nothing_signs_in_by_itself() {
    let (kin, _mail) = kin_with_mailbox(Answer::Code);
    let home = Home::new(&kin, false);
    for _ in 0..2 {
        assert_eq!(home.read(), (3, "password_needs_person".into()));
    }
    home.kin(&["--profile", "home", "auth", "login", "--non-interactive"])
        .code(3);
    assert_eq!((kin.sent(), kin.codes()), (0, 0));
}

/// With a mailbox, a run signs in by itself: one password, one code, read from the
/// mailbox; the next read uses the stored session.
#[test]
fn with_a_mailbox_a_run_signs_in_by_itself_once() {
    let (kin, _mail) = kin_with_mailbox(Answer::Code);
    let home = Home::new(&kin, true);
    assert_eq!(home.read(), (0, String::new()));
    assert_eq!(home.read(), (0, String::new()));
    assert_eq!((kin.sent(), kin.codes()), (1, 1));
    assert_eq!(kin.seen.lock().unwrap().passwords, ["dummy-one"]);
    kin.end_sessions();
    assert_eq!(home.read(), (0, String::new()));
    assert_eq!((kin.sent(), kin.codes()), (2, 2));
}

/// Each answer to the password, the reason a later run stops with, and how often the
/// password goes out in three runs.
#[test]
fn a_password_that_did_not_sign_in_is_not_sent_again() {
    for (answer, reason, codes, sent) in [
        (Answer::Wrong, "password_refused", [3, 3, 3], 1),
        (Answer::Locked, "account_locked", [3, 3, 3], 1),
        (Answer::Hang, "password_outcome_unknown", [5, 3, 3], 1),
        // Not judged: the next run tries again.
        (Answer::Busy, "", [5, 5, 5], 3),
    ] {
        let (kin, _mail) = kin_with_mailbox(answer);
        let home = Home::new(&kin, true);
        let seen: Vec<(i32, String)> = (0..3).map(|_| home.read()).collect();
        let expected: Vec<(i32, String)> = codes.iter().map(|c| (*c, reason.to_string())).collect();
        assert_eq!(seen, expected, "{answer:?}");
        assert_eq!((kin.sent(), kin.codes()), (sent, 0), "{answer:?}");
        let out = home
            .kin(&["--profile", "home", "--json", "auth", "status"])
            .success();
        let v: Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
        match answer {
            Answer::Busy => assert!(v["password_block"].is_null(), "{v}"),
            _ => assert_eq!(v["password_block"]["reason"], reason),
        }
    }
}

/// A code the mailbox never gave: no new code while it waits; one more after it
/// expired; a second that never arrived stops unattended sign-ins.
#[test]
fn a_code_that_never_arrives_is_asked_for_twice_at_most() {
    let (kin, _mail) = kin_with_mailbox(Answer::Code);
    kin.delivers(false);
    let home = Home::new(&kin, true);
    let t = 1_900_000_000;
    assert_eq!(home.read_at(Some(t)), (3, "code_waiting".into()));
    assert_eq!((kin.sent(), kin.codes()), (1, 1));
    assert_eq!(home.read_at(Some(t + 60)), (3, "code_waiting".into()));
    assert_eq!((kin.sent(), kin.codes()), (1, 1));
    assert_eq!(
        home.read_at(Some(t + 30 * 60)),
        (3, "password_needs_person".into())
    );
    assert_eq!((kin.sent(), kin.codes()), (2, 2));
    for later in [t + 60 * 60, t + 400 * 86_400] {
        assert_eq!(
            home.read_at(Some(later)),
            (3, "password_needs_person".into())
        );
    }
    assert_eq!((kin.sent(), kin.codes()), (2, 2));

    // A person has it sent once more; the mailbox works again.
    kin.delivers(true);
    let out = home
        .command(Some(t + 400 * 86_400))
        .args(["--profile", "home", "--json", "auth", "retry", "--force"])
        .assert()
        .success();
    let v: Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
    assert_eq!(v["sent"], true);
    let signed_in = (0, String::new());
    assert_eq!(home.read_at(Some(t + 400 * 86_400)), signed_in);
    assert_eq!((kin.sent(), kin.codes()), (3, 3));
}

/// An answer that leaves the outcome unknown: one more try by itself after 15 minutes,
/// and after a second unknown answer, none at any time.
#[test]
fn an_unknown_outcome_is_tried_once_more_after_the_pause_and_then_never() {
    let (kin, _mail) = kin_with_mailbox(Answer::Hang);
    let home = Home::new(&kin, true);
    let t = 1_900_000_000;
    let unknown = |code: i32| (code, "password_outcome_unknown".to_string());
    assert_eq!(home.read_at(Some(t)), unknown(5));
    assert_eq!(home.read_at(Some(t + 14 * 60)), unknown(3));
    assert_eq!(kin.sent(), 1);
    assert_eq!(home.read_at(Some(t + 16 * 60)), unknown(5));
    assert_eq!(kin.sent(), 2);
    for later in [t + 32 * 60, t + 400 * 86_400] {
        assert_eq!(home.read_at(Some(later)), unknown(3));
    }
    assert_eq!((kin.sent(), kin.codes()), (2, 0));
}

/// A sign-in clears the count of missed codes: after it, the next code the mailbox
/// misses is the first again, and only the one after that stops unattended sign-ins.
#[test]
fn a_sign_in_clears_the_count_of_missed_codes() {
    let (kin, _mail) = kin_with_mailbox(Answer::Code);
    let home = Home::new(&kin, true);
    let t = 1_900_000_000;
    kin.delivers(false);
    assert_eq!(home.read_at(Some(t)), (3, "code_waiting".into()));
    kin.delivers(true);
    assert_eq!(home.read_at(Some(t + 30 * 60)), (0, String::new()));
    assert_eq!((kin.sent(), kin.codes()), (2, 2));

    kin.end_sessions();
    kin.delivers(false);
    assert_eq!(home.read_at(Some(t + 31 * 60)), (3, "code_waiting".into()));
    assert_eq!(
        home.read_at(Some(t + 62 * 60)),
        (3, "password_needs_person".into())
    );
    assert_eq!((kin.sent(), kin.codes()), (4, 4));
}

/// A run that finds a code waiting, with a mailbox set, names the mailbox: the run that
/// asked for the code reads it there.
#[test]
fn a_code_waiting_for_a_mailbox_names_the_mailbox() {
    let (kin, _mail) = kin_with_mailbox(Answer::Code);
    kin.delivers(false);
    let home = Home::new(&kin, true);
    let t = 1_900_000_000;
    home.read_at(Some(t));
    let out = home
        .command(Some(t + 60))
        .args(["--profile", "home", "policies", "list"])
        .assert()
        .code(3);
    let said = text(&out);
    assert!(said.contains("mailbox `gro:test`"), "{said}");
    assert_eq!((kin.sent(), kin.codes()), (1, 1));
}

/// A refused password waits for a person: one more try, or another password; one
/// given again without `--overwrite` sends nothing.
#[test]
fn a_refused_password_needs_a_new_one_or_a_retry() {
    let (kin, _mail) = kin_with_mailbox(Answer::Wrong);
    let home = Home::new(&kin, true);
    assert_eq!(home.read().1, "password_refused");
    let said = text(&home.kin(&["--profile", "home", "auth", "login"]).code(3));
    assert!(said.contains("auth login --overwrite"), "{said}");
    let said = text(
        &home
            .kin_with(
                &["--profile", "home", "auth", "login", "--stdin"],
                "dummy-one\n",
            )
            .code(2),
    );
    assert!(said.contains("--overwrite"), "{said}");
    // Nobody to ask.
    home.kin(&["--profile", "home", "auth", "retry"]).code(6);
    assert_eq!(kin.sent(), 1);

    kin.answers(Answer::Code);
    home.kin_with(
        &[
            "--profile",
            "home",
            "auth",
            "login",
            "--overwrite",
            "--stdin",
        ],
        "dummy-two\n",
    )
    .success();
    assert_eq!(
        kin.seen.lock().unwrap().passwords.last().unwrap(),
        "dummy-two"
    );
    assert_eq!(home.read(), (0, String::new()));
}

/// `auth retry` with nothing on record says so, with no terminal and no --force.
#[test]
fn a_retry_with_nothing_on_record_needs_no_confirmation() {
    let (kin, _mail) = kin_with_mailbox(Answer::Code);
    let home = Home::new(&kin, true);
    let out = home
        .kin(&["--profile", "home", "--json", "auth", "retry"])
        .success();
    let v: Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
    assert_eq!(v["sent"], false);
    assert_eq!(kin.sent(), 0);
}

/// A tests' run talks to no Kin but one on 127.0.0.1.
#[test]
fn a_test_run_reaches_no_portal_off_this_machine() {
    let (kin, _mail) = kin_with_mailbox(Answer::Code);
    let home = Home::new(&kin, true);
    let out = home
        .command(None)
        .env_remove("KIN_TEST_PORTAL")
        .args(["--profile", "home", "policies", "list"])
        .assert()
        .code(2);
    assert!(text(&out).contains("127.0.0.1"), "{}", text(&out));
    assert_eq!(kin.sent(), 0);
}
