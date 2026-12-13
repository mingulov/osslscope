// SPDX-License-Identifier: GPL-3.0-or-later
//! Real CLI controls: passive metadata, finite diagnostics and numeric exits.
use sha2::{Digest as _, Sha256};
use std::fs;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::os::fd::{AsRawFd as _, FromRawFd as _};
use std::os::unix::ffi::OsStrExt as _;
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);
struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "osslscope-cli-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }
    fn build(&self, name: &str, source: &str, shared: bool) -> PathBuf {
        let source_path = self.0.join(format!("{name}.c"));
        let output = self.0.join(name);
        fs::write(&source_path, source).unwrap();
        let mut command = Command::new("cc");
        if shared {
            command.args(["-shared", "-fPIC"]);
        }
        let result = command
            .arg("-o")
            .arg(&output)
            .arg(source_path)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        output
    }
    fn module(&self) -> PathBuf {
        self.build("PRIVATE_CANARY_module", &format!(r#"
#include <stdio.h>
__attribute__((constructor)) static void marker(void) {{ FILE *f = fopen("{}", "w"); if (f) fclose(f); }}
int OSSL_provider_init(void) {{ return 1; }}
int PRIVATE_CANARY_symbol(void) {{ return 2; }}
"#, self.0.join("PRIVATE_CANARY_executed").display()), true)
    }
    fn child(&self, module: &PathBuf) -> OwnedChild {
        self.child_with_data(module, None)
    }
    fn child_with_data(&self, module: &PathBuf, data: Option<&PathBuf>) -> OwnedChild {
        let executable = self.build(
            "child",
            r#"
#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>
int main(int argc, char **argv) {
    (void)argc;
    int fd = open(argv[1], O_RDONLY); struct stat st;
    if (fd < 0 || fstat(fd, &st)) return 2;
    if (mmap(0, st.st_size, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0) == MAP_FAILED) return 3;
    close(fd); puts("ready"); fflush(stdout);
    int command;
    while ((command = getchar()) != EOF) {
        if (command != 'm' || argc != 3) return 4;
        fd = open(argv[2], O_RDONLY);
        if (fd < 0 || fstat(fd, &st)) return 5;
        if (mmap(0, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0) == MAP_FAILED) return 6;
        close(fd); puts("ready"); fflush(stdout);
    }
    return 0;
}
"#,
            false,
        );
        let mut child = Command::new(executable)
            .arg(module)
            .args(data)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut ready = String::new();
        BufReader::new(child.stdout.as_mut().unwrap())
            .read_line(&mut ready)
            .unwrap();
        assert_eq!(ready, "ready\n");
        OwnedChild(child)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
struct OwnedChild(Child);
impl Drop for OwnedChild {
    fn drop(&mut self) {
        drop(self.0.stdin.take());
        assert!(self.0.wait().unwrap().success());
    }
}
fn cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_osslscope"))
        .args(args)
        .output()
        .unwrap()
}
fn json(output: &Output) -> serde_json::Value {
    serde_json::from_slice(&output.stdout).expect("structured discovery output")
}
fn redacted(output: &Output, fixture: &Fixture) {
    for stream in [&output.stdout, &output.stderr] {
        let text = String::from_utf8_lossy(stream);
        assert!(!text.contains("PRIVATE_CANARY"), "{text}");
        assert!(!text.contains(fixture.0.to_str().unwrap()), "{text}");
    }
}

/// v0.6.0 D1 discovery-JSON redaction: the never-in-JSON gate is
/// rejected — the fixture's canary path LEGITIMATELY appears in
/// the allowlisted machine path values (`verified_path.path`,
/// `maps_spelling.spelling`), and nowhere else. Stderr keeps the
/// blanket check (diagnostics carry no paths, before or after D1).
/// v0.6.0 D2 adds the allowlisted per-process `exe` identity value
/// (the fixture child binary lives under the canary dir); `comm`
/// stays a short task label and never carries the path.
fn redacted_discovery_json(output: &Output, fixture: &Fixture) {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("PRIVATE_CANARY"), "{stderr}");
    assert!(!stderr.contains(fixture.0.to_str().unwrap()), "{stderr}");
    let doc = json(output);
    let dir = fixture.0.to_str().unwrap().to_string();
    fn walk(value: &serde_json::Value, parent: &str, dir: &str, hits: &mut usize) {
        match value {
            serde_json::Value::Object(object) => {
                for (key, child) in object {
                    walk(child, key, dir, hits);
                }
            }
            serde_json::Value::Array(items) => {
                for item in items {
                    walk(item, parent, dir, hits);
                }
            }
            serde_json::Value::String(text) => {
                if text.contains("PRIVATE_CANARY") || text.contains(dir) {
                    assert!(
                        parent == "path" || parent == "spelling" || parent == "exe",
                        "canary path outside allowlisted path values (key {parent:?}): {text}"
                    );
                    *hits += 1;
                }
            }
            _ => {}
        }
    }
    let mut hits = 0;
    walk(&doc, "", &dir, &mut hits);
    // The mapped fixture module MUST surface in the allowlisted
    // values (acquisition ran) — absence would be a silent skip.
    assert!(hits > 0, "canary module missing from path values");
}

#[test]
fn scan_pid_json_needs_no_profile_or_bpf() {
    let f = Fixture::new();
    let module = f.module();
    let child = f.child(&module);
    let output = cli(&["scan", "--pid", &child.0.id().to_string(), "--json"]);
    assert!(matches!(output.status.code(), Some(0 | 3)));
    let doc = json(&output);
    assert_eq!(doc["schema_version"], "osslscope.discovery.v1");
    assert_eq!(doc["mode"], "snapshot");
    let process = &doc["processes"][0];
    assert_eq!(process["pid"], child.0.id());
    let hash = digest(&module);
    assert!(
        process["modules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["info"]["sha256"] == hash && m["info"]["kind"] == "provider_module")
    );
    redacted_discovery_json(&output, &f);
}
// Catches admitting non-executable data before module/read-budget charging.
// IN_ACCESS is an independent kernel oracle; its positive read control follows
// all discovery calls so fixture verification cannot mask a scanner read.
#[test]
fn non_executable_data_is_never_read_or_charged_as_a_module() {
    let f = Fixture::new();
    let module = f.module();
    let data = f.0.join("PRIVATE_CANARY_data");
    fs::File::create(&data)
        .unwrap()
        .set_len(8 * 1024 * 1024)
        .unwrap();
    let mut child = f.child_with_data(&module, Some(&data));
    let pid = child.0.id();
    let options = osslscope::inventory::SnapshotOptions {
        pids: vec![pid],
        ..Default::default()
    };
    let before = osslscope::inventory::snapshot(&options);
    let args = ["scan", "--pid", &pid.to_string(), "--json"];
    let before_cli = json(&cli(&args));
    // SAFETY: inotify_init1 returns an owned FD; path is a valid C string.
    let raw = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
    assert!(raw >= 0);
    let mut watch = unsafe { fs::File::from_raw_fd(raw) };
    let path = std::ffi::CString::new(data.as_os_str().as_bytes()).unwrap();
    assert!(
        unsafe { libc::inotify_add_watch(watch.as_raw_fd(), path.as_ptr(), libc::IN_ACCESS) } >= 0
    );
    child.0.stdin.as_mut().unwrap().write_all(b"m").unwrap();
    child.0.stdin.as_mut().unwrap().flush().unwrap();
    let mut ready = String::new();
    BufReader::new(child.0.stdout.as_mut().unwrap())
        .read_line(&mut ready)
        .unwrap();
    assert_eq!(ready, "ready\n");
    let after = osslscope::inventory::snapshot(&options);
    let output = cli(&args);
    let after_cli = json(&output);
    let mut events = [0u8; 4096];
    let observed = watch.read(&mut events);
    assert!(
        matches!(observed, Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock),
        "non-executable data was read: {observed:?}"
    );
    assert_eq!(
        before.totals.objects_attempted,
        after.totals.objects_attempted
    );
    assert_eq!(
        before.totals.objects_inspected,
        after.totals.objects_inspected
    );
    for field in ["objects_attempted", "objects_inspected"] {
        assert_eq!(before_cli["totals"][field], after_cli["totals"][field]);
    }
    // Procfs text can grow with the new VMA; the 8 MiB file must not be charged.
    assert!(after.totals.read_bytes.abs_diff(before.totals.read_bytes) < 65_536);
    assert!(
        after_cli["totals"]["read_bytes"]
            .as_u64()
            .unwrap()
            .abs_diff(before_cli["totals"]["read_bytes"].as_u64().unwrap())
            < 65_536
    );
    assert!(
        after
            .processes
            .iter()
            .any(|p| p.modules.iter().any(|m| m.info.sha256 == digest(&module)))
    );
    assert!(!f.0.join("PRIVATE_CANARY_executed").exists());
    redacted_discovery_json(&output, &f);
    let mut byte = [0];
    fs::File::open(&data)
        .unwrap()
        .read_exact(&mut byte)
        .unwrap();
    assert!(
        watch.read(&mut events).unwrap() > 0,
        "IN_ACCESS positive control failed"
    );
}

#[test]
fn inspect_module_is_passive_and_redacted() {
    let f = Fixture::new();
    let module = f.module();
    let output = cli(&["inspect", "--module", module.to_str().unwrap(), "--json"]);
    assert_eq!(output.status.code(), Some(0));
    let doc = json(&output);
    assert_eq!(doc["schema_version"], "osslscope.discovery.v1");
    assert_eq!(doc["mode"], "module");
    assert_eq!(doc["modules"][0]["kind"], "provider_module");
    assert_eq!(
        doc["modules"][0]["exports"],
        serde_json::json!(["ossl_provider_init"])
    );
    assert_eq!(doc["modules"][0]["sha256"], digest(&module));
    assert!(!f.0.join("PRIVATE_CANARY_executed").exists());
    redacted(&output, &f);
}
#[test]
fn invalid_selectors_fail_before_io() {
    for args in [
        vec!["inspect"],
        vec!["inspect", "--pid", "0"],
        vec!["scan", "--pid", "4294967296"],
        vec!["scan", "--pid", "-1"],
        vec!["inspect", "--pid", "1", "--pid", "2"],
        vec![
            "inspect",
            "--module",
            "/PRIVATE_CANARY_missing",
            "--pid",
            "1",
        ],
        vec!["inspect", "--module", "/PRIVATE_CANARY_missing", "--watch"],
        vec!["scan", "--cgroup"],
        vec!["scan", "--pid"],
    ] {
        let output = cli(&args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(output.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&output.stderr).contains("PRIVATE_CANARY"));
    }
}
#[test]
fn partial_scan_keeps_valid_pid() {
    let f = Fixture::new();
    let module = f.module();
    let child = f.child(&module);
    let output = cli(&[
        "scan",
        "--pid",
        &child.0.id().to_string(),
        "--pid",
        "2147483647",
        "--json",
    ]);
    assert_eq!(output.status.code(), Some(3));
    let doc = json(&output);
    assert!(
        doc["processes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["pid"] == child.0.id())
    );
    assert!(
        doc["gaps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["pid"] == 2147483647u32)
    );
}
#[test]
fn inventory_never_claims_execution() {
    let f = Fixture::new();
    let module = f.module();
    let child = f.child(&module);
    for args in [
        vec!["inspect", "--module", module.to_str().unwrap(), "--json"],
        vec!["inspect", "--pid", &child.0.id().to_string(), "--json"],
    ] {
        let output = cli(&args);
        let doc = json(&output);
        assert_eq!(doc["capabilities"]["execution"], "not_observed");
        assert_eq!(doc["capabilities"]["provider_activation"], "unknown");
        assert_eq!(doc["capabilities"]["provider_interfaces"], "unknown");
        assert!(doc.get("policy").is_none());
        assert!(doc.get("cbom").is_none());
    }
    let output = cli(&["inspect", "--module", module.to_str().unwrap()]);
    let human = String::from_utf8(output.stdout).unwrap();
    assert!(human.contains("do not prove activation or execution"));
}
#[test]
fn independent_modules_survive_unavailable_inputs() {
    let f = Fixture::new();
    let module = f.module();
    let missing = f.0.join("PRIVATE_CANARY_missing");
    let output = cli(&[
        "inspect",
        "--module",
        missing.to_str().unwrap(),
        "--module",
        module.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(output.status.code(), Some(3));
    let doc = json(&output);
    assert_eq!(doc["modules"].as_array().unwrap().len(), 1);
    assert_eq!(doc["errors"][0]["reason"], "unavailable");
    redacted(&output, &f);
    let output = cli(&["inspect", "--module", missing.to_str().unwrap(), "--json"]);
    assert_eq!(output.status.code(), Some(4));
    redacted(&output, &f);
    assert_eq!(
        cli(&["inspect", "--pid", "2147483647", "--json"])
            .status
            .code(),
        Some(4)
    );
}
#[test]
fn output_failure_is_exit_one() {
    let f = Fixture::new();
    let module = f.module();
    let output = Command::new(env!("CARGO_BIN_EXE_osslscope"))
        .args(["inspect", "--module", module.to_str().unwrap(), "--json"])
        .stdout(
            fs::OpenOptions::new()
                .write(true)
                .open("/dev/full")
                .unwrap(),
        )
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(!String::from_utf8_lossy(&output.stderr).contains("panicked"));
    redacted(&output, &f);
}
#[test]
fn discovery_help_is_supported() {
    for command in ["scan", "inspect"] {
        assert_eq!(cli(&[command, "--help"]).status.code(), Some(0));
    }
}

fn digest(path: &std::path::Path) -> String {
    Sha256::digest(fs::read(path).unwrap())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[test]
fn userns_target_map_files_refusal_carries_errno_and_actor() {
    // A process in a child user namespace keeps world-readable maps but
    // refuses map_files opens to the outside observer (EPERM): the exact
    // foreign-target split. Every identity gap for that target must name
    // the refusal errno and the refused actor — never a bare reason.
    if Command::new("unshare").arg("--help").output().is_err() {
        return;
    }
    let mut child = match Command::new("unshare")
        .args(["-U", "sleep", "60"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(child) => child,
        Err(_) => return,
    };
    let pid = child.id();
    // Bounded readiness poll: unshare enters the userns before execing
    // sleep, so a pre-exec probe can observe the refusal (or an open) on
    // unshare's own transient mappings and then race the exec transition.
    // Gate on post-exec stability — comm == sleep plus two consecutive
    // identical maps reads — before any probe result counts; poll the
    // rest. An opened entry past the gate is a definitive skip (the
    // environment allows the shape under test).
    enum Probe {
        Opened,
        Refused(i32),
        Transient,
    }
    let probe_once = || {
        if fs::read_to_string(format!("/proc/{pid}/comm")).ok()?.trim() != "sleep" {
            return Some(Probe::Transient);
        }
        let maps = fs::read_to_string(format!("/proc/{pid}/maps")).ok()?;
        let range = maps.lines().find_map(|line| {
            let mut fields = line.split_ascii_whitespace();
            let range = fields.next()?;
            fields.next()?;
            fields.next()?;
            fields.next()?;
            (fields.next()? != "0").then_some(range)
        })?;
        match fs::File::open(format!("/proc/{pid}/map_files/{range}")) {
            Ok(_) => Some(Probe::Opened),
            Err(e) => match e.raw_os_error() {
                Some(errno) if errno == libc::EPERM || errno == libc::EACCES => {
                    Some(Probe::Refused(errno))
                }
                _ => Some(Probe::Transient),
            },
        }
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut expected = None;
    let mut skipped = "child exited before the refusal established";
    let mut stable_maps: Option<String> = None;
    loop {
        if child.try_wait().unwrap_or(None).is_some() {
            break;
        }
        // Exec settles maps: identical consecutive reads plus comm sleep
        // prove the transition finished; anything else keeps polling.
        let maps_now = fs::read_to_string(format!("/proc/{pid}/maps")).ok();
        let settled = maps_now.is_some()
            && stable_maps
                .as_ref()
                .is_some_and(|last| Some(last) == maps_now.as_ref());
        stable_maps = maps_now;
        if !settled {
            if std::time::Instant::now() >= deadline {
                skipped = "maps never settled within 10s";
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
            continue;
        }
        match probe_once() {
            Some(Probe::Refused(errno)) => {
                expected = Some(errno);
                break;
            }
            Some(Probe::Opened) => {
                skipped = "environment opens foreign map_files; no refusal to pin";
                break;
            }
            _ => {
                stable_maps = None;
                if std::time::Instant::now() >= deadline {
                    skipped = "refusal never established within 10s";
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        }
    }
    let expected = match expected {
        Some(errno) => errno,
        None => {
            eprintln!("skip userns refusal pin: {skipped}");
            let _ = child.kill();
            let _ = child.wait();
            return;
        }
    };
    let out = cli(&["inspect", "--pid", &pid.to_string(), "--json"]);
    let _ = child.kill();
    let _ = child.wait();
    let doc = json(&out);
    let gaps = doc["gaps"].as_array().cloned().unwrap_or_default();
    let identity: Vec<_> = gaps
        .iter()
        .filter(|g| g["reason"] == "identity_unverified")
        .collect();
    assert!(
        !identity.is_empty(),
        "userns split must produce identity gaps: {doc}"
    );
    for gap in &identity {
        assert_eq!(
            gap["errno"], expected,
            "identity gap must name the refusal errno: {gap}"
        );
    }
    let actor = unsafe { libc::geteuid() };
    for gap in &identity {
        assert_eq!(
            gap["actor_euid"], actor,
            "identity gap must name the refused actor: {gap}"
        );
    }
}

#[test]
fn scan_help_names_exit_codes() {
    // Inventory emits 0/1/2/3/4 only (policy verdicts 10/11 are
    // unemittable here — same defect class as the provider table).
    for command in ["scan", "inspect"] {
        let out = cli(&[command, "--help"]);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("  exit 0:")
                && stdout.contains("  exit 1:")
                && stdout.contains("  exit 2:")
                && stdout.contains("  exit 3:")
                && stdout.contains("  exit 4:"),
            "{command} help must name emittable exits, got: {stdout}"
        );
        for unemittable in ["exit 10", "exit 11"] {
            assert!(
                !stdout.contains(unemittable),
                "{command} help must not list unemittable {unemittable}, got: {stdout}"
            );
        }
        assert!(
            stdout.contains("first run blocked?"),
            "{command} help must point first runs at doctor, got: {stdout}"
        );
    }
}

#[test]
fn dead_pid_inspect_exit4_names_reason_on_stderr() {
    // Deterministic exit 4: dead pid, JSON stdout still parses.
    let output = cli(&["inspect", "--pid", "2147483647", "--json"]);
    assert_eq!(output.status.code(), Some(4));
    let stderr = String::from_utf8_lossy(&output.stderr);
    let reasons: Vec<&str> = stderr
        .lines()
        .filter(|l| l.contains("osslscope discovery:"))
        .collect();
    assert_eq!(reasons.len(), 1, "exactly one stderr reason, got: {stderr}");
    assert!(
        reasons[0].contains("unavailable") && reasons[0].contains("process_unavailable"),
        "reason names the dead-target class, got: {stderr}"
    );
    let doc = json(&output);
    assert!(
        doc.get("processes").is_some(),
        "stdout JSON still parses, got: {}",
        String::from_utf8_lossy(&output.stdout)
    );
}

#[test]
fn human_scan_with_gaps_never_claims_blindness() {
    // Unprivileged sleep scan carries gaps: absence stays
    // inconclusive, so the boundary must stay silent (fail closed).
    // Under root the scan verifies clean and the presence test owns
    // the assertion instead.
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("SKIP: absence needs an unprivileged gap fixture");
        return;
    }
    let mut child = Command::new("sleep").arg("30").spawn().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(500));
    let pid = child.id().to_string();
    // The silence property holds at every verbosity level; the
    // grouped block the old assertion pinned now renders at -v+.
    for extra in [&[] as &[&str], &["-v"], &["-vv"]] {
        let mut args = vec!["scan", "--pid", pid.as_str()];
        args.extend(extra.iter().copied());
        let output = cli(&args);
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(
            text.contains("gaps: ") && !text.contains("gaps: 0"),
            "fixture precondition: gaps present, got: {text}"
        );
        assert!(
            !text.contains("blindness:"),
            "no absence claim under gaps, got: {text}"
        );
    }
    child.kill().unwrap();
}

/// G4 U2a: every discovery argument error names the offending
/// token (flag name, option name, or positional role) — never
/// the byte-identical generic line. Exit stays 2, stdout stays
/// empty, and user-supplied VALUES stay out of diagnostics
/// (canary rule: only flag-shaped tokens name themselves).
#[test]
fn g4_u2a_discovery_errors_name_the_offending_token() {
    for (args, needle) in [
        (vec!["scan", "--bogus-flag"], "unknown flag --bogus-flag"),
        (vec!["scan", "--pid"], "--pid needs a value"),
        (
            vec!["scan", "--pid", "notanumber"],
            "invalid value for --pid",
        ),
        (vec!["scan", "--pid", "0"], "invalid value for --pid"),
        (vec!["scan", "--pid", "-1"], "invalid value for --pid"),
        (
            vec!["scan", "--pid", "4294967296"],
            "invalid value for --pid",
        ),
        (vec!["scan", "--pid", ""], "invalid value for --pid"),
        (
            vec!["scan", "extra-positional"],
            "unexpected positional argument",
        ),
        (
            vec!["scan", "--interval", "1", "--pid", "1"],
            "--interval needs --watch",
        ),
        (
            vec!["scan", "--watch", "--duration", "abc"],
            "invalid value for --duration",
        ),
        (vec!["scan", "-q"], "unknown flag -q"),
        (vec!["inspect"], "inspect needs --pid PID or --module PATH"),
        (
            vec!["inspect", "--pid", "1", "--pid", "2"],
            "inspect needs exactly one of --pid PID | --module PATH",
        ),
    ] {
        let output = cli(&args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(needle), "{args:?} stderr was: {stderr}");
        assert!(
            stderr.contains("(see scan --help or inspect --help)"),
            "{args:?} keeps the help pointer, stderr was: {stderr}"
        );
    }
    // Values never echo — even flag-shaped ones in value position.
    for (args, secret) in [
        (vec!["scan", "--pid", "notanumber"], "notanumber"),
        (vec!["scan", "extra-positional"], "extra-positional"),
        (vec!["scan", "--watch", "--duration", "abc"], "abc"),
        (vec!["scan", "--pid", "4294967296"], "4294967296"),
    ] {
        let output = cli(&args);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !stderr.contains(secret),
            "{args:?} echoed its value: {stderr}"
        );
    }
}

/// G4 U2b: `scan --module` on a path-shaped spelling that does
/// not exist reports the missing PATH — the hash-vs-path
/// diagnosis is kept for bare (separator-free) spellings only.
/// Exit stays 4 on both.
#[test]
fn g4_u2b_missing_module_path_is_not_diagnosed_as_hash() {
    let output = cli(&["scan", "--module", "deadbeef"]);
    assert_eq!(output.status.code(), Some(4));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("takes a file PATH, not a hash"),
        "bare spelling keeps the hash diagnosis, stderr was: {stderr}"
    );
    let output = cli(&["scan", "--module", "/nonexistent-g4-u2b/libcrypto.so.3"]);
    assert_eq!(output.status.code(), Some(4));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("not a hash"),
        "path-shaped spelling must not get the hash diagnosis: {stderr}"
    );
    assert!(
        stderr.contains("could not be opened"),
        "path-shaped spelling names the PATH: {stderr}"
    );
}

#[test]
fn human_scan_states_blindness_when_verified() {
    // Root-only presence: a verified gap-free scan of a crypto-free
    // target states the boundary.
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("SKIP: verified scan needs root");
        return;
    }
    let mut child = Command::new("sleep").arg("30").spawn().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(500));
    let output = cli(&["scan", "--pid", &child.id().to_string()]);
    child.kill().unwrap();
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(
        text.contains("blindness: no-mapped-openssl"),
        "blindness boundary stated, got: {text}"
    );
}

// Emit SystemTap notes with the assembler: no system sdt.h or tracing required.
fn sdt(provider: &str, name: &str) -> String {
    format!(
        r#"
        ".long 8, 2f-1f, 3\n"
        ".asciz \"stapsdt\"\n"
        "1: .quad 0,0,0\n"
        ".asciz \"{provider}\", \"{name}\", \"PRIVATE_CANARY_args\"\n"
        "2: .balign 4\n"
        "#
    )
}

fn noted(f: &Fixture, name: &str, notes: &str) -> PathBuf {
    f.build(
        name,
        &format!(
            r#"
            int OSSL_provider_init(void) {{ return 1; }}
            __asm__(".pushsection .note.stapsdt,\"\",@note\n"
                    ".balign 4\n"
                    {notes}
                    ".popsection\n");
            "#
        ),
        true,
    )
}

#[test]
fn usdt_inspection_preserves_v1_and_joins_notes_only_to_their_own_digest() {
    let f = Fixture::new();
    let plain = f.module();
    let unrelated = sdt("crypto_auditing_extra", "data") + &sdt("crypto_auditing", "data_extra");
    let other = noted(&f, "other", &unrelated);
    let known = noted(&f, "known", &(unrelated + &sdt("crypto_auditing", "data")));
    let mut args = vec!["inspect", "--json"];
    for path in [&known, &other, &plain, &known] {
        args.extend(["--module", path.to_str().unwrap()]);
    }
    let old = cli(&args);
    assert!(old.status.success());
    args.push("--usdt");
    let output = cli(&args);
    assert!(output.status.success(), "{output:?}");
    let doc = json(&output);
    assert_eq!(doc["schema_version"], "osslscope.discovery.usdt.v1");
    assert_eq!(doc["inventory"], json(&old));
    assert_eq!(
        doc["inventory"]["capabilities"]["execution"],
        "not_observed"
    );
    let statuses = &doc["crypto_auditing_usdt_by_sha256"];
    assert_eq!(statuses.as_object().unwrap().len(), 3);
    assert_eq!(statuses[digest(&known)], "present");
    assert_eq!(statuses[digest(&other)], "none_found");
    assert_eq!(statuses[digest(&plain)], "none_found");
    redacted(&output, &f);
    assert!(!f.0.join("PRIVATE_CANARY_executed").exists());

    let human = cli(&["inspect", "--module", known.to_str().unwrap(), "--usdt"]);
    let text = String::from_utf8(human.stdout).unwrap();
    assert!(text.contains("crypto_auditing_usdt=present"), "{text}");
    assert!(text.contains("not activity or coverage"), "{text}");
    assert!(!text.contains("PRIVATE_CANARY_args"));
}

#[test]
fn usdt_recognizes_each_basic_and_extended_name_but_not_lookalikes() {
    let f = Fixture::new();
    for name in [
        "new_context",
        "release_context",
        "word_data",
        "string_data",
        "blob_data",
        "new_context_with_data",
        "data",
    ] {
        let path = noted(&f, name, &sdt("crypto_auditing", name));
        let out = cli(&[
            "inspect",
            "--usdt",
            "--json",
            "--module",
            path.to_str().unwrap(),
        ]);
        assert!(out.status.success(), "{out:?}");
        assert_eq!(
            json(&out)["crypto_auditing_usdt_by_sha256"][digest(&path)],
            "present",
            "{name}"
        );
    }
    let note = sdt("crypto_auditing", "data");
    let other = noted(
        &f,
        "wrong",
        &(note.replace("stapsdt", "notasdt") + &note.replace("1f, 3", "1f, 4")),
    );
    let out = cli(&[
        "inspect",
        "--usdt",
        "--json",
        "--module",
        other.to_str().unwrap(),
    ]);
    assert_eq!(
        json(&out)["crypto_auditing_usdt_by_sha256"][digest(&other)],
        "none_found"
    );
}

#[test]
fn usdt_incomplete_notes_are_unknown_and_unreadable_inputs_keep_their_errors() {
    let f = Fixture::new();
    let good = sdt("crypto_auditing", "word_data");
    let stripped = noted(&f, "no-sections", &good);
    let mut bytes = fs::read(&stripped).unwrap();
    // ELF64 fixture: remove section-table access while preserving program headers.
    bytes[40..48].fill(0);
    bytes[60..64].fill(0);
    fs::write(&stripped, bytes).unwrap();
    let files = [
        stripped,
        noted(&f, "truncated", &(good.clone() + r#"".long 8, 64, 3\n""#)),
        // Exclude the last string terminator from the descriptor.
        noted(&f, "unterminated", &good.replace("2f-1f", "2f-1f-1")),
        noted(&f, "too-many", r#"".rept 4097\n.long 0,0,0\n.endr\n""#),
        // One valid, unrelated record: only the byte limit should stop it.
        noted(
            &f,
            "over-budget",
            r#"".long 8, 1048576, 3\n.asciz \"foreign\"\n.zero 1048576\n""#,
        ),
    ];
    let mut args = vec![
        "inspect",
        "--json",
        "--usdt",
        "--module",
        "/PRIVATE_CANARY_missing_usdt",
    ];
    for file in &files {
        args.extend(["--module", file.to_str().unwrap()]);
    }
    let out = cli(&args);
    assert_eq!(out.status.code(), Some(3), "{out:?}");
    let doc = json(&out);
    assert_eq!(doc["inventory"]["errors"][0]["reason"], "unavailable");
    assert_eq!(doc["inventory"]["errors"][0]["input_index"], 0);
    let statuses = &doc["crypto_auditing_usdt_by_sha256"];
    assert_eq!(statuses.as_object().unwrap().len(), files.len());
    for path in files {
        assert_eq!(statuses[digest(&path)], "unknown", "{path:?}");
    }
    redacted(&out, &f);
}

#[test]
fn usdt_mapped_inventory_only_exports_final_selected_objects() {
    let f = Fixture::new();
    let module = noted(&f, "mapped", &sdt("crypto_auditing", "new_context"));
    let child = f.child(&module);
    let pid = child.0.id().to_string();
    for args in [
        vec![
            "scan",
            "--pid",
            &pid,
            "--module",
            module.to_str().unwrap(),
            "--usdt",
            "--json",
        ],
        vec!["inspect", "--pid", &pid, "--usdt", "--json"],
    ] {
        let out = cli(&args);
        assert!(matches!(out.status.code(), Some(0 | 3)), "{out:?}");
        let doc = json(&out);
        let modules = doc["inventory"]["processes"][0]["modules"]
            .as_array()
            .unwrap();
        let statuses = &doc["crypto_auditing_usdt_by_sha256"];
        assert_eq!(statuses[digest(&module)], "present");
        assert_eq!(statuses.as_object().unwrap().len(), modules.len());
        assert_eq!(
            doc["inventory"]["processes"][0]["execution"],
            "not_observed"
        );
        assert!(!String::from_utf8_lossy(&out.stdout).contains("PRIVATE_CANARY_args"));
    }
}

#[test]
fn usdt_is_passive_and_snapshot_only() {
    for flags in [
        vec!["--usdt", "--usdt"],
        vec!["--watch", "--usdt"],
        vec!["--usdt", "--observe-providers"],
        vec!["--watch", "--observe-crypto", "--usdt"],
    ] {
        let mut args = vec!["scan", "--pid", "2147483647"];
        args.extend(flags);
        let out = cli(&args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(out.stdout.is_empty());
    }
}
