// SPDX-License-Identifier: GPL-3.0-or-later
//! Procfs discovery keeps raw mapping text private and never follows a locator
//! as execution evidence. No producer bootstrap or target-memory dependency.

use super::{
    Capabilities, CaptureClock, Gap, GapReason, IdentityAvailability, IdentityStatus,
    InventoryState, LocatorKind, MapsSource, MapsSpelling, MapsVerification, ModuleInfo,
    ModuleRecord, NamespaceId, NamespaceIds, ObjectKind, ObservationState, OtherCounts,
    PathUnavailableReason, ProcessRecord, Scope, ScopeRecord, Snapshot, SnapshotMode,
    SnapshotOptions, VerifiedPath, WorkTotals, backing, elf, resolve,
};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{CString, OsStr};
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read as _};
use std::os::fd::{AsRawFd as _, FromRawFd as _};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

/// Never-cancelled flag for entry points that pass no cancel
/// token: the old `snapshot*` names delegate to the
/// `*_with_cancel` variants with this (v0.6.0 signals, Task 2).
static NEVER_CANCELLED: AtomicBool = AtomicBool::new(false);

#[derive(Debug, PartialEq, Eq)]
struct Mapping<'a> {
    start: u64,
    end: u64,
    device: u64,
    inode: u64,
    executable: bool,
    path: &'a [u8],
}
impl Mapping<'_> {
    fn map_name(&self) -> String {
        // Kernel map_files entries use unpadded lowercase hexadecimal.
        format!("{:x}-{:x}", self.start, self.end)
    }
}

fn parse_line(line: &[u8]) -> Result<Mapping<'_>, GapReason> {
    let bad = GapReason::MalformedMaps;
    if line.contains(&0) {
        return Err(bad);
    }
    let mut rest = line;
    let mut token = || {
        rest = rest.trim_ascii_start();
        let end = rest
            .iter()
            .position(u8::is_ascii_whitespace)
            .unwrap_or(rest.len());
        let value = &rest[..end];
        rest = &rest[end..];
        value
    };
    let range = token();
    let permissions = token();
    let offset = token();
    let device = token();
    let inode = token();
    let path = rest.trim_ascii_start();
    let (start, end) = split_once(range, b'-').ok_or(bad)?;
    let start = number(start, 16).ok_or(bad)?;
    let end = number(end, 16).ok_or(bad)?;
    if start >= end
        || permissions.len() != 4
        || !matches!(permissions[0], b'r' | b'-')
        || !matches!(permissions[1], b'w' | b'-')
        || !matches!(permissions[2], b'x' | b'-')
        || !matches!(permissions[3], b'p' | b's')
        || number(offset, 16).is_none()
    {
        return Err(bad);
    }
    let (major, minor) = split_once(device, b':').ok_or(bad)?;
    let major = u32::try_from(number(major, 16).ok_or(bad)?).map_err(|_| bad)?;
    let minor = u32::try_from(number(minor, 16).ok_or(bad)?).map_err(|_| bad)?;
    Ok(Mapping {
        start,
        end,
        device: libc::makedev(major, minor),
        inode: number(inode, 10).ok_or(bad)?,
        executable: permissions[2] == b'x',
        path,
    })
}
fn split_once(bytes: &[u8], separator: u8) -> Option<(&[u8], &[u8])> {
    let at = bytes.iter().position(|b| *b == separator)?;
    Some((&bytes[..at], &bytes[at + 1..]))
}
fn number(bytes: &[u8], radix: u32) -> Option<u64> {
    // No sign, whitespace, prefix or empty numeric fields.
    if bytes.is_empty() || !bytes.iter().all(|b| (*b as char).is_digit(radix)) {
        return None;
    }
    u64::from_str_radix(std::str::from_utf8(bytes).ok()?, radix).ok()
}

struct Process {
    directory: File,
    pidfd: File,
    starttime: u64,
}
/// Preserve only permission-denial provenance (v0.6.0 P0-6): the
/// privilege hint fires on actual EPERM/EACCES, so only those cross
/// from a refused open into the gap record. Every other errno
/// (ENOENT for a dead pid, ESRCH, ...) stays a bare gap —
/// byte-identical to before, never a synthesized denial.
fn perm_errno(error: &io::Error) -> Option<i32> {
    match error.raw_os_error() {
        Some(errno) if errno == libc::EPERM || errno == libc::EACCES => Some(errno),
        _ => None,
    }
}
impl Process {
    fn open(pid: u32, work: &mut Work<'_>) -> Result<Self, (GapReason, Option<i32>)> {
        if pid == 0 || pid > i32::MAX as u32 {
            return Err((GapReason::ProcessUnavailable, None));
        }
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(format!("/proc/{pid}"))
            .map_err(|error| (GapReason::ProcessUnavailable, perm_errno(&error)))?;
        let starttime = starttime(&directory, work)?;
        // SAFETY: pidfd_open receives a positive PID and flags zero. A
        // successful descriptor transfers ownership once to File.
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) };
        if raw < 0 {
            let errno = perm_errno(&io::Error::last_os_error());
            return Err((GapReason::ProcessUnavailable, errno));
        }
        let process = Self {
            directory,
            pidfd: unsafe { File::from_raw_fd(raw as i32) },
            starttime,
        };
        process.validate(work)?;
        Ok(process)
    }
    fn validate(&self, work: &mut Work<'_>) -> Result<(), (GapReason, Option<i32>)> {
        work.deadline().map_err(|reason| (reason, None))?;
        self.live().map_err(|reason| (reason, None))?;
        if starttime(&self.directory, work)? != self.starttime {
            return Err((GapReason::Changed, None));
        }
        // The stat read itself may race exit. Poll the actual held pidfd again.
        self.live().map_err(|reason| (reason, None))
    }
    fn live(&self) -> Result<(), GapReason> {
        let mut poll = libc::pollfd {
            fd: self.pidfd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one initialized pollfd, zero timeout; this never signals.
        let result = unsafe { libc::poll(&mut poll, 1, 0) };
        if result != 0 || poll.revents != 0 {
            return Err(GapReason::ProcessUnavailable);
        }
        Ok(())
    }
}
pub(super) fn open_at(directory: &File, name: &[u8]) -> io::Result<File> {
    let name = CString::new(name).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    // SAFETY: directory/name remain live; the returned FD is owned exactly
    // once. Nonblocking prevents FIFO open from waiting for a writer.
    let raw = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_NOCTTY,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(raw) })
}
fn starttime(directory: &File, work: &mut Work<'_>) -> Result<u64, (GapReason, Option<i32>)> {
    let file = open_at(directory, b"stat")
        .map_err(|error| (GapReason::ProcessUnavailable, perm_errno(&error)))?;
    let bytes = work.read(file, 65_536).map_err(|reason| (reason, None))?;
    // comm can contain spaces and ')': only the last ')' delimits it.
    let end = bytes
        .iter()
        .rposition(|b| *b == b')')
        .ok_or((GapReason::ProcessUnavailable, None))?;
    let start = bytes[end + 1..]
        .split(u8::is_ascii_whitespace)
        .filter(|b| !b.is_empty())
        .nth(19)
        .and_then(|value| number(value, 10))
        .ok_or((GapReason::ProcessUnavailable, None))?;
    Ok(start)
}

/// Establishment-time incarnation bracket (v0.6.0 D3): a direct
/// starttime and mount-namespace read WITHOUT a `Work` budget — the
/// container arm has a fixed signature with no caller budget to
/// charge. Bounded single reads (same 64 KiB `stat` cap as
/// `Work::read`); `None` fails the arm closed. Parsing mirrors
/// `starttime` (comm may contain spaces and `)` — only the last `)`
/// delimits it).
pub(super) fn incarnation_direct(directory: &File) -> Option<(u64, NamespaceId)> {
    let file = open_at(directory, b"stat").ok()?;
    let mut bytes = Vec::new();
    (&file).take(65_537).read_to_end(&mut bytes).ok()?;
    if bytes.len() > 65_536 {
        return None;
    }
    let end = bytes.iter().rposition(|b| *b == b')')?;
    let starttime = bytes[end + 1..]
        .split(u8::is_ascii_whitespace)
        .filter(|b| !b.is_empty())
        .nth(19)
        .and_then(|value| number(value, 10))?;
    let namespace = open_at(directory, b"ns/mnt").ok()?;
    let metadata = namespace.metadata().ok()?;
    Some((
        starttime,
        NamespaceId {
            device: metadata.dev(),
            inode: metadata.ino(),
        },
    ))
}

/// v0.6.0 D2 process identity: `comm` + `exe` sampled through the
/// already-held `/proc/PID` dir, bounded, nullable, and finitely
/// statused. `comm` truncates at 64 bytes (`TooLong` when the 65th
/// byte is present), trims trailing NUL/newline, and sanitizes
/// display controls; `exe` readlinks at most 4096 bytes verbatim
/// (sampled spelling, never proof). Both reads are bracketed by
/// the incarnation: when the post-read starttime moved — or can no
/// longer be read — both facts report `Changed` with no value, so
/// bytes from another incarnation are never attributed. `exe` is
/// additionally continuity-bracketed: `execve` changes the
/// spelling without changing starttime, so a re-sample must
/// agree with the sample or `exe` reports `Changed` with no
/// value. IO refusal reports `Unreadable`, never an error:
/// unavailable identity degrades the record, never the
/// inventory. Never reads `cmdline`: argv stays redacted.
pub(crate) fn read_comm_exe(
    dir: &File,
    starttime_before: u64,
) -> (
    Option<String>,
    IdentityAvailability,
    Option<String>,
    IdentityAvailability,
) {
    const COMM_BOUND: usize = 64;
    const EXE_BOUND: usize = 4096;
    let (comm, comm_status) = match open_at(dir, b"comm") {
        Ok(file) => {
            let mut bytes = Vec::new();
            match (&file)
                .take((COMM_BOUND + 1) as u64)
                .read_to_end(&mut bytes)
            {
                Ok(_) => {
                    let truncated = bytes.len() > COMM_BOUND;
                    bytes.truncate(COMM_BOUND);
                    while bytes.last().is_some_and(|b| *b == b'\n' || *b == 0) {
                        bytes.pop();
                    }
                    let text = crate::report::safe_display(&String::from_utf8_lossy(&bytes));
                    if text.is_empty() {
                        (None, IdentityAvailability::Unreadable)
                    } else if truncated {
                        (Some(text), IdentityAvailability::TooLong)
                    } else {
                        (Some(text), IdentityAvailability::Available)
                    }
                }
                Err(_) => (None, IdentityAvailability::Unreadable),
            }
        }
        Err(_) => (None, IdentityAvailability::Unreadable),
    };
    let sample_exe = || {
        (|| {
            let name = CString::new("exe").ok()?;
            let mut bytes = vec![0u8; EXE_BOUND + 1];
            // SAFETY: dirfd and the output buffer stay live for the
            // call; readlinkat writes at most bufsiz bytes and its
            // return length (not NUL-termination) delimits them.
            let len = unsafe {
                libc::readlinkat(
                    dir.as_raw_fd(),
                    name.as_ptr(),
                    bytes.as_mut_ptr().cast(),
                    bytes.len(),
                )
            };
            let len = usize::try_from(len).ok()?;
            if len > bytes.len() {
                return None;
            }
            let truncated = len > EXE_BOUND;
            bytes.truncate(len.min(EXE_BOUND));
            let text = String::from_utf8_lossy(&bytes).into_owned();
            if text.is_empty() {
                Some((None, IdentityAvailability::Unreadable))
            } else if truncated {
                Some((Some(text), IdentityAvailability::TooLong))
            } else {
                Some((Some(text), IdentityAvailability::Available))
            }
        })()
        .unwrap_or((None, IdentityAvailability::Unreadable))
    };
    let (exe, exe_status) = sample_exe();
    // Deterministic exec-test seam: fires between the exe sample
    // and the continuity re-sample below.
    resolve::fire_hook(resolve::HookEvent::AfterExeSample);
    let (exe_again, exe_again_status) = sample_exe();
    // Incarnation bracket: attribute nothing sampled across a
    // recycle. Modules acquired around this call are kept by the
    // caller regardless (identity never discards inventory).
    if incarnation_direct(dir).is_none_or(|(after, _)| after != starttime_before) {
        return (
            None,
            IdentityAvailability::Changed,
            None,
            IdentityAvailability::Changed,
        );
    }
    // Exe-continuity bracket (F2): `execve` changes exe without
    // changing starttime, so the incarnation bracket above cannot
    // catch it. The sampled spelling must survive to the
    // re-sample; any difference — spelling or availability —
    // reports `Changed` with no value, never the stale sample.
    // (Spelling is the emitted fact, so bracketing the spelling
    // is exact; an fstat-identity comparison would add nothing —
    // `readlink` succeeds where `open` is refused — and a
    // same-spelling exec keeps the emitted fact correct.)
    let (exe, exe_status) = if (exe.as_ref(), exe_status) == (exe_again.as_ref(), exe_again_status)
    {
        (exe, exe_status)
    } else {
        (None, IdentityAvailability::Changed)
    };
    (comm, comm_status, exe, exe_status)
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Fingerprint {
    dev: u64,
    ino: u64,
    size: u64,
    mode: u32,
    nlink: u64,
    mtime: i64,
    mtime_nsec: i64,
    ctime: i64,
    ctime_nsec: i64,
}
impl From<&Metadata> for Fingerprint {
    fn from(m: &Metadata) -> Self {
        Self {
            dev: m.dev(),
            ino: m.ino(),
            size: m.len(),
            mode: m.mode(),
            nlink: m.nlink(),
            mtime: m.mtime(),
            mtime_nsec: m.mtime_nsec(),
            ctime: m.ctime(),
            ctime_nsec: m.ctime_nsec(),
        }
    }
}
struct Cached {
    _memory: Option<crate::observation_memory::MemoryLease>,
    // Keep the inode alive across reuse; an inode number cannot be recycled
    // underneath this cache simply because a mapped pathname was unlinked.
    file: File,
    info: Result<ModuleInfo, GapReason>,
    seen: bool,
    /// Host locator PROVEN at acquisition (constrained direct
    /// open plus identity match — T5 `--resolve-paths` rule 3),
    /// retained with the verifying FD. `None` unless the flag was
    /// on at acquisition AND a permissible pathname was proven.
    locator: Option<PathBuf>,
    /// Provenance of `locator` (v0.6.0 D3): `HostDirect` unless the
    /// container arm proved a layer or root-anchored spelling.
    /// Meaningful only when `locator.is_some()`.
    locator_kind: LocatorKind,
}

/// Cache identity: native fingerprint plus the association's witnessed page
/// (`None` on the direct path). Two layers sharing one rendered identity
/// never share one cache entry.
type CacheKey = (Fingerprint, Option<u64>);

/// Metadata and retained descriptors only; no mapped bytes or history.
#[derive(Default)]
pub(super) struct ScanState {
    pub(super) memory: Option<crate::observation_memory::MemoryPool>,
    pub(super) records_memory: Vec<crate::observation_memory::MemoryLease>,
    /// Run-shared parsed-object cache (F8d restoration): the scan
    /// prefills export-bearing parses while the pool is idle so
    /// later sessions under contention hit instead of re-parsing.
    /// Pure optimization; `None` keeps legacy uncached behavior.
    pub(super) parsed_cache: Option<Rc<RefCell<crate::provider_observation::objects::ParseCache>>>,
    cache: BTreeMap<CacheKey, Cached>,
    cursor: Option<u32>,
}
struct Work<'a> {
    records_memory: Vec<crate::observation_memory::MemoryLease>,
    memory: Option<crate::observation_memory::MemoryPool>,
    options: &'a SnapshotOptions,
    usdt: Option<&'a mut super::usdt::Index>,
    include_other: bool,
    /// Cooperative cancel token (v0.6.0 signals): checked
    /// between objects, between read chunks (codex F3 closes
    /// parked T2 M1) and after every EINTR; a set flag ends
    /// acquisition early with the same Deadline gap a timeout
    /// produces. Never-cancelled for callers that pass none.
    cancel: &'a AtomicBool,
    started: Instant,
    totals: WorkTotals,
    gaps: BTreeSet<Gap>,
    cache: BTreeMap<CacheKey, Cached>,
    /// Precise limit cause of the most recent backing-budget refusal, if any.
    /// Lets the backing caller report Deadline/ReadLimit instead of a generic
    /// evidence gap. Taken (cleared) by the caller after each backing call.
    backing_limit: Option<GapReason>,
    /// Per-snapshot render capabilities (T5 `--resolve-paths` rule 3),
    /// materialized AFTER all machine acquisition (external F3 —
    /// retained dups must not consume FDs needed by later
    /// inventory opens), moved into the Snapshot at the end.
    sidecar: resolve::ResolveSidecar,
    /// Deferred staging keys (cache key + machine-record identity),
    /// recorded during the loop, drained at materialization.
    resolve_staged: Vec<(CacheKey, (u64, u64))>,
    /// Dedicated resolve-staging byte budget (external F3 —
    /// retained locator bytes charge here, never the shared
    /// record pools, so the flag cannot change machine records).
    resolve_bytes: usize,
    /// Run-shared parsed-object cache handle (F8d restoration),
    /// threaded per snapshot from the persistent scan state.
    parsed_cache: Option<Rc<RefCell<crate::provider_observation::objects::ParseCache>>>,
    /// Prefill parses attempted this snapshot (miss-budget: at most
    /// four files per tick; fresh `Work` per snapshot resets it).
    prefill_used: usize,
}

/// Inventory half of ER-5E-I2: backing IO and buffers charge the same read
/// totals, shared pool and deadline the procfs reads use.
impl backing::BackingBudget for Work<'_> {
    fn checkpoint(&mut self) -> Result<(), backing::BackingError> {
        self.deadline().map_err(|_| {
            self.backing_limit = Some(GapReason::Deadline);
            backing::BackingError::Unavailable
        })
    }
    fn allow_read(&mut self, want: usize) -> Result<usize, backing::BackingError> {
        let remaining = self.remaining();
        if remaining == 0 {
            self.backing_limit = Some(GapReason::ReadLimit);
            return Err(backing::BackingError::Unavailable);
        }
        Ok(want
            .max(1)
            .min(usize::try_from(remaining).unwrap_or(usize::MAX)))
    }
    fn commit_read(&mut self, bytes: u64) -> Result<(), backing::BackingError> {
        self.totals.read_bytes += bytes;
        Ok(())
    }
    fn reserve_state(
        &mut self,
        bytes: usize,
    ) -> Result<backing::BackingLease, backing::BackingError> {
        match &self.memory {
            Some(pool) => pool
                .reserve(bytes)
                .map(backing::BackingLease::Pool)
                .ok_or_else(|| {
                    self.backing_limit = Some(GapReason::ReadLimit);
                    backing::BackingError::Unavailable
                }),
            None => Ok(backing::BackingLease::Uncharged),
        }
    }
}
struct ReadBuffer {
    bytes: Vec<u8>,
    _memory: Vec<crate::observation_memory::MemoryLease>,
}
impl std::ops::Deref for ReadBuffer {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.bytes
    }
}
impl PartialEq for ReadBuffer {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}
impl Work<'_> {
    fn reserve_record(&mut self, bytes: usize) -> Result<(), GapReason> {
        if let Some(pool) = &self.memory {
            self.records_memory
                .push(pool.reserve(bytes + 64).ok_or(GapReason::ReadLimit)?);
        }
        Ok(())
    }

    /// Charge retained resolve-staging bytes against the DEDICATED
    /// resolve budget (external F3 isolation — never shared pools).
    /// `false` = budget exhausted, skip the row (render
    /// `(unavailable)`); machine records are unaffected either way.
    fn charge_resolve(&mut self, bytes: usize) -> bool {
        let Some(total) = self.resolve_bytes.checked_add(bytes) else {
            return false;
        };
        if total > resolve::RESOLVE_BUDGET_BYTES {
            return false;
        }
        self.resolve_bytes = total;
        true
    }
    fn deadline(&self) -> Result<(), GapReason> {
        if self.started.elapsed() >= self.options.limits.timeout {
            Err(GapReason::Deadline)
        } else {
            Ok(())
        }
    }
    fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }
    fn gap(&mut self, pid: Option<u32>, mapping: Option<&Mapping<'_>>, reason: GapReason) {
        self.gap_full(pid, mapping, reason, None, None);
    }
    /// Record a refusal gap: the backing open failed with `errno`, so the
    /// observer that was refused is part of the record. A gap without a
    /// refused open keeps the historical bare shape.
    fn gap_errno(
        &mut self,
        pid: Option<u32>,
        mapping: Option<&Mapping<'_>>,
        reason: GapReason,
        errno: Option<i32>,
    ) {
        // SAFETY: geteuid has no preconditions and cannot fail.
        let actor = errno.map(|_| unsafe { libc::geteuid() });
        self.gap_full(pid, mapping, reason, errno, actor);
    }
    fn gap_full(
        &mut self,
        pid: Option<u32>,
        mapping: Option<&Mapping<'_>>,
        reason: GapReason,
        errno: Option<i32>,
        actor_euid: Option<u32>,
    ) {
        if self.reserve_record(256).is_err() {
            self.gaps.insert(Gap {
                pid: None,
                device: None,
                inode: None,
                reason: GapReason::ReadLimit,
                errno: None,
                actor_euid: None,
            });
            return;
        }
        self.gaps.insert(Gap {
            pid,
            device: mapping.map(|m| m.device),
            inode: mapping.map(|m| m.inode),
            reason,
            errno,
            actor_euid,
        });
    }
    fn remaining(&self) -> u64 {
        self.options
            .limits
            .max_read_bytes
            .saturating_sub(self.totals.read_bytes)
    }
    fn read(&mut self, mut file: File, maximum: usize) -> Result<ReadBuffer, GapReason> {
        // Between-objects cancel check: a cancelled scan finishes
        // early with the same Deadline gap a timeout produces.
        if self.cancelled() {
            return Err(GapReason::Deadline);
        }
        let mut bytes = Vec::new();
        let mut leases = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            self.deadline()?;
            // Codex F3 (parked T2 M1): cancellation inside an
            // in-flight object read — between chunks, not just at
            // entry — ends the read with the same Deadline gap a
            // timeout produces.
            if self.cancelled() {
                return Err(GapReason::Deadline);
            }
            let remaining = self.remaining();
            if remaining == 0 {
                return Err(GapReason::ReadLimit);
            }
            // Probe one byte beyond the per-file cap, without over-allocation.
            let allowed = maximum.saturating_sub(bytes.len()).saturating_add(1);
            let count = allowed
                .min(chunk.len())
                .min(usize::try_from(remaining).unwrap_or(usize::MAX));
            let read = match file.read(&mut chunk[..count]) {
                // EINTR checks cancel before retry: a signal that
                // cancelled the scan ends the read; any other
                // interruption retries as before.
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                    if self.cancelled() {
                        return Err(GapReason::Deadline);
                    }
                    continue;
                }
                Err(_) => return Err(GapReason::Unavailable),
                Ok(read) => read,
            };
            self.totals.read_bytes += read as u64;
            if read == 0 {
                return Ok(ReadBuffer {
                    bytes,
                    _memory: leases,
                });
            }
            if read > maximum.saturating_sub(bytes.len()) {
                return Err(GapReason::ReadLimit);
            }
            if let Some(pool) = &self.memory {
                leases.push(pool.reserve(read * 2 + 64).ok_or(GapReason::ReadLimit)?);
            }
            bytes
                .try_reserve_exact(read)
                .map_err(|_| GapReason::ReadLimit)?;
            bytes.extend_from_slice(&chunk[..read]);
        }
    }
    /// Scan-time prefill (F8d restoration): parse one
    /// export-bearing file into the run-shared cache while the
    /// pool is idle (the scan runs before sessions open, so this
    /// first-sight parse fits where a contended re-parse would
    /// not). At most four files per snapshot (miss-budget); the
    /// descriptor reads from offset zero without moving the
    /// cursor, so this reuses the just-inspected bytes
    /// (page-cache hot). Best-effort: every failure keeps
    /// legacy uncached session parses (sessions fall back when
    /// the cache misses).
    fn prefill_parsed_cache(
        &mut self,
        file: &mut File,
        _metadata: &Metadata,
        expected: &ModuleInfo,
    ) {
        const MAX_PREFILL_PER_SNAPSHOT: usize = 4;
        if self.prefill_used >= MAX_PREFILL_PER_SNAPSHOT {
            return;
        }
        let (Some(pool), Some(cache)) = (self.memory.clone(), self.parsed_cache.clone()) else {
            return;
        };
        self.prefill_used += 1;
        let mut scratch = crate::provider_observation::schema::ObservationBudget::default();
        scratch.memory = Some(pool);
        scratch.parsed_cache = Some(cache);
        let _ = crate::provider_observation::objects::parse_object(file, Some(expected), &scratch);
    }
    fn inspect(
        &mut self,
        mut file: File,
        metadata: &Metadata,
        page: Option<u64>,
    ) -> Result<ModuleInfo, GapReason> {
        // Between-objects cancel check: a cancelled scan finishes
        // early with the same Deadline gap a timeout produces.
        if self.cancelled() {
            return Err(GapReason::Deadline);
        }
        let fingerprint = Fingerprint::from(metadata);
        if file.metadata().map(|m| Fingerprint::from(&m)).ok().as_ref() != Some(&fingerprint) {
            return Err(GapReason::Changed);
        }
        let key = (fingerprint.clone(), page);
        if let Some(cached) = self.cache.get_mut(&key) {
            cached.seen = true;
            return cached.info.clone();
        }
        self.deadline()?;
        if !metadata.is_file() {
            return Err(GapReason::NonRegular);
        }
        if metadata.len() > self.options.limits.max_module_bytes {
            return Err(GapReason::TooLarge);
        }
        let charge = metadata.len().checked_add(1).ok_or(GapReason::ReadLimit)?;
        if charge > self.remaining() {
            return Err(GapReason::ReadLimit);
        }
        let lease = self
            .memory
            .as_ref()
            .map(|pool| pool.reserve(2048).ok_or(GapReason::ReadLimit))
            .transpose()?;
        // Shared capacity is transient, not a property of this fingerprint.
        // Refuse before charging IO or memoizing a parser result. Keep this
        // lease through parsing; only structural parser errors reach the cache.
        let _scratch = self
            .memory
            .as_ref()
            .map(|pool| {
                pool.reserve(elf::parser_scratch_bytes(metadata.len())?)
                    .ok_or(GapReason::ReadLimit)
            })
            .transpose()?;
        self.totals.read_bytes += charge;
        self.totals.objects_inspected += 1;
        // The external lease covers this parser; metadata.len() still bounds
        // growth between admission and its independent descriptor checks.
        let result = elf::inspect_file_budgeted_with_cancel(
            &mut file,
            metadata.len(),
            None,
            self.cancel,
            self.usdt.as_deref_mut(),
        );
        self.bank_inspect(key, file, metadata, fingerprint, lease, result)
    }

    /// Bank a completed parse, then enforce the deadline (B1): an
    /// overrunning sample still warms the cache, so the next sample
    /// hits it instead of re-parsing the same bytes. The entry
    /// check in [`inspect`] still bounds overrun to one object per
    /// sample. Two guards keep the delta minimal: never bank a
    /// changed file, and never bank an error past the deadline (a
    /// transient read failure must not poison later samples —
    /// expired errors behave exactly as before this fix). Expiry
    /// reports `Deadline` even when the file also changed (the
    /// pre-fix precedence — watchers treat `Changed` as
    /// sample-wide exclusion evidence).
    fn bank_inspect(
        &mut self,
        key: CacheKey,
        mut file: File,
        metadata: &Metadata,
        fingerprint: Fingerprint,
        lease: Option<crate::observation_memory::MemoryLease>,
        result: Result<ModuleInfo, GapReason>,
    ) -> Result<ModuleInfo, GapReason> {
        let expired = self.deadline().is_err();
        if expired && result.is_err() {
            // Expired error: nothing to bank and no verdict to
            // refine — report Deadline immediately, exactly as
            // pre-B1. In particular, skip the fstat below: a
            // stalled metadata read must not delay the gap or
            // hold the leases when its answer changes nothing.
            return Err(GapReason::Deadline);
        }
        let changed =
            file.metadata().map(|m| Fingerprint::from(&m)).ok().as_ref() != Some(&fingerprint);
        if !changed && (result.is_ok() || !expired) {
            // F8d restoration: prefill the run-shared parsed-object
            // cache from this first-sight parse while the pool is
            // idle; sessions under contention then hit the cache
            // instead of re-parsing the same bytes.
            if let Ok(info) = &result {
                if !info.exports.is_empty() {
                    self.prefill_parsed_cache(&mut file, metadata, info);
                }
            }
            // Current-snapshot attempts are capped by max_objects. Prefer dropping
            // an unseen retained entry before admitting a newly observed object.
            if self.cache.len() >= self.options.limits.max_objects {
                let victim = self
                    .cache
                    .iter()
                    .find(|(_, value)| !value.seen)
                    .map(|(key, _)| key.clone());
                if let Some(victim) = victim {
                    self.cache.remove(&victim);
                }
            }
            self.cache.insert(
                key,
                Cached {
                    _memory: lease,
                    file,
                    info: result.clone(),
                    seen: true,
                    // Proven later by the verify caller (which holds
                    // the mapping); cache hits reuse the retained one.
                    locator: None,
                    locator_kind: LocatorKind::HostDirect,
                },
            );
        }
        if expired {
            return Err(GapReason::Deadline);
        }
        if changed {
            return Err(GapReason::Changed);
        }
        result
    }
}

pub(super) fn filesystem(file: &File) -> Option<libc::c_long> {
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: fstatfs initializes stat on success and borrows an open FD.
    if unsafe { libc::fstatfs(file.as_raw_fd(), stat.as_mut_ptr()) } == 0 {
        Some(unsafe { stat.assume_init() }.f_type)
    } else {
        None
    }
}
fn direct_filesystem(file: &File) -> bool {
    // A map_files open binds ordinary VMA backing, but stackable resolution
    // can yield an upper inode instead of the mapped lower. Unknown filesystem
    // semantics remain conservative candidates; this is not an attach gate.
    matches!(
        filesystem(file),
        Some(
            0xef53 | // ext family
        0x58465342 | // XFS
        0x9123683e | // Btrfs (st_dev may differ from the maps superblock device)
        0x01021994 | // tmpfs
        0x858458f6 | // ramfs
        0x958458f6 | // hugetlbfs
        0x73717368 | // squashfs
        0xf2f52010 | // f2fs
        0x3153464a | // jfs
        0x2fc12fc1 // zfs
        )
    )
}
/// Test-only rendezvous for ER-5E-I3 (no production behavior): after a
/// candidate verifies and before its metadata is re-read, the witness
/// reports the verified descriptor's identity and waits for release. The
/// barrier test uses this to land a copy-up deterministically inside the
/// verify→parse window. A dropped test side releases the wait; failures are
/// ignored so a broken rendezvous fails the test's window assertions loudly
/// instead of hanging the snapshot.
#[cfg(test)]
struct VerifyParseRendezvous {
    observed: std::sync::mpsc::Sender<(u64, u64)>,
    proceed: std::sync::mpsc::Receiver<()>,
}
#[cfg(test)]
static VERIFY_PARSE_HOOK: std::sync::Mutex<Option<VerifyParseRendezvous>> =
    std::sync::Mutex::new(None);

/// Bound mapping evidence: the retained descriptor, its metadata, the
/// identity status, the witnessed page (if any), and the retained
/// association (if any) for revalidation before publication.
type BoundBacking = (
    File,
    Metadata,
    IdentityStatus,
    Option<u64>,
    Option<backing::BackingAssociation>,
);

fn backing(
    view: Option<&backing::BackingProcess>,
    process: &Process,
    mapping: &Mapping<'_>,
    work: &mut Work<'_>,
) -> Result<(BoundBacking, Option<i32>), (GapReason, Option<i32>)> {
    // Acquisition failures must remain distinct from a successfully acquired
    // LocatorCandidate: failure leaves mapping visibility unresolved and can
    // never support a sampled absence claim in watch.
    // A refused range-bound open is the authoritative proof failing, not a
    // missing file: its errno travels with both outcomes so the gap names
    // the refusal instead of swallowing it into a bare label.
    let name = format!("map_files/{}", mapping.map_name());
    let mut ordered: Vec<File> = Vec::new();
    let mut have_direct = false;
    let mut direct_errno = None;
    match open_at(&process.directory, name.as_bytes()) {
        Ok(file) => {
            ordered.push(file);
            have_direct = true;
        }
        Err(error) => {
            direct_errno = error.raw_os_error();
        }
    }
    // Common verification first: the range-bound descriptor, then direct
    // layer resolutions. The first verified candidate wins and its
    // descriptor is retained through parsing. Layer discovery and
    // verification charge the inventory budget; a budget refusal reports
    // its precise limit gap instead of falling through to weaker proof.
    if let Some(view) = view {
        let range = backing::MappedRange {
            start: mapping.start,
            end: mapping.end,
        };
        ordered.extend(backing::direct_layer_candidates_charged(
            &process.directory,
            mapping.path,
            16,
            work,
        ));
        for index in 0..ordered.len() {
            match view.verify_with_process_charged(&range, &ordered[index], work) {
                Ok(association) => {
                    #[cfg(test)]
                    if let Ok(guard) = VERIFY_PARSE_HOOK.lock()
                        && let Some(hook) = guard.as_ref()
                        && let Ok(verified) = ordered[index].metadata()
                    {
                        let _ = hook.observed.send((verified.dev(), verified.ino()));
                        let _ = hook.proceed.recv();
                    }
                    let page = association.witness_page();
                    let file = ordered.remove(index);
                    let metadata = file.metadata().map_err(|error| {
                        (
                            GapReason::BackingUnavailable,
                            error.raw_os_error().or(direct_errno),
                        )
                    })?;
                    return Ok((
                        (
                            file,
                            metadata,
                            IdentityStatus::Verified,
                            page,
                            Some(association),
                        ),
                        direct_errno,
                    ));
                }
                Err(_) => {
                    if let Some(limit) = work.backing_limit.take() {
                        return Err((limit, direct_errno));
                    }
                }
            }
        }
    }
    // Legacy fallback: no verified candidate. A mapping-bound descriptor on
    // a nonstackable filesystem keeps its previous status (reachable only
    // without a process view, or when verification itself was unavailable).
    if have_direct {
        let file = ordered.remove(0);
        let metadata = file
            .metadata()
            .map_err(|error| (GapReason::BackingUnavailable, error.raw_os_error()))?;
        if direct_filesystem(&file)
            && metadata.ino() == mapping.inode
            && (metadata.dev() == mapping.device || filesystem(&file) == Some(0x9123683e))
        {
            return Ok((
                (file, metadata, IdentityStatus::Verified, None, None),
                direct_errno,
            ));
        }
        // A locator may still be useful on overlay, but not after obvious
        // replacement by an inode different from the mapping's inode.
        if metadata.ino() == mapping.inode {
            return Ok((
                (file, metadata, IdentityStatus::LocatorCandidate, None, None),
                direct_errno,
            ));
        }
        return Err((GapReason::BackingUnavailable, direct_errno));
    }
    // Namespace-relative locator fallback never establishes mapping identity.
    // Do not strip the kernel's deleted suffix into a replacement pathname.
    if !mapping.path.starts_with(b"/") || mapping.path.ends_with(b" (deleted)") {
        return Err((GapReason::BackingUnavailable, direct_errno));
    }
    let mut name = b"root".to_vec();
    name.extend_from_slice(mapping.path);
    // The range-bound refusal stays primary: it names the authoritative
    // proof failing for this exact mapping, while the fallback open only
    // names a pathname miss in our own mount namespace.
    let file = open_at(&process.directory, &name).map_err(|error| {
        (
            GapReason::BackingUnavailable,
            direct_errno.or(error.raw_os_error()),
        )
    })?;
    let metadata = file.metadata().map_err(|error| {
        (
            GapReason::BackingUnavailable,
            direct_errno.or(error.raw_os_error()),
        )
    })?;
    if metadata.ino() != mapping.inode
        || (metadata.dev() != mapping.device && filesystem(&file) != Some(0x9123683e))
    {
        return Err((GapReason::BackingUnavailable, direct_errno));
    }
    Ok((
        (file, metadata, IdentityStatus::LocatorCandidate, None, None),
        direct_errno,
    ))
}

/// v0.6.0 D1 maps hint for one row: the sample's own maps
/// pathname, verbatim (including ` (deleted)` markers — stripping
/// would mint a spelling the kernel never printed) under the
/// machine bounds. Unverified by construction; never custody.
fn maps_spelling_for(path: &[u8]) -> MapsSpelling {
    let (spelling, _) = resolve::encode_machine_path(path);
    MapsSpelling {
        spelling,
        source: MapsSource::ProcMaps,
        verification: MapsVerification::Unverified,
    }
}

/// v0.6.0 D1 machine publish for one still-Verified row: re-resolve
/// the row's OWN retained locator through the same constrained H4
/// machinery as the terminal writer, then encode losslessly. The
/// join key is the row's own cache key (fingerprint + witnessed
/// page) — never a global dev/ino lookup. A missing cache entry
/// or an unduppable verifying FD degrades to `ResolveFailed` (the
/// row stays Verified; only the path evidence is unavailable).
/// The transient dup is dropped before return (F3: no retained FD
/// mid-acquisition). v0.6.0 D3: root-anchored rows re-prove through
/// a FRESH target root fd (host-side re-resolution cannot open
/// target spellings); layer rows re-resolve through the same host
/// machinery (their spellings are host-meaningful) with the
/// recorded kind stamped on success — the kind is the locator's
/// establishment provenance, while the path↔inode binding is what
/// the re-resolution re-proves.
fn publish_for_key(
    cache: &BTreeMap<CacheKey, Cached>,
    key: &CacheKey,
    identity: (u64, u64),
    process_dir: &File,
) -> (Option<VerifiedPath>, Option<PathUnavailableReason>) {
    let Some(cached) = cache.get(key) else {
        return (None, Some(PathUnavailableReason::ResolveFailed));
    };
    if cached.locator_kind == LocatorKind::ProcRootAnchored
        && let Some(locator) = cached.locator.as_ref()
    {
        return resolve::publish_root_anchored(process_dir, locator, identity);
    }
    let Ok(file) = cached.file.try_clone() else {
        return (None, Some(PathUnavailableReason::ResolveFailed));
    };
    let capability = resolve::RowCapability::new(identity, file, cached.locator.clone());
    let (mut verified_path, reason) = resolve::publish_verified_path(&capability);
    if cached.locator_kind == LocatorKind::ContainerLayer
        && let Some(path) = verified_path.as_mut()
    {
        path.locator_kind = LocatorKind::ContainerLayer;
    }
    (verified_path, reason)
}

/// Open one `ns/` entry through the held proc directory,
/// preserving the first permission refusal (v0.6.0 P0-6) for the
/// gap record. Any other failure degrades to unknown namespace
/// metadata exactly as before, with no errno attached.
fn namespace_id(
    directory: &File,
    name: &[u8],
    errno: &mut Option<i32>,
) -> Option<(File, NamespaceId)> {
    let file = match open_at(directory, name) {
        Ok(file) => file,
        Err(error) => {
            if errno.is_none() {
                *errno = perm_errno(&error);
            }
            return None;
        }
    };
    let metadata = match file.metadata() {
        Ok(metadata) => metadata,
        Err(error) => {
            if errno.is_none() {
                *errno = perm_errno(&error);
            }
            return None;
        }
    };
    Some((
        file,
        NamespaceId {
            device: metadata.dev(),
            inode: metadata.ino(),
        },
    ))
}

fn process(pid: u32, work: &mut Work<'_>) -> Result<ProcessRecord, (GapReason, Option<i32>)> {
    let clock = CaptureClock::start();
    work.reserve_record(1024).map_err(|reason| (reason, None))?;
    let process = Process::open(pid, work)?;
    // v0.6.0 D2: sample identity through the held dir once its
    // starttime is known. Every status (including Changed) keeps
    // the modules acquired below — identity never discards
    // inventory.
    let (comm, comm_status, exe, exe_status) = read_comm_exe(&process.directory, process.starttime);
    let mut namespace_errno = None;
    let pid_ns = namespace_id(&process.directory, b"ns/pid", &mut namespace_errno);
    let mount_ns = namespace_id(&process.directory, b"ns/mnt", &mut namespace_errno);
    if pid_ns.is_none() || mount_ns.is_none() {
        work.gap_errno(
            Some(pid),
            None,
            GapReason::NamespaceUnavailable,
            namespace_errno,
        );
    }
    let maps_file = open_at(&process.directory, b"maps")
        .map_err(|error| (GapReason::ProcessUnavailable, perm_errno(&error)))?;
    let maps = work
        .read(maps_file, work.options.limits.max_maps_bytes)
        .map_err(|reason| (reason, None))?;
    // One backing view per process; without it every mapping keeps its
    // previous legacy status (never a new failure). A budget refusal here
    // degrades the same approved way an unreadable view does; the charges
    // below re-derive the precise limit gap honestly.
    let view = backing::BackingProcess::capture_charged(&process.directory, work).ok();
    work.backing_limit.take();
    let mut modules = Vec::new();
    // P0-5 counted-not-listed `Other` objects for this process (see
    // `OtherCounts`): incremented exactly where filtering happens below.
    // R11: `verified`/`candidate` accrue only while `include_other` is
    // false — under `scan --module` selected Others are listed, so
    // counting them too would represent one object twice. `failed`
    // accrues in every route: failures are never listed anywhere.
    let mut other_objects = OtherCounts::default();
    let mut verified = BTreeSet::new();
    let mut attempts = 0;
    for line in maps.split(|b| *b == b'\n').filter(|line| !line.is_empty()) {
        if let Err(reason) = work.deadline() {
            work.gap(Some(pid), None, reason);
            break;
        }
        // Between-objects cancel check: same early-finish shape
        // as a deadline — a Deadline gap, then stop acquiring.
        if work.cancelled() {
            work.gap(Some(pid), None, GapReason::Deadline);
            break;
        }
        let mapping = match parse_line(line) {
            Ok(mapping) => mapping,
            Err(reason) => {
                work.gap(Some(pid), None, reason);
                continue;
            }
        };
        if mapping.inode == 0 || !mapping.executable {
            continue;
        }
        if attempts >= work.options.limits.max_objects_per_process
            || work.totals.objects_attempted >= work.options.limits.max_objects
        {
            work.gap(Some(pid), None, GapReason::ObjectLimit);
            break;
        }
        // Bound mapping/open attempts even when locators collide or fail.
        attempts += 1;
        work.totals.objects_attempted += 1;
        let ((file, metadata, identity_status, page, association), direct_errno) =
            match backing(view.as_ref(), &process, &mapping, work) {
                Ok(bound) => bound,
                Err((reason, errno)) => {
                    work.gap_errno(Some(pid), Some(&mapping), reason, errno);
                    // Backing never acquired: the object errored before
                    // any classification, and the gap above says so.
                    other_objects.failed += 1;
                    continue;
                }
            };
        if identity_status == IdentityStatus::LocatorCandidate {
            work.gap_errno(
                Some(pid),
                Some(&mapping),
                GapReason::IdentityUnverified,
                direct_errno,
            );
        }
        let fingerprint = Fingerprint::from(&metadata);
        let key = (fingerprint.clone(), page);
        // A maps superblock device/inode pair is not unique across Btrfs
        // subvolumes, and one rendered overlay identity can hide two layers.
        // Only verified associations may share a retained cache key.
        // Uncertain locators remain separate records.
        if identity_status == IdentityStatus::Verified && verified.contains(&key) {
            // Repeat verified sighting of an already-counted object.
            continue;
        }
        // Charge metadata, vector growth and temporary fingerprint/set copies
        // before cloning cached or newly inspected module metadata.
        work.reserve_record(2048).map_err(|reason| (reason, None))?;
        let mut status = identity_status;
        match work.inspect(file, &metadata, page) {
            Ok(info) => {
                // P0-5 counted-not-listed: an `Other` classification for a
                // successfully read file-backed executable object lands in
                // exactly one bucket — `verified` when the backing proof
                // closed, `candidate` when only an unverified locator
                // binds it (the `IdentityUnverified` gap above names the
                // same mapping). This mirrors the listing the filter below
                // suppresses: verified repeats dedup above, while uncertain
                // locators stay separate records. R11: no bucket when the
                // filter below keeps the row (`scan --module` lists
                // selected Others — listed and counted would be twice).
                if info.kind == ObjectKind::Other && !work.include_other {
                    match status {
                        IdentityStatus::Verified => other_objects.verified += 1,
                        IdentityStatus::LocatorCandidate => other_objects.candidate += 1,
                    }
                }
                if work.include_other || info.kind != ObjectKind::Other {
                    // ER-5E-I3: the association is retained through parsing
                    // and re-proven before publication — for fresh parses
                    // and cache hits alike, since both return here. The
                    // parsed bytes come from the retained verifying
                    // descriptor, and this revalidation brackets the parse:
                    // a copy-up (or any backing change) inside the
                    // verify→parse window downgrades to a locator
                    // candidate instead of publishing post-window bytes
                    // as Verified.
                    if status == IdentityStatus::Verified {
                        if let Some(association) = &association {
                            if association.revalidate_charged(work).is_err() {
                                status = IdentityStatus::LocatorCandidate;
                                let cause = work
                                    .backing_limit
                                    .take()
                                    .unwrap_or(GapReason::IdentityUnverified);
                                work.gap(Some(pid), Some(&mapping), cause);
                            }
                        }
                    }
                    // T5 `--resolve-paths` rule 3: prove a host locator
                    // for still-Verified rows (maps text is a hint;
                    // the constrained open + identity match is the
                    // proof). The maps recheck below may still
                    // downgrade the row — staging re-filters by
                    // final status, so a downgraded row never
                    // renders. Establishment is transient (its FD is
                    // dropped before the next machine open); only
                    // the retained locator PathBuf charges the
                    // DEDICATED resolve budget (F3 — never shared
                    // pools, never a machine gap).
                    let needs_locator = work.options.resolve_paths
                        && status == IdentityStatus::Verified
                        && work
                            .cache
                            .get(&key)
                            .is_some_and(|cached| cached.locator.is_none());
                    if needs_locator {
                        let identity = (metadata.dev(), metadata.ino());
                        let candidate =
                            std::path::Path::new(std::ffi::OsStr::from_bytes(mapping.path));
                        // Host arm first; the D3 container arm runs
                        // ONLY when the host arm proves nothing
                        // (target-namespaced spellings fail the
                        // host-side constrained open by design).
                        let proven = resolve::establish_locator(candidate, identity)
                            .map(|locator| (locator, LocatorKind::HostDirect))
                            .or_else(|| {
                                resolve::establish_container_locator(
                                    &process.directory,
                                    candidate,
                                    identity,
                                )
                            });
                        if let Some((locator, kind)) = proven
                            && work.charge_resolve(locator.as_os_str().len() + 512)
                            && let Some(cached) = work.cache.get_mut(&key)
                        {
                            cached.locator = Some(locator);
                            cached.locator_kind = kind;
                        }
                    }
                    // v0.6.0 D1: the sample's OWN maps pathname for
                    // this row's incarnation (this pid+starttime, read
                    // above — never a cross-process dev/ino join).
                    // Unverified hint; the verified pair publishes
                    // below, after final status settles.
                    let maps_spelling = work
                        .options
                        .resolve_paths
                        .then(|| maps_spelling_for(mapping.path));
                    modules.push((
                        ModuleRecord {
                            info,
                            identity_status: status,
                            verified_path: None,
                            verified_path_unavailable: None,
                            maps_spelling,
                        },
                        key.clone(),
                    ));
                }
            }
            // NotElf is a successful determination that the file is not an
            // executable object at all (like a skipped non-regular): no
            // object to count and no gap to record.
            Err(GapReason::NotElf) => {}
            Err(reason) => {
                work.gap(Some(pid), Some(&mapping), reason);
                // The object errored before any classification — except a
                // skipped non-regular, which is outside the counted
                // population like a non-executable mapping.
                if reason != GapReason::NonRegular {
                    other_objects.failed += 1;
                }
            }
        }
        // The cache holds the descriptor alive; failed admission alone is
        // not retained identity evidence and must not suppress another VMA.
        if status == IdentityStatus::Verified && work.cache.contains_key(&key) {
            verified.insert(key);
        }
    }
    // Recheck maps, the held proc directory's incarnation, and the actual
    // pidfd before accepting any process. IO churn cannot become completeness.
    let again: Result<ReadBuffer, (GapReason, Option<i32>)> = open_at(&process.directory, b"maps")
        .map_err(|error| (GapReason::ProcessUnavailable, perm_errno(&error)))
        .and_then(|file| {
            work.read(file, work.options.limits.max_maps_bytes)
                .map_err(|reason| (reason, None))
        });
    match again {
        Ok(again) if again == maps => {}
        Ok(_) => {
            work.gap(Some(pid), None, GapReason::Changed);
            // Dropped Others downgrade exactly like published rows.
            other_objects.candidate += other_objects.verified;
            other_objects.verified = 0;
            for (module, _) in &mut modules {
                module.identity_status = IdentityStatus::LocatorCandidate;
            }
        }
        Err((reason, errno)) => {
            work.gap_errno(Some(pid), None, reason, errno);
            // Dropped Others downgrade exactly like published rows.
            other_objects.candidate += other_objects.verified;
            other_objects.verified = 0;
            for (module, _) in &mut modules {
                module.identity_status = IdentityStatus::LocatorCandidate;
            }
        }
    }
    modules.retain(|(module, key)| {
        let unchanged = work
            .cache
            .get(key)
            .and_then(|cached| cached.file.metadata().ok())
            .is_some_and(|metadata| Fingerprint::from(&metadata) == key.0);
        if !unchanged {
            work.gaps.insert(Gap {
                pid: Some(pid),
                device: Some(module.info.device),
                inode: Some(module.info.inode),
                reason: GapReason::Changed,
                errno: None,
                actor_euid: None,
            });
        }
        unchanged
    });
    process.validate(work)?;
    modules
        .sort_by(|a, b| (a.0.info.device, a.0.info.inode).cmp(&(b.0.info.device, b.0.info.inode)));
    let mut namespaces = NamespaceIds {
        pid: pid_ns.as_ref().map(|(_, id)| *id),
        mount: mount_ns.as_ref().map(|(_, id)| *id),
    };
    for (name, identity) in [
        (b"ns/pid".as_slice(), &mut namespaces.pid),
        (b"ns/mnt".as_slice(), &mut namespaces.mount),
    ] {
        // A plain identity change carries no errno (a changed
        // namespace is not a denial); only a refused re-open does.
        let mut recheck_errno = None;
        if namespace_id(&process.directory, name, &mut recheck_errno).map(|(_, id)| id) != *identity
        {
            *identity = None;
            work.gap_errno(
                Some(pid),
                None,
                GapReason::NamespaceUnavailable,
                recheck_errno,
            );
        }
    }
    // T5 `--resolve-paths` rule 3: record staging keys for rows
    // that are STILL Verified after the maps recheck and the
    // retain filter (downgraded rows never render — rule 4).
    // Materialization (dup + sidecar push) happens AFTER all
    // machine acquisition in `snapshot_reused` (external F3 —
    // retained dups must not consume FDs needed by later
    // inventory opens). v0.6.0 D1 publishes the machine verified
    // pair here too, against FINAL status: verified rows
    // re-resolve their own retained locator; every other row
    // carries the finite candidate reason, never a path.
    if work.options.resolve_paths {
        for (module, key) in &mut modules {
            if module.identity_status != IdentityStatus::Verified {
                module.verified_path = None;
                module.verified_path_unavailable = Some(PathUnavailableReason::UnverifiedIdentity);
                continue;
            }
            let (verified_path, verified_path_unavailable) = publish_for_key(
                &work.cache,
                key,
                (module.info.device, module.info.inode),
                &process.directory,
            );
            module.verified_path = verified_path;
            module.verified_path_unavailable = verified_path_unavailable;
            work.resolve_staged
                .push((key.clone(), (module.info.device, module.info.inode)));
        }
    }
    Ok(ProcessRecord {
        interval: clock.finish(),
        namespaces,
        pid,
        starttime: process.starttime,
        comm,
        comm_status,
        exe,
        exe_status,
        modules: modules.into_iter().map(|(module, _)| module).collect(),
        other_objects,
        provider_activation: ObservationState::Unknown,
        provider_interfaces: ObservationState::Unknown,
        execution: ObservationState::NotObserved,
    })
}

pub(super) fn snapshot(options: &SnapshotOptions) -> Snapshot {
    snapshot_with_cancel(options, &NEVER_CANCELLED)
}
pub(super) fn snapshot_with_cancel(options: &SnapshotOptions, cancel: &AtomicBool) -> Snapshot {
    snapshot_selected_with_cancel(options, options.pids.is_empty(), cancel)
}
/// The explicit mode preserves an empty resolved selection as empty.
// Kept per the Task-2 interface (old names delegate for callers
// that pass no token); every current in-crate caller passes an
// explicit flag, so this shim is presently unreferenced.
#[allow(dead_code)]
pub(super) fn snapshot_selected(options: &SnapshotOptions, system: bool) -> Snapshot {
    snapshot_selected_with_cancel(options, system, &NEVER_CANCELLED)
}
pub(super) fn snapshot_selected_with_cancel(
    options: &SnapshotOptions,
    system: bool,
    cancel: &AtomicBool,
) -> Snapshot {
    snapshot_scoped_with_cancel(options, system, false, cancel)
}
// Kept per the Task-2 interface (old names delegate for callers
// that pass no token); every current in-crate caller passes an
// explicit flag, so this shim is presently unreferenced.
#[allow(dead_code)]
pub(super) fn snapshot_scoped(
    options: &SnapshotOptions,
    system: bool,
    include_other: bool,
) -> Snapshot {
    snapshot_scoped_with_cancel(options, system, include_other, &NEVER_CANCELLED)
}
pub(super) fn snapshot_scoped_with_cancel(
    options: &SnapshotOptions,
    system: bool,
    include_other: bool,
    cancel: &AtomicBool,
) -> Snapshot {
    snapshot_reused_with_cancel(
        options,
        system,
        include_other,
        &mut ScanState::default(),
        cancel,
        None,
    )
}

// Kept per the Task-2 interface (old names delegate for callers
// that pass no token); every current in-crate caller passes an
// explicit flag, so this shim is presently unreferenced.
#[allow(dead_code)]
pub(super) fn snapshot_reused(
    options: &SnapshotOptions,
    system: bool,
    include_other: bool,
    state: &mut ScanState,
) -> Snapshot {
    snapshot_reused_with_cancel(
        options,
        system,
        include_other,
        state,
        &NEVER_CANCELLED,
        None,
    )
}

pub(super) fn inspect_pid(
    options: &SnapshotOptions,
    usdt: Option<&mut super::usdt::Index>,
) -> Snapshot {
    snapshot_reused_with_cancel(
        options,
        false,
        false,
        &mut ScanState::default(),
        &NEVER_CANCELLED,
        usdt,
    )
}

pub(super) fn snapshot_reused_with_cancel(
    options: &SnapshotOptions,
    system: bool,
    include_other: bool,
    state: &mut ScanState,
    cancel: &AtomicBool,
    usdt: Option<&mut super::usdt::Index>,
) -> Snapshot {
    state.records_memory.clear();
    let clock = CaptureClock::start();
    let started = Instant::now();
    let mut cache = std::mem::take(&mut state.cache);
    cache.retain(|key, value| {
        value.seen = false;
        started.elapsed() < options.limits.timeout
            && value
                .file
                .metadata()
                .is_ok_and(|m| Fingerprint::from(&m) == key.0)
    });
    while cache.len() > options.limits.max_objects {
        cache.pop_first();
    }
    let mut work = Work {
        records_memory: Vec::new(),
        memory: state.memory.clone(),
        usdt,
        include_other,
        cancel,
        options,
        started,
        totals: WorkTotals::default(),
        gaps: BTreeSet::new(),
        cache,
        backing_limit: None,
        sidecar: resolve::ResolveSidecar::default(),
        resolve_staged: Vec::new(),
        resolve_bytes: 0,
        parsed_cache: state.parsed_cache.clone(),
        prefill_used: 0,
    };
    // Keep at most two bounded prefixes while enumerating: the next PIDs
    // above the previous cursor, then wrap. Enumerating itself is deadline
    // bounded, so reaching an admission cap never permanently hides high PIDs.
    let pid_memory = work.reserve_record(options.limits.max_pids.saturating_mul(160));
    let mut above = BTreeSet::new();
    let mut wrapped = BTreeSet::new();
    let mut overflow = false;
    let mut admit = |pid, work: &mut Work<'_>| {
        if let Err(reason) = pid_memory {
            work.gap(None, None, reason);
            return false;
        }
        if let Err(reason) = work.deadline() {
            work.gap(None, None, reason);
            return false;
        }
        let set = if state.cursor.is_none_or(|cursor| pid > cursor) {
            &mut above
        } else {
            &mut wrapped
        };
        set.insert(pid);
        if set.len() > options.limits.max_pids {
            set.pop_last();
            overflow = true;
        }
        true
    };
    if system {
        match fs::read_dir("/proc") {
            Ok(entries) => {
                for entry in entries {
                    let entry = match entry {
                        Ok(entry) => entry,
                        Err(_) => {
                            work.gap(None, None, GapReason::ProcessUnavailable);
                            continue;
                        }
                    };
                    let name = entry.file_name();
                    let Some(pid) = number(OsStr::new(&name).as_bytes(), 10)
                        .and_then(|n| u32::try_from(n).ok())
                    else {
                        continue;
                    };
                    if !admit(pid, &mut work) {
                        break;
                    }
                }
            }
            Err(_) => work.gap(None, None, GapReason::ProcessUnavailable),
        }
    } else {
        for &pid in &options.pids {
            if !admit(pid, &mut work) {
                break;
            }
        }
    }
    if overflow || above.len().saturating_add(wrapped.len()) > options.limits.max_pids {
        work.gap(None, None, GapReason::ProcessLimit);
    }
    let order: Vec<_> = above
        .into_iter()
        .chain(wrapped)
        .take(options.limits.max_pids)
        .collect();
    let mut selected_pids = order.clone();
    selected_pids.sort_unstable();
    let processes = sample_order(&order, &mut work, state);
    materialize_sidecar(&mut work);
    work.cache.retain(|key, value| {
        value.seen
            && value
                .file
                .metadata()
                .is_ok_and(|m| Fingerprint::from(&m) == key.0)
    });
    state.cache = std::mem::take(&mut work.cache);
    state.records_memory = std::mem::take(&mut work.records_memory);
    let inventory = if work.gaps.is_empty() {
        InventoryState::Complete
    } else if processes.is_empty() {
        InventoryState::Unavailable
    } else {
        InventoryState::Partial
    };
    Snapshot {
        interval: clock.finish(),
        scope_record: ScopeRecord::default(),
        schema_version: "osslscope.discovery.v1".to_owned(),
        mode: SnapshotMode::Snapshot,
        scope: if system { Scope::System } else { Scope::Pids },
        selected_pids,
        processes,
        gaps: work.gaps.into_iter().collect(),
        totals: work.totals,
        limits: options.limits.clone(),
        capabilities: Capabilities {
            inventory,
            provider_activation: ObservationState::Unknown,
            provider_interfaces: ObservationState::Unknown,
            execution: ObservationState::NotObserved,
        },
        resolve: std::mem::take(&mut work.sidecar),
        cgroup_identity: BTreeMap::new(),
    }
}

/// Materialize deferred `--resolve-paths` capabilities AFTER all
/// machine acquisition (external F3): retained dups are cloned
/// here, when no later inventory open can be starved of FDs.
/// Every failure (evicted cache key, clone failure, budget
/// exhaustion) skips the row (render `(unavailable)`); machine
/// records are already fixed. Always drains the staging list.
fn materialize_sidecar(work: &mut Work<'_>) {
    for (key, identity) in std::mem::take(&mut work.resolve_staged) {
        let staged: Option<(Option<PathBuf>, File)> = work.cache.get(&key).and_then(|cached| {
            cached
                .file
                .try_clone()
                .ok()
                .map(|file| (cached.locator.clone(), file))
        });
        let Some((locator, file)) = staged else {
            continue;
        };
        if !work.charge_resolve(256) {
            continue;
        }
        work.sidecar
            .push(resolve::RowCapability::new(identity, file, locator));
    }
}

fn sample_order(order: &[u32], work: &mut Work<'_>, state: &mut ScanState) -> Vec<ProcessRecord> {
    let mut processes = Vec::new();
    for &pid in order {
        if let Err(reason) = work.deadline() {
            // Every remaining admitted PID is unsampled. A PID-specific gap
            // would let watch mistake the others for successful absences.
            work.gap(None, None, reason);
            break;
        }
        // Cancelled scans finish early with the same PID-less
        // Deadline gap a timeout produces (per-PID gaps here
        // would read as successful absences, as above).
        if work.cancelled() {
            work.gap(None, None, GapReason::Deadline);
            break;
        }
        state.cursor = Some(pid);
        work.totals.processes_attempted += 1;
        match process(pid, work) {
            Ok(process) => processes.push(process),
            Err((reason, errno)) => work.gap_errno(Some(pid), None, reason, errno),
        }
        if work.totals.objects_attempted >= work.options.limits.max_objects || work.remaining() == 0
        {
            // The next poll resumes at a different process, even when this
            // process consumed the entire snapshot allowance.
            if order.last() != Some(&pid) {
                work.gap(
                    None,
                    None,
                    if work.remaining() == 0 {
                        GapReason::ReadLimit
                    } else {
                        GapReason::ObjectLimit
                    },
                );
            }
            break;
        }
    }
    processes.sort_by_key(|p| p.pid);
    processes
}

#[cfg(test)]
mod tests {
    use super::*;

    // Catches deadline uncertainty applying only to the first skipped PID.
    #[test]
    fn expired_admitted_population_has_uncertainty_for_every_skipped_pid() {
        let options = SnapshotOptions {
            pids: vec![7, 11, 13],
            resolve_paths: false,
            limits: super::super::Limits {
                timeout: std::time::Duration::ZERO,
                ..Default::default()
            },
        };
        let mut work = Work {
            records_memory: Vec::new(),
            memory: None,
            options: &options,
            include_other: false,
            cancel: &NEVER_CANCELLED,
            started: Instant::now(),
            totals: WorkTotals::default(),
            gaps: BTreeSet::new(),
            cache: BTreeMap::new(),
            backing_limit: None,
            sidecar: resolve::ResolveSidecar::default(),
            resolve_staged: Vec::new(),
            resolve_bytes: 0,
            parsed_cache: None,
            usdt: None,
            prefill_used: 0,
        };
        let mut state = ScanState::default();
        assert!(sample_order(&options.pids, &mut work, &mut state).is_empty());
        assert_eq!(work.totals.processes_attempted, 0);
        assert_eq!(state.cursor, None);
        for &pid in &options.pids {
            assert!(
                work.gaps.iter().any(|gap| {
                    gap.reason == GapReason::Deadline && (gap.pid.is_none() || gap.pid == Some(pid))
                }),
                "skipped PID {pid} has no applicable deadline uncertainty: {:?}",
                work.gaps
            );
        }
    }

    /// B1: an over-deadline parse still warms the cache. With a
    /// ZERO timeout every deadline check fails, so `bank_inspect`
    /// must return `Deadline` for this sample AND retain the parse
    /// for the next one (pre-fix it returned before the insert and
    /// no sample ever made progress).
    #[test]
    fn b1_expired_sample_banks_the_completed_parse() {
        let options = SnapshotOptions {
            pids: vec![],
            resolve_paths: false,
            limits: super::super::Limits {
                timeout: std::time::Duration::ZERO,
                ..Default::default()
            },
        };
        let mut work = Work {
            records_memory: Vec::new(),
            memory: None,
            options: &options,
            include_other: false,
            cancel: &NEVER_CANCELLED,
            started: Instant::now(),
            totals: WorkTotals::default(),
            gaps: BTreeSet::new(),
            cache: BTreeMap::new(),
            backing_limit: None,
            sidecar: resolve::ResolveSidecar::default(),
            resolve_staged: Vec::new(),
            resolve_bytes: 0,
            parsed_cache: None,
            usdt: None,
            prefill_used: 0,
        };
        let path = std::env::temp_dir().join(format!("b1-bank-{}", std::process::id()));
        std::fs::write(&path, b"elf-bytes").unwrap();
        let file = std::fs::File::open(&path).unwrap();
        let metadata = file.metadata().unwrap();
        let fingerprint = Fingerprint::from(&metadata);
        let key = (fingerprint.clone(), None);
        let info = super::super::ModuleInfo {
            sha256: String::new(),
            device: 0,
            inode: 0,
            size_bytes: 9,
            architecture: super::super::Architecture::X86_64,
            kind: super::super::ObjectKind::Other,
            exports: Vec::new(),
            depends_on_libcrypto: false,
            depends_on_libssl: false,
            file_soname: None,
            file_openssl_version: None,
            file_version_status: super::super::FileVersionStatus::Absent,
        };
        let outcome = work.bank_inspect(key.clone(), file, &metadata, fingerprint, None, Ok(info));
        assert_eq!(outcome.unwrap_err(), GapReason::Deadline);
        let cached = work.cache.get(&key).expect("expired parse is banked");
        assert!(cached.seen);
        assert!(cached.info.is_ok());
        let _ = std::fs::remove_file(&path);
    }

    /// B1/codex: an expired error is NOT banked (a transient
    /// read failure must not poison later samples) but still
    /// reports Deadline, exactly as before the fix.
    #[test]
    fn b1_expired_error_is_not_banked() {
        let options = SnapshotOptions {
            pids: vec![],
            resolve_paths: false,
            limits: super::super::Limits {
                timeout: std::time::Duration::ZERO,
                ..Default::default()
            },
        };
        let mut work = Work {
            records_memory: Vec::new(),
            memory: None,
            options: &options,
            include_other: false,
            cancel: &NEVER_CANCELLED,
            started: Instant::now(),
            totals: WorkTotals::default(),
            gaps: BTreeSet::new(),
            cache: BTreeMap::new(),
            backing_limit: None,
            sidecar: resolve::ResolveSidecar::default(),
            resolve_staged: Vec::new(),
            resolve_bytes: 0,
            parsed_cache: None,
            usdt: None,
            prefill_used: 0,
        };
        let path = std::env::temp_dir().join(format!("b1-err-{}", std::process::id()));
        std::fs::write(&path, b"elf-bytes").unwrap();
        let file = std::fs::File::open(&path).unwrap();
        let metadata = file.metadata().unwrap();
        let fingerprint = Fingerprint::from(&metadata);
        let key = (fingerprint.clone(), None);
        let outcome = work.bank_inspect(
            key.clone(),
            file,
            &metadata,
            fingerprint,
            None,
            Err(GapReason::NonRegular),
        );
        assert_eq!(outcome.unwrap_err(), GapReason::Deadline);
        assert!(
            !work.cache.contains_key(&key),
            "expired errors stay unbanked"
        );
        let _ = std::fs::remove_file(&path);
    }

    /// B1/codex: expiry keeps Deadline precedence over Changed
    /// (watchers treat Changed as sample-wide exclusion evidence),
    /// and a changed file is never banked.
    #[test]
    fn b1_expired_changed_reports_deadline_unbanked() {
        let options = SnapshotOptions {
            pids: vec![],
            resolve_paths: false,
            limits: super::super::Limits {
                timeout: std::time::Duration::ZERO,
                ..Default::default()
            },
        };
        let mut work = Work {
            records_memory: Vec::new(),
            memory: None,
            options: &options,
            include_other: false,
            cancel: &NEVER_CANCELLED,
            started: Instant::now(),
            totals: WorkTotals::default(),
            gaps: BTreeSet::new(),
            cache: BTreeMap::new(),
            backing_limit: None,
            sidecar: resolve::ResolveSidecar::default(),
            resolve_staged: Vec::new(),
            resolve_bytes: 0,
            parsed_cache: None,
            usdt: None,
            prefill_used: 0,
        };
        let path = std::env::temp_dir().join(format!("b1-chg-{}", std::process::id()));
        std::fs::write(&path, b"elf-bytes").unwrap();
        let file = std::fs::File::open(&path).unwrap();
        let metadata = file.metadata().unwrap();
        let fingerprint = Fingerprint::from(&metadata);
        let key = (fingerprint.clone(), None);
        // Mutate after the fingerprint: size differs, so Changed.
        std::fs::write(&path, b"elf-bytes-changed-longer").unwrap();
        let info = super::super::ModuleInfo {
            sha256: String::new(),
            device: 0,
            inode: 0,
            size_bytes: 9,
            architecture: super::super::Architecture::X86_64,
            kind: super::super::ObjectKind::Other,
            exports: Vec::new(),
            depends_on_libcrypto: false,
            depends_on_libssl: false,
            file_soname: None,
            file_openssl_version: None,
            file_version_status: super::super::FileVersionStatus::Absent,
        };
        let outcome = work.bank_inspect(key.clone(), file, &metadata, fingerprint, None, Ok(info));
        assert_eq!(outcome.unwrap_err(), GapReason::Deadline);
        assert!(
            !work.cache.contains_key(&key),
            "changed files stay unbanked"
        );
        let _ = std::fs::remove_file(&path);
    }

    /// B1 companion: on time, the parse result returns normally (and
    /// is banked too).
    #[test]
    fn b1_ontime_sample_returns_the_parse() {
        let options = SnapshotOptions {
            pids: vec![],
            resolve_paths: false,
            limits: super::super::Limits {
                timeout: std::time::Duration::from_secs(60),
                ..Default::default()
            },
        };
        let mut work = Work {
            records_memory: Vec::new(),
            memory: None,
            options: &options,
            include_other: false,
            cancel: &NEVER_CANCELLED,
            started: Instant::now(),
            totals: WorkTotals::default(),
            gaps: BTreeSet::new(),
            cache: BTreeMap::new(),
            backing_limit: None,
            sidecar: resolve::ResolveSidecar::default(),
            resolve_staged: Vec::new(),
            resolve_bytes: 0,
            parsed_cache: None,
            usdt: None,
            prefill_used: 0,
        };
        let path = std::env::temp_dir().join(format!("b1-ontime-{}", std::process::id()));
        std::fs::write(&path, b"elf-bytes").unwrap();
        let file = std::fs::File::open(&path).unwrap();
        let metadata = file.metadata().unwrap();
        let fingerprint = Fingerprint::from(&metadata);
        let key = (fingerprint.clone(), None);
        let outcome = work.bank_inspect(
            key.clone(),
            file,
            &metadata,
            fingerprint,
            None,
            Err(GapReason::NonRegular),
        );
        assert_eq!(outcome.unwrap_err(), GapReason::NonRegular);
        assert!(work.cache.contains_key(&key));
        let _ = std::fs::remove_file(&path);
    }

    // Codex F3 (closes parked T2 M1): cancellation landing
    // after a successful read chunk aborts the in-flight object
    // read with the same Deadline gap a timeout produces — it
    // never waits for the whole object. Deterministic without
    // sleeps: the first write is sized above the pipe capacity
    // (N1), so its return PROVES the reader drained chunks; the
    // writer then sets cancel, writes one more byte, and closes.
    // The trailing byte rules out an EOF-completes race (a blocked
    // read returns data, never EOF, before the close).
    #[test]
    fn v060_cancel_after_successful_read_chunk_aborts_with_deadline() {
        let mut fds = [0; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let read = unsafe { File::from_raw_fd(fds[0]) };
        let mut write = unsafe { File::from_raw_fd(fds[1]) };
        // Codex N1: enforce the capacity assumption — size the
        // first write from the pipe capacity with margin instead
        // of assuming a fixed 256 KiB payload exceeds it (on a
        // roomier pipe the old form passed via the entry check
        // without proving mid-read cancellation).
        let pipe_cap = unsafe { libc::fcntl(fds[0], libc::F_GETPIPE_SZ) };
        assert!(
            pipe_cap > 0,
            "pipe must report a positive capacity, got {pipe_cap}"
        );
        let first_write = pipe_cap as usize + 64 * 1024;
        let cancel = AtomicBool::new(false);
        let writer_cancel = &cancel;
        std::thread::scope(|s| {
            // `move`: the writer OWNS the write end, so it closes
            // when the writer finishes — a borrow would leak the FD
            // on this stack and the reader would block past EOF
            // forever (deadlock, not a timeout).
            s.spawn(move || {
                use std::io::Write as _;
                write.write_all(&vec![0x41u8; first_write]).unwrap();
                writer_cancel.store(true, Ordering::Relaxed);
                // Best-effort trailing byte: the reader may already
                // have aborted (Deadline) and closed the read end —
                // EPIPE here is the fix working, not a failure.
                let _ = write.write_all(&[0x42]);
            });
            let options = SnapshotOptions {
                pids: vec![],
                resolve_paths: false,
                limits: super::super::Limits::default(),
            };
            let mut work = Work {
                records_memory: Vec::new(),
                memory: None,
                options: &options,
                include_other: false,
                cancel: &cancel,
                started: Instant::now(),
                totals: WorkTotals::default(),
                gaps: BTreeSet::new(),
                cache: BTreeMap::new(),
                backing_limit: None,
                sidecar: resolve::ResolveSidecar::default(),
                resolve_staged: Vec::new(),
                resolve_bytes: 0,
                parsed_cache: None,
                usdt: None,
                prefill_used: 0,
            };
            assert!(
                matches!(work.read(read, usize::MAX), Err(GapReason::Deadline)),
                "cancel after a successful chunk must abort the read"
            );
        });
    }

    // Scan-time prefill (F8d restoration): the first export-bearing
    // parse fills the run-shared cache so later sessions under pool
    // contention hit instead of re-parsing the same bytes.
    #[test]
    fn scan_prefills_parsed_cache_for_export_bearing_modules() {
        let path = [
            "/usr/lib64/libcrypto.so.3",
            "/usr/lib/x86_64-linux-gnu/libcrypto.so.3",
            "/lib64/libcrypto.so.3",
        ]
        .into_iter()
        .find(|p| std::path::Path::new(p).exists());
        let Some(path) = path else {
            eprintln!("SKIP: no system libcrypto for the prefill test");
            return;
        };
        let mut file = std::fs::File::open(path).unwrap();
        let metadata = file.metadata().unwrap();
        let info = elf::inspect_file(&mut file, metadata.len()).unwrap();
        assert!(
            !info.exports.is_empty(),
            "system libcrypto must export OpenSSL APIs"
        );
        let pool = crate::observation_memory::MemoryPool::new(256 << 20);
        let cache = Rc::new(RefCell::new(
            crate::provider_observation::objects::ParseCache::new(),
        ));
        let options = SnapshotOptions {
            pids: vec![],
            resolve_paths: false,
            limits: super::super::Limits::default(),
        };
        let mut work = Work {
            records_memory: Vec::new(),
            memory: Some(pool),
            options: &options,
            include_other: false,
            cancel: &NEVER_CANCELLED,
            started: Instant::now(),
            totals: WorkTotals::default(),
            gaps: BTreeSet::new(),
            cache: BTreeMap::new(),
            backing_limit: None,
            sidecar: resolve::ResolveSidecar::default(),
            resolve_staged: Vec::new(),
            resolve_bytes: 0,
            parsed_cache: Some(cache.clone()),
            usdt: None,
            prefill_used: 0,
        };
        work.prefill_parsed_cache(&mut file, &metadata, &info);
        assert_eq!(
            cache.borrow().len(),
            1,
            "prefill must cache the export-bearing parse"
        );
    }

    // Catches accepting truncated/overflowing/non-file mappings as identities.
    #[test]
    fn malformed_maps_are_finite_errors() {
        for line in [
            b"garbage".as_slice(),
            b"1-2 r--p 0 00:01 nope /secret",
            b"2-1 r--p 0 00:01 1 /secret",
            b"1-2 r--p 0 00:100000000 1 /secret",
            b"1-2 r--p 0 00:01 1\0 /secret",
            b"10000000000000000-2 r--p 0 00:01 1 /secret",
        ] {
            assert_eq!(parse_line(line), Err(GapReason::MalformedMaps));
        }
        let parsed = parse_line(b"0000000a-000000bc r--p 0 00:01 42 /secret name").unwrap();
        assert_eq!(parsed.map_name(), "a-bc");
        assert_eq!(parsed.inode, 42);
    }

    // v0.6.0 D1: maps hints keep ` (deleted)` markers verbatim under
    // the machine bounds and never verify.
    #[test]
    fn v060_maps_spelling_keeps_deleted_verbatim_and_bounds() {
        let hint = maps_spelling_for(b"/usr/lib/libcrypto.so.3 (deleted)");
        assert_eq!(hint.spelling, "/usr/lib/libcrypto.so.3 (deleted)");
        assert_eq!(hint.source, MapsSource::ProcMaps);
        assert_eq!(hint.verification, MapsVerification::Unverified);
        // Non-UTF8 maps bytes escape losslessly.
        let hint = maps_spelling_for(b"/lib/\xff.so");
        assert_eq!(hint.spelling, "/lib/%FF.so");
        // Overlong spellings truncate marked.
        let long = "s".repeat(resolve::MACHINE_PATH_CHARS + 1);
        let hint = maps_spelling_for(long.as_bytes());
        assert_eq!(hint.spelling.chars().count(), resolve::MACHINE_PATH_CHARS);
        assert!(hint.spelling.ends_with('…'));
    }

    // v0.6.0 D1: machine publish re-proves the row's OWN retained
    // locator (never maps text); missing custody degrades finitely.
    #[test]
    fn v060_publish_reproves_own_locator_or_degrades() {
        let dir = std::env::temp_dir().join(format!("osslscope-publish-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let real = dir.join("lib.so");
        std::fs::write(&real, b"x").unwrap();
        let metadata = std::fs::metadata(&real).unwrap();
        let key = (Fingerprint::from(&metadata), None);
        let identity = (metadata.dev(), metadata.ino());
        let mut cache = BTreeMap::new();
        cache.insert(
            key.clone(),
            Cached {
                _memory: None,
                file: File::open(&real).unwrap(),
                info: Err(GapReason::NotElf),
                seen: true,
                locator: Some(real.clone()),
                locator_kind: LocatorKind::HostDirect,
            },
        );
        let process_dir = File::open("/proc/self").unwrap();
        let (path, reason) = publish_for_key(&cache, &key, identity, &process_dir);
        let path = path.expect("proven locator publishes");
        assert_eq!(path.path, real.to_string_lossy());
        assert_eq!(path.path_encoding, super::super::PathEncoding::Utf8);
        assert_eq!(path.locator_kind, super::super::LocatorKind::HostDirect);
        assert!(path.capture_unix_ms.is_some());
        assert_eq!(reason, None);
        // No locator: finite reason, never a path.
        cache.get_mut(&key).unwrap().locator = None;
        assert_eq!(
            publish_for_key(&cache, &key, identity, &process_dir),
            (None, Some(PathUnavailableReason::NoLocator))
        );
        // Unknown key: finite reason, never a path.
        let probe = dir.join("probe");
        std::fs::write(&probe, b"y").unwrap();
        let missing = (Fingerprint::from(&std::fs::metadata(&probe).unwrap()), None);
        assert_eq!(
            publish_for_key(&cache, &missing, identity, &process_dir),
            (None, Some(PathUnavailableReason::ResolveFailed))
        );
    }

    // v0.6.0 D3: a stored root-anchored locator re-proves through the
    // held proc dir and publishes its kind (no backing verification
    // needed — `/proc/self` is its own target, so this runs
    // unprivileged); a mismatched identity fails closed to
    // `ResolveFailed`, never the spelling.
    #[test]
    fn v060_publish_root_anchored_reproves_kind_or_fails_closed() {
        let lib = [
            "/usr/lib64/libcrypto.so.3",
            "/usr/lib/x86_64-linux-gnu/libcrypto.so.3",
            "/lib64/libcrypto.so.3",
        ]
        .into_iter()
        .find(|p| std::path::Path::new(p).exists());
        let Some(lib) = lib else {
            eprintln!("SKIP: no system libcrypto for the root-anchored publish test");
            return;
        };
        let metadata = std::fs::metadata(lib).unwrap();
        let key = (Fingerprint::from(&metadata), None);
        let identity = (metadata.dev(), metadata.ino());
        let mut cache = BTreeMap::new();
        cache.insert(
            key.clone(),
            Cached {
                _memory: None,
                file: File::open(lib).unwrap(),
                info: Err(GapReason::NotElf),
                seen: true,
                locator: Some(PathBuf::from(lib)),
                locator_kind: LocatorKind::ProcRootAnchored,
            },
        );
        let process_dir = File::open("/proc/self").unwrap();
        let (path, reason) = publish_for_key(&cache, &key, identity, &process_dir);
        let path = path.expect("root-anchored locator re-proves");
        // Canonical spelling (test-only oracle: `canonicalize` is
        // forbidden in production, fine as an expected value).
        let expected = std::fs::canonicalize(lib).unwrap();
        assert_eq!(path.path, expected.to_string_lossy());
        assert_eq!(path.locator_kind, LocatorKind::ProcRootAnchored);
        assert!(path.capture_unix_ms.is_some());
        assert_eq!(reason, None);
        // Wrong identity (stand-in for a recycled target): the
        // re-proof fails closed, never the retained spelling.
        assert_eq!(
            publish_for_key(&cache, &key, (1, 1), &process_dir),
            (None, Some(PathUnavailableReason::ResolveFailed))
        );
    }

    #[test]
    fn pooled_refusal_does_not_count_unperformed_inspections() {
        let options = SnapshotOptions::default();
        let pool = crate::observation_memory::MemoryPool::new(64 << 20);
        let metadata = std::fs::metadata("/bin/true").unwrap();
        let free = elf::parser_scratch_bytes(metadata.len()).unwrap() + 2048 - 1;
        let busy = pool.reserve((64 << 20) - free).unwrap();
        let mut work = Work {
            records_memory: Vec::new(),
            memory: Some(pool),
            options: &options,
            include_other: false,
            cancel: &NEVER_CANCELLED,
            started: Instant::now(),
            totals: WorkTotals::default(),
            gaps: BTreeSet::new(),
            cache: BTreeMap::new(),
            backing_limit: None,
            sidecar: resolve::ResolveSidecar::default(),
            resolve_staged: Vec::new(),
            resolve_bytes: 0,
            parsed_cache: None,
            usdt: None,
            prefill_used: 0,
        };
        for _ in 0..3 {
            assert_eq!(
                work.inspect(File::open("/bin/true").unwrap(), &metadata, None),
                Err(GapReason::ReadLimit)
            );
            assert_eq!(work.totals.read_bytes, 0);
            assert_eq!(work.totals.objects_inspected, 0);
            assert!(work.cache.is_empty());
        }
        drop(busy);
        work.inspect(File::open("/bin/true").unwrap(), &metadata, None)
            .unwrap();
        assert_eq!(work.totals.read_bytes, metadata.len() + 1);
        assert_eq!(work.totals.objects_inspected, 1);
        work.inspect(File::open("/bin/true").unwrap(), &metadata, None)
            .unwrap();
        assert_eq!(work.totals.read_bytes, metadata.len() + 1);
    }

    // Catches reading or reusing cached bytes after stale metadata admission.
    #[test]
    fn changed_descriptor_is_rejected_before_read_admission_or_cache_reuse() {
        use std::io::Write as _;
        let path = std::env::temp_dir().join(format!("osslscope-admission-{}", std::process::id()));
        let mut writer = File::create(&path).unwrap();
        writer.write_all(b"not ELF").unwrap();
        let metadata = writer.metadata().unwrap();
        let options = SnapshotOptions::default();
        let mut work = Work {
            records_memory: Vec::new(),
            memory: None,
            options: &options,
            include_other: false,
            cancel: &NEVER_CANCELLED,
            started: Instant::now(),
            totals: WorkTotals::default(),
            gaps: BTreeSet::new(),
            cache: BTreeMap::new(),
            backing_limit: None,
            sidecar: resolve::ResolveSidecar::default(),
            resolve_staged: Vec::new(),
            resolve_bytes: 0,
            parsed_cache: None,
            usdt: None,
            prefill_used: 0,
        };
        assert_eq!(
            work.inspect(File::open(&path).unwrap(), &metadata, None),
            Err(GapReason::NotElf)
        );
        writer.write_all(b"grown").unwrap();
        assert_eq!(
            work.inspect(File::open(&path).unwrap(), &metadata, None),
            Err(GapReason::Changed)
        );
        let mut fresh = Work {
            records_memory: Vec::new(),
            memory: None,
            options: &options,
            include_other: false,
            cancel: &NEVER_CANCELLED,
            started: Instant::now(),
            totals: WorkTotals::default(),
            gaps: BTreeSet::new(),
            cache: BTreeMap::new(),
            backing_limit: None,
            sidecar: resolve::ResolveSidecar::default(),
            resolve_staged: Vec::new(),
            resolve_bytes: 0,
            parsed_cache: None,
            usdt: None,
            prefill_used: 0,
        };
        assert_eq!(
            fresh.inspect(File::open(&path).unwrap(), &metadata, None),
            Err(GapReason::Changed)
        );
        assert_eq!(fresh.totals.read_bytes, 0);
        assert_eq!(fresh.totals.objects_inspected, 0);
        fs::remove_file(path).unwrap();
    }

    struct I3Overlay {
        base: std::path::PathBuf,
        merged: std::path::PathBuf,
    }
    impl I3Overlay {
        fn mount(scratch: &std::path::Path) -> Self {
            let base = scratch.join("overlay");
            for name in ["lower", "upper", "work", "merged"] {
                fs::create_dir_all(base.join(name)).unwrap();
            }
            let status = std::process::Command::new("mount")
                .args([
                    "-t",
                    "overlay",
                    "overlay",
                    "-o",
                    &format!(
                        "lowerdir={},upperdir={},workdir={}",
                        base.join("lower").display(),
                        base.join("upper").display(),
                        base.join("work").display()
                    ),
                ])
                .arg(base.join("merged"))
                .status()
                .unwrap();
            assert!(status.success(), "overlay mount requires privilege");
            Self {
                merged: base.join("merged"),
                base,
            }
        }
    }
    impl Drop for I3Overlay {
        fn drop(&mut self) {
            let _ = std::process::Command::new("umount")
                .arg(&self.merged)
                .status();
            let _ = fs::remove_dir_all(&self.base);
        }
    }
    fn i3_build_so(dir: &std::path::Path, name: &str, source: &str) -> std::path::PathBuf {
        let src = dir.join(format!("{name}.c"));
        let out = dir.join(name);
        fs::write(&src, source).unwrap();
        let result = std::process::Command::new("cc")
            .args(["-shared", "-fPIC", "-Wl,--build-id=none", "-o"])
            .arg(&out)
            .arg(src)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        out
    }
    struct I3Child(std::process::Child);
    impl I3Child {
        fn spawn(scratch: &std::path::Path, paths: &[std::path::PathBuf]) -> Self {
            use std::io::BufRead as _;
            let executable = scratch.join("mmap-child");
            if !executable.exists() {
                let src = scratch.join("mmap-child.c");
                fs::write(
                    &src,
                    r#"
                    #include <sys/mman.h>
                    #include <sys/stat.h>
                    #include <fcntl.h>
                    #include <stdio.h>
                    #include <unistd.h>
                    int main(int argc, char **argv) {
                        for (int i = 1; i < argc; ++i) {
                            int fd = open(argv[i], O_RDONLY); struct stat st;
                            if (fd < 0 || fstat(fd, &st)) return 2;
                            void *at = mmap(0, st.st_size, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0);
                            if (at == MAP_FAILED) return 3;
                            { volatile char touch = ((char *)at)[0]; (void)touch; }
                            close(fd);
                        }
                        puts("ready"); fflush(stdout);
                        while (getchar() != EOF) {}
                        return 0;
                    }
                "#,
                )
                .unwrap();
                let result = std::process::Command::new("cc")
                    .args(["-o"])
                    .arg(&executable)
                    .arg(src)
                    .output()
                    .unwrap();
                assert!(
                    result.status.success(),
                    "{}",
                    String::from_utf8_lossy(&result.stderr)
                );
            }
            let mut child = std::process::Command::new(&executable)
                .args(paths)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            let mut line = String::new();
            std::io::BufReader::new(child.stdout.take().unwrap())
                .read_line(&mut line)
                .unwrap();
            assert_eq!(line, "ready\n");
            Self(child)
        }
        fn pid(&self) -> u32 {
            self.0.id()
        }
    }
    impl Drop for I3Child {
        fn drop(&mut self) {
            drop(self.0.stdin.take());
            assert!(self.0.wait().unwrap().success());
        }
    }
    struct I3HookGuard;
    impl Drop for I3HookGuard {
        fn drop(&mut self) {
            *VERIFY_PARSE_HOOK.lock().unwrap() = None;
        }
    }

    // Catches publishing post-copy-up bytes as Verified for a pre-copy-up
    // mapping (ER-5E-I3). A rendezvous lands a different-bytes copy-up
    // deterministically inside the verify→parse window — no sleeps: the
    // snapshot reports each verification and waits; this thread copies up
    // exactly when the overlay mapping verifies, then releases. RED
    // publishes the upper hash as Verified; GREEN revalidates before
    // publication and downgrades to a locator candidate.
    #[test]
    #[ignore = "requires privileged overlay mount + map_files/pagemap (5E-I3)"]
    fn copyup_between_verify_and_parse_downgrades_to_candidate() {
        use sha2::Digest as _;
        use std::os::unix::fs::{FileExt as _, MetadataExt as _};
        let scratch = std::env::temp_dir().join(format!(
            "osslscope-i3-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&scratch).unwrap();
        struct Scratch(std::path::PathBuf);
        impl Drop for Scratch {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _scratch = Scratch(scratch.clone());
        let overlay = I3Overlay::mount(&scratch);
        let lower = i3_build_so(
            &overlay.base.join("lower"),
            "PRIVATE_CANARY_i3",
            "int OSSL_provider_init(void) { return 11; }",
        );
        let upper_src = i3_build_so(
            &scratch,
            "PRIVATE_CANARY_i3_upper",
            "int OSSL_provider_init(void) { return 99; } int EVP_MD_fetch(void) { return 42; }",
        );
        let upper_bytes = fs::read(&upper_src).unwrap();
        let merged = overlay.merged.join("PRIVATE_CANARY_i3");
        let child = I3Child::spawn(&scratch, &[merged.clone()]);
        let merged_meta = fs::metadata(&merged).unwrap();
        let merged_id = (merged_meta.dev(), merged_meta.ino());
        let lower_hash: String = sha2::Sha256::digest(fs::read(&lower).unwrap())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let upper_hash: String = sha2::Sha256::digest(&upper_bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_ne!(lower_hash, upper_hash, "copy-up must change bytes");
        let (observed_tx, observed) = std::sync::mpsc::channel();
        let (proceed_tx, proceed_rx) = std::sync::mpsc::channel();
        *VERIFY_PARSE_HOOK.lock().unwrap() = Some(VerifyParseRendezvous {
            observed: observed_tx,
            proceed: proceed_rx,
        });
        let _hook_guard = I3HookGuard;
        let pid = child.pid();
        let mut copied_up = false;
        let result = std::thread::scope(|scope| {
            let snapshot = scope.spawn(|| {
                let result = snapshot(&SnapshotOptions {
                    pids: vec![pid],
                    ..Default::default()
                });
                // Release the rendezvous consumer: no more events can arrive.
                *VERIFY_PARSE_HOOK.lock().unwrap() = None;
                result
            });
            for (dev, ino) in &observed {
                if (dev, ino) == merged_id && !copied_up {
                    let writer = fs::OpenOptions::new()
                        .read(true)
                        .write(true)
                        .open(&merged)
                        .unwrap();
                    writer.write_all_at(&upper_bytes, 0).unwrap();
                    writer.sync_all().unwrap();
                    assert!(
                        overlay
                            .base
                            .join("upper/PRIVATE_CANARY_i3")
                            .metadata()
                            .is_ok(),
                        "copy-up proof: upper file must exist"
                    );
                    copied_up = true;
                }
                if proceed_tx.send(()).is_err() {
                    break;
                }
            }
            snapshot.join().unwrap()
        });
        assert!(copied_up, "the copy-up never landed in the window");
        let process = result
            .processes
            .iter()
            .find(|p| p.pid == pid)
            .expect("child must be inventoried");
        // The parse read post-copy-up bytes through the retained FD; those
        // bytes must never publish as Verified for the old lower mapping.
        assert!(
            process.modules.iter().all(|m| {
                m.info.sha256 != upper_hash || m.identity_status != IdentityStatus::Verified
            }),
            "upper bytes published as Verified: {result:?}"
        );
        let upper = process
            .modules
            .iter()
            .find(|m| m.info.sha256 == upper_hash)
            .expect("parse must have read post-copy-up bytes");
        assert_eq!(
            upper.identity_status,
            IdentityStatus::LocatorCandidate,
            "post-window bytes must downgrade: {result:?}"
        );
        assert!(
            result
                .gaps
                .iter()
                .any(|gap| gap.reason == GapReason::IdentityUnverified),
            "downgrade must record unverified identity: {result:?}"
        );
    }

    /// Owned test child: SIGKILL + reap on drop, so no stray or
    /// zombie child survives any path (duplicated from the
    /// resolve suite — same repo precedent as the integration
    /// target helpers).
    struct ChildGuard(std::process::Child);

    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// Spawn `sh -c 'read x; exec /bin/sleep 60'`: the child sits
    /// in `read` until the hook writes its stdin, then execs —
    /// `execve` without a starttime change (the F2 shape).
    /// Returns the guarded child plus its taken stdin.
    fn spawn_exec_child(
        env_extra: Option<(&str, &std::ffi::OsStr)>,
    ) -> (ChildGuard, std::process::ChildStdin) {
        use std::process::Stdio;
        let mut command = std::process::Command::new("/bin/sh");
        command
            .arg("-c")
            .arg("read x; exec /bin/sleep 60")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if let Some((key, value)) = env_extra {
            command.env(key, value);
        }
        let mut child = ChildGuard(command.spawn().unwrap());
        let stdin = child.0.stdin.take().unwrap();
        (child, stdin)
    }

    #[test]
    fn v060f2_exec_mid_sample_reports_changed() {
        // F2: an exec landing between the exe sample and the
        // continuity re-sample must report `Changed` with no
        // value — never the stale pre-exec spelling. The hook
        // releases the blocked child and returns only after the
        // kernel reports the flipped spelling, so both samples
        // straddle the exec deterministically (no timing).
        use std::io::Write as _;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::{Duration, Instant};
        let (child, mut stdin) = spawn_exec_child(None);
        let pid = child.0.id();
        let exe_link = format!("/proc/{pid}/exe");
        let before = std::fs::read_link(&exe_link).unwrap();
        let dir = File::open(format!("/proc/{pid}")).unwrap();
        let before_hook = before.clone();
        let (starttime, _) = incarnation_direct(&dir).expect("live target");
        let fired = std::sync::Arc::new(AtomicBool::new(false));
        let fired_clone = fired.clone();
        resolve::set_hook(Some(Box::new(move |event| {
            if event == resolve::HookEvent::AfterExeSample
                && !fired_clone.swap(true, Ordering::SeqCst)
            {
                stdin.write_all(b"x\n").unwrap();
                // The write guarantees the exec; the bound below
                // is a hang detector, never a timing assumption.
                let deadline = Instant::now() + Duration::from_secs(10);
                loop {
                    if std::fs::read_link(&exe_link).unwrap() != before_hook {
                        break;
                    }
                    assert!(Instant::now() < deadline, "exec must land");
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
        })));
        let (_comm, _comm_status, exe, exe_status) = read_comm_exe(&dir, starttime);
        resolve::set_hook(None);
        assert!(
            fired.load(Ordering::SeqCst),
            "hook must fire (anti-vacuity)"
        );
        assert_eq!(exe, None);
        assert_eq!(exe_status, IdentityAvailability::Changed);
        // Post-assertions: the target exec'd (not exited) and its
        // starttime never moved — this is the pure F2 shape.
        let (start_after, _) = incarnation_direct(&dir).expect("target survives the exec");
        assert_eq!(starttime, start_after);
        assert_ne!(
            std::fs::read_link(format!("/proc/{pid}/exe")).unwrap(),
            before
        );
    }

    #[test]
    fn v060f2_exec_mid_sample_keeps_inventory() {
        // F2 at the record layer: the same mid-sample exec must
        // degrade only the exe fact — the full snapshot record
        // keeps the modules mapped by the post-exec image
        // (LD_PRELOADed libcrypto), with exe null + `Changed`.
        use std::io::Write as _;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::{Duration, Instant};
        let lib = [
            "/usr/lib64/libcrypto.so.3",
            "/usr/lib/x86_64-linux-gnu/libcrypto.so.3",
            "/lib64/libcrypto.so.3",
        ]
        .into_iter()
        .find(|p| std::path::Path::new(p).exists())
        .expect("HOST exec-inventory test requires a system libcrypto");
        let (child, mut stdin) = spawn_exec_child(Some(("LD_PRELOAD", std::ffi::OsStr::new(lib))));
        let pid = child.0.id();
        let exe_link = format!("/proc/{pid}/exe");
        let before_hook = std::fs::read_link(&exe_link).unwrap();
        let fired = std::sync::Arc::new(AtomicBool::new(false));
        let fired_clone = fired.clone();
        resolve::set_hook(Some(Box::new(move |event| {
            if event == resolve::HookEvent::AfterExeSample
                && !fired_clone.swap(true, Ordering::SeqCst)
            {
                stdin.write_all(b"x\n").unwrap();
                let deadline = Instant::now() + Duration::from_secs(10);
                loop {
                    if std::fs::read_link(&exe_link).unwrap() != before_hook {
                        break;
                    }
                    assert!(Instant::now() < deadline, "exec must land");
                    std::thread::sleep(Duration::from_millis(1));
                }
                // The exe link flips before ld.so maps the
                // preloaded libraries: a maps sample taken at
                // the flip can see the transitional image
                // (sleep + ld only, libcrypto not yet mapped)
                // and deterministically yields no libcrypto
                // module. Wait for the settled post-exec
                // image — the lib stays mapped while `sleep
                // 60` runs, so anything the product samples
                // afterwards keeps it. Same hang-detector
                // bound, never a timing assumption.
                let maps_link = format!("/proc/{pid}/maps");
                loop {
                    let maps = std::fs::read(&maps_link).unwrap();
                    if maps.windows(b"libcrypto".len()).any(|w| w == b"libcrypto") {
                        break;
                    }
                    assert!(Instant::now() < deadline, "post-exec image must settle");
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
        })));
        let result = snapshot(&SnapshotOptions {
            pids: vec![pid],
            ..Default::default()
        });
        resolve::set_hook(None);
        assert!(
            fired.load(Ordering::SeqCst),
            "hook must fire (anti-vacuity)"
        );
        let process = result
            .processes
            .iter()
            .find(|p| p.pid == pid)
            .expect("child must be inventoried");
        assert_eq!(process.exe, None);
        assert_eq!(process.exe_status, IdentityAvailability::Changed);
        assert!(
            !process.modules.is_empty(),
            "identity must not discard inventory: {result:?}"
        );
        assert!(
            process
                .modules
                .iter()
                .any(|m| m.info.file_soname.as_deref() == Some("libcrypto.so.3")),
            "post-exec libcrypto must be inventoried: {result:?}"
        );
    }

    // P0-5 counted-not-listed: a live self-scan classifies its own
    // executable mappings (own binary plus libc at minimum), and
    // the three buckets never exceed the mappings attempted (each
    // mapping lands in at most one bucket; dedup repeats reuse the
    // earlier count; non-executable mappings never enter).
    #[test]
    fn self_scan_counts_other_objects_within_attempts() {
        let result = snapshot(&SnapshotOptions {
            pids: vec![std::process::id()],
            ..Default::default()
        });
        assert_eq!(result.processes.len(), 1);
        let counts = result.processes[0].other_objects;
        assert!(
            counts.verified + counts.candidate > 0,
            "self-scan must classify Others: {counts:?}"
        );
        assert!(
            (counts.verified + counts.candidate + counts.failed) as usize
                <= result.totals.objects_attempted,
            "counts exceed attempts: {counts:?} vs {:?}",
            result.totals
        );
    }

    // P0-6 negative leg (deterministic in every lane): a reaped
    // child is gone, so its /proc open fails ENOENT — which must
    // NOT cross into the gap. Bare gaps stay byte-identical, never
    // a synthesized denial.
    #[test]
    fn dead_pid_gap_carries_no_errno() {
        let mut child = ChildGuard(std::process::Command::new("/bin/true").spawn().unwrap());
        let pid = child.0.id();
        assert!(child.0.wait().unwrap().success());
        let result = snapshot(&SnapshotOptions {
            pids: vec![pid],
            ..Default::default()
        });
        assert!(
            result.processes.is_empty(),
            "reaped pid must not sample: {result:?}"
        );
        assert_eq!(result.gaps.len(), 1, "one gap for the dead pid: {result:?}");
        let gap = &result.gaps[0];
        assert_eq!(gap.pid, Some(pid));
        assert_eq!(gap.reason, GapReason::ProcessUnavailable);
        assert_eq!(gap.errno, None);
        assert_eq!(gap.actor_euid, None);
    }

    // P0-6 positive leg: PID 1's maps must ACTUALLY deny this
    // observer (EPERM/EACCES) for the lane to prove preservation —
    // otherwise it skips loudly. Root always skips: it is never
    // denied here.
    #[test]
    fn permission_denied_procfs_open_preserves_errno() {
        // SAFETY: geteuid takes no arguments and always succeeds.
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("SKIP permission leg: running as root");
            return;
        }
        let expected = match std::fs::File::open("/proc/1/maps") {
            Err(error) => error
                .raw_os_error()
                .filter(|errno| *errno == libc::EPERM || *errno == libc::EACCES),
            Ok(_) => None,
        };
        let Some(expected) = expected else {
            eprintln!("SKIP: PID 1 maps readable or unusually denied here");
            return;
        };
        let result = snapshot(&SnapshotOptions {
            pids: vec![1],
            ..Default::default()
        });
        assert!(
            result.gaps.iter().any(|gap| {
                gap.pid == Some(1)
                    && gap.reason == GapReason::ProcessUnavailable
                    && gap.errno == Some(expected)
            }),
            "maps denial must preserve errno {expected}: {result:?}"
        );
        for gap in result.gaps.iter().filter(|gap| gap.pid == Some(1)) {
            assert!(
                gap.errno
                    .is_none_or(|errno| errno == libc::EPERM || errno == libc::EACCES),
                "only denials cross from these sites: {gap:?}"
            );
        }
    }
}
