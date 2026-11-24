//! The command line companion, for scripts and AI agents: `VibeVerify-cli.exe <command>
//! [arguments]` (contract 2, the same in every VibeWare app), a console program beside the
//! window's exe (src/bin/vibeverify-cli.rs hands over here). This file is `companion.rs`, not
//! `cli.rs`: the window's exe already has its own `cli.rs` (`VibeVerify.exe <file> [hash]` and the
//! old text `--check`), family rule F5. Exactly one JSON document on stdout and an exit code; no
//! window, dialog, elevation, release-list check or prefs write, and no network traffic of its
//! own.
//!
//! It judges as the window does, with the window's engine: `check` is the window's one-file
//! checks and its checksum-list run (`cli::file_facts`, `cli::list_facts`: the facts `--check`
//! prints from, so the two never judge one file differently), `cert` its certificate view
//! (`cert::inspect` with no password, chains built offline), `sums` its "Create SHA256SUMS"
//! (`sums::list`, `hash::hash_file`, `sums::render`), `keys` the keys it trusts. A verdict is a
//! result, not an error: `ok` true, exit 0, `verdict.code` keeping `--check`'s numbers.
//!
//! Trust comes only from the window (F18): VibeWare's built-in key and the keys the person added
//! under Keys…, read read-only from prefs.json with a cap (never the window's loader, which can
//! keep a garbled file aside). No option takes a key, a certificate, a signature or a password; a
//! key file beside a download is never used; a PFX is opened with the empty password only, and
//! one that needs another is `needs_window`. Look online (an AIA fetch) stays in the window.
//!
//! Paths (F13, strict for this app): every path argument, and every path a checksum list names,
//! becomes a `cli_guard::Checked` before anything opens it, and no `\\server\share` path is taken
//! at all (VibeVerify remembers no places and a planted share gains its user nothing): network
//! files are read through a mapped drive letter only. The one file it writes is a new SHA256SUMS
//! (`sums`), put in place by the guard's writer, which never replaces anything (F23).
//!
//! The family's shared plumbing does the rest (`cli_core`: the command table below is what the
//! parser takes and what `help` says, the envelope, `--out` checked before any work, the panic
//! document; `cli_guard`: the path rule and the writers; `cli_runs`: `start check|sums`, `status`,
//! `stop`, `runs`). An error's `message` is always one of the fixed sentences here or in the
//! shared files: what the caller typed and what came from outside goes beside it, in `path`,
//! `value`, `detail`, `state`, `items` and `lossy`.

// Core's `Failure` is the error of every step here (some 180 bytes), handed straight up to core.
#![allow(clippy::result_large_err)]

use crate::cli_core::{self as core, Arg, Call, Cmd, Def, Failure, J, Kind, Opt, Outcome, Type, Usage};
use crate::cli_guard::{self as guard, Checked, Places, Protected};
use crate::cli_runs::{self, RunState};
use crate::expected::{self, Expected, Pasted};
use crate::hash::Algo;
use crate::minisign::{Key, Outcome as Signed};
use crate::verdict::{Facts, Proof, Sig, Source};
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

/// The background run's own command (`start` starts it): not in `help`, not for people.
pub const CHILD: &str = "_detached";
/// A panic's one sentence (`internal`): nothing of the panic's own text, which may hold anything.
pub const INTERNAL: &str = "Something went wrong inside VibeVerify; this is a bug.";
const APP_NAME: &str = "vibeverify";
/// A name in a `summary` (the caller's own file or folder name) at most this long.
const SUMMARY_NAME: usize = 40;
/// `check`: the most paths on one line (the answer holds one entry for each).
const TARGETS_MAX: usize = 64;
/// `check --limit`: the rows of checksum lists listed in all (what did not match), by default and
/// at most; a background check's run file holds at most `START_ITEMS_MAX`.
const ITEMS_DEFAULT: u64 = 50;
const ITEMS_MAX: u64 = 1000;
const START_ITEMS_MAX: u64 = 200;
/// `cert --limit`: the certificates and requests listed (a P7B can hold thousands).
const ENTRIES_DEFAULT: u64 = 20;
const ENTRIES_MAX: u64 = 1000;
/// Subject alternative names listed per certificate, beside `sans_total`.
const SANS_LISTED: usize = 100;
/// `keys --limit`.
const KEYS_DEFAULT: u64 = 100;
const KEYS_MAX: u64 = 1000;
/// The most of prefs.json read (the window's own file is a few KB).
const PREFS_CAP: u64 = 1 << 20;
/// The most a run file may hold: above VibeVerify's own biggest (64 targets of three paths of at
/// most 32 768 characters each and 200 list rows of one such path, JSON-escaped: about 77 MB; the
/// test `the_biggest_run_file_fits_the_read_cap` builds it).
const RUN_FILE_CAP: u64 = 96 << 20;
/// Outside words (a signer's or a key's name, a product, a file a signature names): cleaned
/// (`minisign::clean`) and at most this many characters, at the source; a run file's are held to
/// the same when it is read back.
const TEXT_CAP: usize = 200;
/// The engine's and Windows' own words (`detail`).
const DETAIL_CAP: usize = 600;
/// A certificate's names (subject, issuer, a SAN).
const NAME_CAP: usize = 512;
/// A path or a relative name, in characters (Windows' longest path; a checksum list's line is at
/// most 32 KB).
const PATH_CAP: usize = 32_768;
/// `--expect` at most this long (the longest hash with a label and spaces is far shorter).
const EXPECT_CAP: usize = 1024;
/// How often a background run looks for a stop request, and how often it saves its file.
const POLL_MS: u64 = 250;
const SAVE_MS: u64 = 2_500;
/// The most rows an error lists in `items` (`detail` says how many there were).
const ERROR_ITEMS: usize = 50;

/// An object in the order written.
macro_rules! obj {
    ($($k:literal => $v:expr),* $(,)?) => { J::Obj(vec![$(($k.to_string(), J::from($v))),*]) };
}

// ---------- the words results use (help lists them; a run file read back must use them) ----------

const VERDICT_WORDS: &[&str] = &["verified", "failed", "nothing", "intact"];
const REASONS: &[&str] = &[
    "mismatch",
    "signature_bad",
    "list_signature_bad",
    "windows_invalid",
    "missing",
    "unreadable",
    "refused",
    "bad_lines",
    "changed",
    "stopped",
    "vibeware_signature",
    "given_match",
    "signed_list_match",
    "publisher_signature",
    "weak_match",
    "unsigned_list_match",
    "signed_for_another_name",
    "unknown_key",
    "windows_signed_only",
    "windows_untrusted",
    "nothing_to_compare",
    "nothing_matched",
    "no_list",
    "list_unreadable",
];
const PROOFS: &[&str] = &["given", "signed_list", "unsigned", "weak"];
const ALGOS: &[&str] = &["sha256", "sha512", "sha1", "md5"];
const SIG_STATES: &[&str] = &["good", "bad", "unknown_key", "wrong_name", "not_a_release", "unsupported", "changed"];
const MINISIGN_STATES: &[&str] = &["none", "good", "bad", "unknown_key", "wrong_name", "not_a_release", "unsupported", "changed", "pgp", "unreadable", "not_checked"];
const WINDOWS_STATES: &[&str] = &["signed", "not_signed", "not_signable", "invalid", "untrusted", "error"];
const WINDOWS_NOTES: &[&str] = &["revocation_not_checked", "in_use", "changed"];
const ZONES: &[&str] = &["this_computer", "local_intranet", "trusted_sites", "internet", "restricted_sites", "unknown"];
const PROBLEMS: &[&str] = &["stopped", "changed", "unreadable", "refused"];
const ITEM_STATES: &[&str] = &["mismatch", "unreadable", "changed", "missing", "refused", "not_listed"];
const FROM_WORDS: &[&str] = &["argument", "file"];
const WITHHELD: &[&str] = &["host_url_path", "referrer_url_path"];
const CHAIN_STATES: &[&str] = &["trusted", "distrusted", "revoked", "unchecked_algorithm", "bad_signature", "not_time_valid", "invalid", "incomplete", "self_signed_untrusted", "untrusted_root", "weak_signature", "doubts", "not_built"];
const TRUST_PROBLEMS: &[(u32, &str)] = &[
    (0x1, "not_time_valid"),
    (0x4, "revoked"),
    (0x8, "not_signature_valid"),
    (0x10, "not_valid_for_usage"),
    (0x20, "untrusted_root"),
    (0x40, "revocation_unknown"),
    (0x80, "cyclic"),
    (0x100, "invalid_extension"),
    (0x200, "invalid_policy"),
    (0x400, "invalid_basic_constraints"),
    (0x800 | 0x1000 | 0x2000 | 0x4000 | 0x8000, "invalid_name_constraints"),
    (0x10000, "partial_chain"),
    (0x100000, "weak_signature"),
    (0x1000000, "offline_revocation"),
    (0x2000000, "no_issuance_policy"),
    (0x4000000, "explicit_distrust"),
    (0x8000000, "unsupported_critical_ext"),
];
const VALIDITY: &[&str] = &["valid", "expiring", "expired", "not_yet_valid"];
const KEY_MATCH: &[&str] = &["matches", "for_another", "no_match", "cannot_tell", "no_key"];
const REQUEST_SIG: &[&str] = &["ok", "bad", "unknown"];
const TONES: &[&str] = &["ok", "warn", "danger", "neutral"];
const PFX: &[&str] = &["none", "open", "locked"];
const KEY_SOURCES: &[&str] = &["in_file", "key_file"];

// ---------- the command table (what the parser takes and help says) ----------

const CHECK_RESULT: &str = "summary (the worst verdict and, for one path, its file or folder name as given, cut to 40 characters), verdict { code, word, reason } (the worst of the targets': 1 failed, then 2 nothing, then 3 intact, then 0 verified), proof (one target: its proof; several: null), keys_unreadable (true: prefs.json could not be read, so keys the person added are not known and a signature may read unknown_key wrongly), withheld, targets [ one per path, in order, each with kind: file { path, size, modified, hashes { sha256, sha512, sha1, md5 } (the ones computed; null when the file could not be read), hash_problem { state, detail } (null when it was read), expected { algo, value, from (argument: --expect; file: the checksum file beside it), file (that checksum file's path), matches, weak } (null: nothing to compare with), expected_unread { file, detail } (a checksum file beside it that could not be read), list_signature { state, signer, vibeware, key_id, detail } (the minisign signature of that checksum file; null: none beside it, or no checksum file), minisign { state, signer, vibeware, key_id, product, version, signed_for, names_file, detail } (the file's own <file>.minisig or <file>.sig), windows { state, signer, catalog, note, detail, revocation_checked (always false) }, from { zone, zone_name, host_url, referrer_url } (the download mark; null: none), from_unreadable (Windows' words when a mark may be there and could not be read), marks_kept (false: its drive keeps no download marks, so none says nothing), verdict { code, word, reason }, proof } | list { list, folder, counts { matched, mismatch, missing, not_listed, unreadable, refused, bad_lines }, bad_lines [ { line, detail } ] (the first 50 lines of the list that could not be read), bad_lines_total, items [ { path, state, detail } ] (every listed or unlisted file that is not a match, relative to the folder, within --limit), items_total, signature { state, signer, vibeware, key_id, detail } (the list's own <list>.minisig; null: none), stopped, verdict { code, word, reason }, proof } | folder { folder, verdict { code, word, reason }, detail } (a folder with no checksum list at its top: nothing to check against) ], items_total, more.";

const CHECK: Cmd = Cmd {
    name: "check",
    purpose: "Check downloads as the window does: each file's hashes against a value given or a checksum file beside it, its minisign signature, Windows' code signature and where it came from; a folder or a checksum list (SHA256SUMS and the like) checks every file the list names. The verdict is a result: code 0 verified, 1 failed, 2 nothing to check against (or unreadable), 3 intact but not verified.",
    args: &[Arg {
        name: "target",
        ty: Type::Path,
        required: true,
        many: true,
        meaning: "A file, a folder (checked against the checksum list at its top), or a checksum list (SHA256SUMS, x.iso.sha256: the file it is for, or every file it names in its folder). Up to 64.",
    }],
    options: &[
        Opt::value("--expect", Type::Text("hash"), Def::None, "The hash the file should have, in any shape a web page shows it (hex, with or without sha256: in front; its length says the algorithm). One file only. A match proves only that the file is the one that value is for (proof given), nothing about who made it."),
        Opt { name: "--algo", kind: Kind::Repeat(3), ty: Type::Words(&["sha512", "sha1", "md5"]), default: Def::None, meaning: "Also compute this hash of each file (SHA-256 always is, and the algorithm of the value compared with). A checksum list is checked with the algorithm each of its lines has. Repeats." },
        core::private("Show the download mark's full address (scheme, host and path; the query is never shown, a pre-signed link's token sits there). Without it host_url and referrer_url are scheme and host only."),
        core::limit(1, ITEMS_MAX, ITEMS_DEFAULT, "How many rows of checksum lists are listed in all (the files that did not match); a background check lists at most 200."),
    ],
    examples: &["check D:\\Downloads\\ubuntu-26.04-desktop-amd64.iso --expect 8f2a0c1d9e7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a19", "check D:\\Downloads\\VibeFTP_0.2.2_x64-setup.exe", "check D:\\Archive\\2025 --limit 200", "check D:\\Downloads\\SHA256SUMS --out D:\\Temp\\check.json"],
    result: CHECK_RESULT,
    values: &[
        ("verdict.word", VERDICT_WORDS),
        ("verdict.reason", REASONS),
        ("proof", PROOFS),
        ("hashes", ALGOS),
        ("hash_problem.state", PROBLEMS),
        ("expected.from", FROM_WORDS),
        ("list_signature.state", SIG_STATES),
        ("minisign.state", MINISIGN_STATES),
        ("windows.state", WINDOWS_STATES),
        ("windows.note", WINDOWS_NOTES),
        ("from.zone_name", ZONES),
        ("items.state", ITEM_STATES),
        ("withheld", WITHHELD),
    ],
    notes: &[
        "verdict.code is VibeVerify --check's number: 0 verified (a SHA-256 or SHA-512 given or in a checksum list whose own signature checks out with a trusted key matches, or a minisign signature checks out with one), 1 failed (a mismatch, a bad signature on the file or its list, Windows' code signature invalid, a listed file missing, unreadable or refused, a line of a list that cannot be read), 2 nothing to check against (or the file could not be read, or a list check was stopped first), 3 intact, not verified (the only match is with a checksum list that has no signature that counts, or by MD5 or SHA-1).",
        "proof says what a match proves: given, the file matches the value the caller passed (nothing about who made it: a value taken from the same page as the download proves only that it arrived whole); signed_list, a checksum list whose minisign signature checks out with a trusted key vouches for the value; unsigned, a checksum list with no signature that counts (it came from the same place as the download); weak, matched by MD5 or SHA-1, which can be forged. null: no match.",
        "Signatures are judged only with the keys VibeVerify trusts: its built-in key and the ones the person added in the window (keys lists them). A minisign.pub beside a download or inside a list is never used, and no option takes a key.",
        "Paths inside a checksum list are never followed outside its folder: an absolute path, a drive, a .. that leaves it, a stream, a device name or a server is refused (items state refused, detail a word), and every listed file is opened only once the path rule has taken it.",
        "Links are never read: a target, a listed file, a checksum or signature file beside a target, a certificate or --key file that is a symbolic link or junction (it may lead to another machine), a device, or an online-only cloud placeholder (reading it would download it) is refused before anything reads it: a target or a file beside one stops the check (state link, link_elsewhere, device or online_only), a listed file is a refused row with that word as detail. Online-only folders a list names are not gone into; the files it names there are refused rows (online_only). What remains: the engine opens a judged file by its name, so a link swapped in between the look and that open is not seen.",
        "Windows' code signature is checked with its cache only for revocation lists and missing certificates (WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT); when revocation could not be checked from the cache, windows.note says revocation_not_checked, and revocation_checked is always false. A background check's stop waits for that check of the file under way to end.",
    ],
    startable: true,
    ends: true,
    ..Cmd::EMPTY
};

const CERT: Cmd = Cmd {
    name: "cert",
    purpose: "Read a certificate file (PEM, DER, P7B, PFX, a certificate request, a private key) in plain facts: each certificate's names, validity, key, usages, fingerprints and its chain as Windows builds it offline, and whether a private key in it (or in --key) belongs to it. A private key's secret is never read out, shown or kept.",
    args: &[Arg { name: "file", ty: Type::Path, required: true, many: false, meaning: "The certificate file (at most 4 MB)." }],
    options: &[
        Opt::value("--key", Type::Path, Def::None, "A private key file to compare with the certificates (PEM or DER, unencrypted; what Match a key… does in the window)."),
        core::limit(1, ENTRIES_MAX, ENTRIES_DEFAULT, "How many certificates and requests are listed (in the file's order); a chain is built for each one listed."),
    ],
    examples: &["cert C:\\certs\\fullchain.pem --key C:\\certs\\privkey.pem", "cert D:\\Downloads\\server.crt", "cert C:\\certs\\bundle.p7b --limit 100"],
    result: "summary (the file name as given, cut to 40 characters, what is in it and the first certificate's validity and chain in words), format (PEM, DER certificate, PKCS #7 bundle, PFX, PKCS #10 request, DER private key; null: nothing VibeVerify reads), pfx, tone (the window's headline colour for the entry it shows first), first (that entry's index), entries [ { index, kind (certificate or request), subject, subject_name, issuer, sans [ { type, value } ], sans_total, sans_more, not_before, not_after, validity { state, days }, key, signature_alg, weak_signature, key_usage [], ext_key_usage [], ca, path_len, serial, sha256, sha1, chain { state, links [ { name, in_file, problems [] } ], revocation_checked (always false) } (certificates; null for a request), request_signature (requests: ok, bad or unknown), key_match, key_index, fields_error } ], entries_total, more, keys [ { kind, source, matches (the entry index it belongs to, or null) } ], keys_not_read [ the window's notes on keys that are there but were not read ], notes [ the window's notes on what else was not read ]. A PFX that needs a password is refused (needs_window); one that is not a certificate file at all is a result with format null.",
    values: &[
        ("pfx", PFX),
        ("tone", TONES),
        ("validity.state", VALIDITY),
        ("chain.state", CHAIN_STATES),
        ("links.problems", &["not_time_valid", "revoked", "not_signature_valid", "not_valid_for_usage", "untrusted_root", "revocation_unknown", "cyclic", "invalid_extension", "invalid_policy", "invalid_basic_constraints", "invalid_name_constraints", "partial_chain", "weak_signature", "offline_revocation", "no_issuance_policy", "explicit_distrust", "unsupported_critical_ext"]),
        ("request_signature", REQUEST_SIG),
        ("key_match", KEY_MATCH),
        ("keys.source", KEY_SOURCES),
    ],
    notes: &[
        "A PFX is opened with the empty password only (as the window tries first). One that needs a password is refused with state needs_window: the command line never takes a password.",
        "Chains are built offline: no address in a certificate is fetched, Windows' root list is not updated and revocation is not asked (Look online stays in the window).",
        "Names, addresses and other text in a certificate are the file's own content, given as it holds them (control and direction-changing characters dropped, at most 512 characters each).",
    ],
    ..Cmd::EMPTY
};

const SUMS: Cmd = Cmd {
    name: "sums",
    purpose: "Create SHA256SUMS for a folder, as the window's Create SHA256SUMS: one line per file (GNU sha256sum format, / between folders, sorted). It adds one new file and never replaces one: a folder that already has a checksum list at its top is refused (check it instead).",
    args: &[Arg { name: "folder", ty: Type::Path, required: true, many: false, meaning: "The folder (every file under it, every level)." }],
    examples: &["sums D:\\Archive\\2025", "sums D:\\Photos\\Trip --out D:\\Temp\\sums.json"],
    result: "summary, file (the SHA256SUMS written), folder, files, bytes, temp_skipped (files left out because they are named like a temporary file a killed sums can leave: ~ and 12 hex digits .tmp). Nothing is written when any file could not be listed or read (state skipped or unreadable, the paths in error.items; a file link or an online-only file is skipped), a file changed after it was hashed (changed, state changed_since), the folder holds a checksum list (has_list, list_unreadable) or more than 200 000 files (too_many), or something took the name meanwhile (appeared).",
    notes: &["SHA256SUMS goes in place only at the end, under a temporary name first (~ and 12 hex digits .tmp in that folder) and then moved without replacing anything; a run killed in that moment can leave that temporary file behind (a later sums leaves such files out of its list, temp_skipped). Links and junctions are not gone into or read, and a folder with one is refused (skipped), as are online-only cloud folders and files. A background sums is judged as a foreground one before it starts (a list already there: has_list; SHA256SUMS there: exists)."],
    startable: true,
    ends: true,
    ..Cmd::EMPTY
};

const KEYS: Cmd = Cmd {
    name: "keys",
    purpose: "The minisign keys VibeVerify trusts: its built-in VibeWare key and the publishers' keys the person added in the window (read only; adding or removing one stays in the window).",
    options: &[core::limit(1, KEYS_MAX, KEYS_DEFAULT, "How many keys are listed.")],
    examples: &["keys"],
    result: "summary, keys [ { name, key_id, builtin, usable (false: a saved key that does not read as one; it is not used) } ], keys_total, more, keys_unreadable (true: prefs.json is there but could not be read or is garbled, so the person's keys are not known: only the built-in key is listed).",
    ..Cmd::EMPTY
};

const START: Cmd = Cmd {
    examples: &["start check D:\\Archive\\2025 --limit 200"],
    result: "summary; run { id, file, pid, pid_started (the process's start, ms since 1970: with pid it names the process) }. start answers only once the background copy holds its place, so ok means the run has begun.",
    notes: &[
        "A background copy of VibeVerify-cli.exe does the work (no window, not tied to the caller). Its file holds state (waiting | running | done | stopped | failed), run, progress { files_done, files_total, bytes_done, bytes_total } and, once done, answer: the command's own result as it answers in the foreground. It is rewritten whole at least every 5 seconds; while the run goes it holds counts only. Run files live in the app's runs folder (or at start's --out) and go after 30 days.",
        "At most 4 runs go on at once: at the cap start is refused with error busy (state cap) and the live run ids in error.items.",
    ],
    ..core::START
};

const STATUS: Cmd = Cmd {
    examples: &["status 20261124-140000-3fa2"],
    result: "summary (made again from the numbers), state, run { id, file, pid, pid_started, command }, progress { files_done, files_total, bytes_done, bytes_total }, answer (the command's result once done, rebuilt from the run file: every field checked, nothing else of the file printed; null before), error { code, message, state } when the run ended with one (io, state ended_unfinished: its process ended before it finished), stale (true when a going run's process is gone), quiet_ms (how long a going run's file has not been rewritten), settled (true when status found the run's process gone and settled the run as failed first; runs and stop do the same), and source: \"file\" when a path was given. A file that is not a VibeVerify run file is refused (state not_run_file).",
    notes: &["A stop takes effect between blocks of the file being hashed, but Windows' check of a file's code signature cannot be stopped: a stop asked during it waits for it (a multi-gigabyte file, tens of seconds)."],
    ..core::STATUS
};

const STOP: Cmd = Cmd {
    examples: &["stop 20261124-140000-3fa2"],
    result: "summary, id, state: the state the run ended in (waits up to 10 seconds; after that error busy, state not_finished, with state and quiet_ms as the run file says). A stopped check answers what it found so far (verdict never verified); a stopped sums writes nothing. A run whose process is gone without finishing is settled as failed and answered so (settled: true); refused (state gone) only when it cannot be; not_found: no such run.",
    ..core::STOP
};

const RUNS: Cmd = Cmd {
    result: "summary; runs [ { id, file, state, stale, command, summary } ]; runs_total; more; skipped (files that are not VibeVerify run files).",
    ..core::RUNS
};

/// The background copy: `_detached <id> <file> check|sums <its line>`.
const DETACHED: Cmd = Cmd {
    name: CHILD,
    args: &[
        Arg { name: "id", ty: Type::RunId, required: true, many: false, meaning: "" },
        Arg { name: "file", ty: Type::Path, required: true, many: false, meaning: "" },
        Arg { name: "command", ty: Type::Text("command name"), required: true, many: false, meaning: "" },
    ],
    hidden: true,
    starts: true,
    ..Cmd::EMPTY
};

/// Every `error.state` word VibeVerify and its run machinery can say, beyond core's: VibeVerify's
/// own, the run module's refusals, and the states a run ends in (an older run file's error is
/// rebuilt with them).
const STATES: &[&str] = &[
    "needs_window", "online_only", "is_folder", "not_a_folder", "no_key", "key_file_pfx", "has_list", "list_unreadable", "skipped", "unreadable", "changed_since", "too_many",
    "not_finished", "not_run_file", "ended_unfinished", "waiting", "running", "done", "stopped", "failed", "gone", "cap", "live_run", "relative_place", "bad_body", "bad_name", "bad_config", "bad_settle", "ended_at_start", "lock_broken", "slot_broken", "moved",
    "needs_admin", "not_begun", "not_ended", "not_ours", "not_prepared", "other_build", "pending", "place_refused", "place_unpinned", "record_broken",
];

/// VibeVerify's command line as `cli_core` takes it.
pub static APP: core::App = core::App {
    name: APP_NAME,
    title: "VibeVerify",
    exe: "VibeVerify-cli.exe",
    version: crate::VERSION,
    purpose: "Is this download the file you meant to get? Hashes, checksum lists, minisign signatures and Windows' code signature, checked offline, and certificate files read in plain facts. It does not judge whether a file is safe to run, scans for no malware, looks nothing up online, and takes no key, certificate or password from its caller.",
    internal: INTERNAL,
    servers: "(VibeVerify takes no \\\\server\\share path at all, only drive letters, mapped network drives included)",
    commands: &[CHECK, CERT, SUMS, KEYS, START, STATUS, STOP, RUNS, core::HELP, core::VERSION, DETACHED],
    states: STATES,
    // Files are read as input: prefs.json, a run file named by its path, certificate and key files.
    reads_files: true,
    notes: &[
        "It never opens a window, a dialog or Explorer, never asks for administrator rights, never changes the window's settings or its trusted keys, never checks for updates, and writes nothing but a new SHA256SUMS when sums is asked (and its own run files). File names, signer names, certificate fields and the lines of a checksum list are such text.",
        "It sends nothing over the network itself: no checksum, key, certificate or reputation is looked up online (Look online stays in the window). Windows' own checks: cert builds chains fully offline (no URL fetched, Windows' root list not updated, revocation not asked: CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL, CERT_CHAIN_DISABLE_AIA, CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE); check's code-signature check (WinVerifyTrust) takes revocation lists and missing certificates from Windows' cache only (WTD_CACHE_ONLY_URL_RETRIEVAL). Windows' own automatic root-certificate update is not switched off by any flag VibeVerify sets for that check, so Windows may contact ctldl.windowsupdate.com during it. Nothing online-only (a cloud file not on this PC) is read: reading it would download it.",
        "No \\\\server\\share path is taken, not even on a server with a drive letter mapped to it: network files are read through a mapped drive letter (Z:\\...) only.",
        "Sizes are bytes, times local RFC 3339 with the offset; unknown is null. Hashes are lowercase hex.",
        "Run from an elevated shell it reads the same and judges the same (nothing it does needs administrator rights), and refuses to write into Windows, Program Files or a Startup folder.",
    ],
    on_panic: Some(mark_failed),
    on_refused: Some(refused_copy),
    run_id: Some(cli_runs::is_id),
    ..core::App::EMPTY
};

/// A state word VibeVerify may say (core's or its own), for a word that came from elsewhere (the
/// run machinery, a run file); None for any other.
fn word(s: &str) -> Option<&'static str> {
    core::declared_state(&APP, s)
}

/// One of `list`'s words, as the static text (a word read back from a run file); None for any
/// other.
fn one_of(list: &'static [&'static str], s: &str) -> Option<&'static str> {
    list.iter().copied().find(|w| *w == s)
}

// ---------- the services ----------

/// Starts a copy of this exe with these arguments in this folder, detached: the process.
pub type Spawn = Box<dyn Fn(&[OsString], &Path) -> Result<cli_runs::Process, String> + Send + Sync>;

/// Why a checked path may not be read as a plain file (`plain_file`, or the tests' stand-in).
pub type Plain = Box<dyn Fn(&Checked) -> Option<&'static str> + Send + Sync>;

/// What the commands need from the outside world; the tests hand in fakes. Everything here is
/// shared with a background run's worker thread, so `Send + Sync`.
pub struct Services {
    /// The app's folders (`folders`): run files go to `local_data\runs`, prefs.json (the trusted
    /// keys) is read from `config`; nothing is written into either but the run machinery's own
    /// files.
    pub paths: crate::host::Paths,
    /// Let `ms` pass (a sleep; the tests move their clock).
    pub pause: Box<dyn Fn(u64) + Send + Sync>,
    /// Now, ms since 1970.
    pub now_ms: Box<dyn Fn() -> i64 + Send + Sync>,
    /// This PC's offset from UTC in minutes at a moment (unix seconds): `cli_core::local_offset_min`.
    pub offset: fn(i64) -> Option<i32>,
    pub spawn: Spawn,
    /// Whether the process of this id, started then (ms since 1970, when known), still runs.
    pub alive: Box<dyn Fn(u32, Option<i64>) -> bool + Send + Sync>,
    /// What is at a path now (`cli_guard::probe`), asked only of a path the path rule took.
    pub probe: Box<dyn Fn(&Checked) -> guard::Probe + Send + Sync>,
    /// Before the engine reads a file by its name (`plain_file`): why it may not be read as a
    /// plain file on this PC (a link, elsewhere, a device, online only), or None. The tests
    /// stand in for links where making a real one needs rights.
    pub plain: Plain,
    /// Whether the companion's token is elevated (`cli_guard::elevation`), for the document.
    pub elevated: Option<bool>,
    /// Whether Windows, Program Files and the Startup folders are refused as outputs too: unless
    /// the token clearly says it is not elevated (fails closed).
    pub protect_system: bool,
    /// What a relative path is relative to (the caller's folder, read once).
    pub cwd: PathBuf,
}

impl Services {
    /// The real services: the system's clocks and files, these folders.
    pub fn system(paths: crate::host::Paths) -> Services {
        let elevated = guard::elevation();
        Services {
            paths,
            pause: Box::new(|ms| std::thread::sleep(std::time::Duration::from_millis(ms))),
            now_ms: Box::new(|| std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64)),
            offset: core::local_offset_min,
            spawn: Box::new(cli_runs::spawn_detached),
            alive: Box::new(cli_runs::process_alive),
            probe: Box::new(guard::probe),
            plain: Box::new(plain_file),
            elevated,
            protect_system: elevated != Some(false),
            cwd: std::env::current_dir().unwrap_or_default(),
        }
    }

    fn runs(&self) -> PathBuf {
        self.paths.local_data.join("runs")
    }

    /// The shared run machinery's view of this app: no states of its own, nothing to resume.
    fn runs_config(&self) -> cli_runs::Config {
        let mut c = cli_runs::Config::new(APP_NAME, self.runs(), CHILD);
        c.read_cap = RUN_FILE_CAP;
        c.elevated = self.protect_system;
        c
    }
}

/// The app's own folders, as the window has them (`host::paths()`), or a dev home's in a dev-hooks
/// build with VIBEVERIFY_DEV_HOME set, as the window's `main` takes it.
pub fn folders() -> crate::host::Paths {
    #[allow(unused_mut)]
    let mut p = crate::host::paths();
    // Live checks only: a dev home stands in for the profile's folders. Never in a shipped build.
    #[cfg(feature = "dev-hooks")]
    if let Some(home) = std::env::var_os("VIBEVERIFY_DEV_HOME").map(PathBuf::from) {
        p = crate::host::Paths { config: home.join("config"), local_data: home.join("local") };
    }
    p
}

/// What the shared run machinery needs from VibeVerify: its error type, its path rule and reader,
/// its waits and its copy.
struct RunHost<'a> {
    svc: &'a Services,
}

impl cli_runs::Host for RunHost<'_> {
    type Err = Failure;
    fn refuse(&self, r: cli_runs::Refusal) -> Failure {
        from_refusal(r)
    }
    fn read(&self, path: &Path, cap: u64, what: &'static str) -> Result<Vec<u8>, Failure> {
        read_run_file(&rule(path.as_os_str(), what, self.svc)?, cap)
    }
    fn check_output(&self, path: &Path) -> Result<(), Failure> {
        run_file_place(path, self.svc).map(|_| ())
    }
    fn pause(&self, ms: u64) {
        (self.svc.pause)(ms)
    }
    fn spawn(&self, args: &[OsString], dir: &Path) -> Result<cli_runs::Process, String> {
        (self.svc.spawn)(args, dir)
    }
    fn alive(&self, pid: u32, started: Option<i64>) -> bool {
        (self.svc.alive)(pid, started)
    }
}

/// The run machinery's refusal, in core's shape (its state word one VibeVerify declares).
fn from_refusal(r: cli_runs::Refusal) -> Failure {
    let mut f = Failure::new(r.code, r.message);
    if let Some(p) = &r.path {
        f = f.with_path(p);
    }
    f.state = r.state.as_deref().and_then(word);
    f.detail = r.detail;
    f.items = r.items.into_iter().map(J::from).collect();
    f
}

// ---------- running: core's run and execute, the panic's mark ----------

/// A background run's last saved result (its whole `result` object), once its copy has taken its
/// file over: the panic's mark (`mark_failed`) writes it again with state failed.
static LIVE_RUN: Mutex<Option<(J, &'static str)>> = Mutex::new(None);

/// The runs folder, for `refused_copy` (core's hooks get no services): set once, before `run`
/// prints anything, from the services it builds (`cli_core`'s documented pattern: a static, never a
/// thread-local, since a hook may run on another thread). Unset in the tests' `execute`.
static RUNS_DIR: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// A background run's document as its run file holds it: the envelope of the started command.
fn run_document(command: &str, result: &J, error: Option<&Failure>) -> String {
    core::render(&APP, guard::elevation(), Some(command), Some(result), error)
}

/// Core's panic hook, last (`App.on_panic`): a background run's file marked failed
/// (`cli_runs::panic_mark`), so status never shows it running for ever. It rewrites only the
/// `state` and `summary` of the run's last saved result (`LIVE_RUN`), so the file stays one
/// `status` and `runs` read back. Never waits for a lock (a clone of what is there, or nothing).
fn mark_failed(at: Option<&str>) {
    let last = match LIVE_RUN.try_lock() {
        Ok(g) => g.clone(),
        Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner().clone(),
        Err(std::sync::TryLockError::WouldBlock) => None,
    };
    if let Some((result, command)) = last {
        cli_runs::panic_mark(failed_document(result, command, at).as_bytes());
    }
}

/// The run file a panic leaves: the last saved result with state failed and its summary said so,
/// and error internal with the panic's place in the code.
fn failed_document(mut result: J, command: &str, at: Option<&str>) -> String {
    result.set("summary", "The run failed.");
    result.set("state", "failed");
    let f = Failure { detail: at.map(str::to_string), ..Failure::new("internal", INTERNAL) };
    run_document(command, &result, Some(&f))
}

/// Core refused the background copy's line before its body ran (`App.on_refused`): `start`, which
/// waits for the copy, hears of it (`cli_runs::refuse_start`) instead of waiting in vain.
fn refused_copy(args: &[OsString], f: &Failure, _doc: &str) {
    let Some(id) = args.get(1).and_then(|a| a.to_str()).filter(|a| cli_runs::is_id(a)) else { return };
    let Some(dir) = RUNS_DIR.get().cloned() else { return };
    let mut r = cli_runs::Refusal::new(f.code, "The background run did not begin.");
    if let Some(s) = f.state {
        r = r.state(s);
    }
    cli_runs::refuse_start(&cli_runs::Config::new(APP_NAME, dir, CHILD), id, &r);
}

/// Live checks only: whether `VIBEVERIFY_DEV_PANIC` names this stage.
#[cfg(feature = "dev-hooks")]
fn dev(stage: &str) -> bool {
    std::env::var_os("VIBEVERIFY_DEV_PANIC").is_some_and(|v| v == stage)
}

/// The companion's entry from its `main`: the arguments after the exe's name and the real
/// services, built inside core's run (`cli_core::run`: the panic hook first, so a panic while
/// building them still answers; the document printed once). Hands back the exit code.
pub fn run(args: Vec<OsString>, services: impl FnOnce() -> Services) -> i32 {
    let services = || {
        let s = services();
        let _ = RUNS_DIR.set(s.runs());
        s
    };
    let code = core::run(&APP, services, |s| execute(&args, s));
    // Live checks only: stay a moment, so a late panic asked for comes while the process lives.
    #[cfg(feature = "dev-hooks")]
    if dev("late") {
        std::thread::sleep(std::time::Duration::from_millis(800));
    }
    code
}

/// The document's text and the exit code for these arguments (`cli_core::execute`: everything
/// `run` does but print): 0 did everything asked, 1 did not, 2 the line was wrong.
pub fn execute(args: &[OsString], svc: &Services) -> (String, i32) {
    let cwd = svc.cwd.clone();
    let world = core::World { places: svc, probe: &*svc.probe, write: &guard::write_output, protected: protected(svc), elevated: svc.elevated, cwd: cwd.clone() };
    let prepare = |p: &core::Parsed| {
        // Live checks only: a panic on purpose, to see the hook answer (pe.rs). Never shipped.
        #[cfg(feature = "dev-hooks")]
        match std::env::var("VIBEVERIFY_DEV_PANIC").as_deref() {
            Ok("late") => {
                std::thread::spawn(|| {
                    std::thread::sleep(std::time::Duration::from_millis(200));
                    panic!("a late panic asked for by VIBEVERIFY_DEV_PANIC");
                });
            }
            Ok("twice") => {
                for _ in 0..2 {
                    std::thread::spawn(|| panic!("one of two panics asked for by VIBEVERIFY_DEV_PANIC"));
                }
                std::thread::sleep(std::time::Duration::from_secs(3));
            }
            Ok("detached") | Err(_) => {}
            Ok(_) => panic!("a panic asked for by VIBEVERIFY_DEV_PANIC"),
        }
        line(p, &cwd)
    };
    core::execute(&APP, args, &world, prepare, |l: Line, call: &Call| body(l, call, svc))
}

// ---------- the command line, typed ----------

/// A command line VibeVerify takes, beyond what the table says (`help` and `version` are core's).
enum Line {
    Core,
    Check(CheckArgs),
    Cert { file: OsString, key: Option<OsString> },
    Sums(OsString),
    Keys,
    /// `start check|sums ...`: the job and its line for the copy (`cli_core::command_line`).
    Start(Job, Vec<OsString>),
    Detached { id: String, file: PathBuf, job: Job },
    Status(OsString),
    Stop(String),
    Runs(usize),
}

/// What a background run does.
#[derive(Clone, Debug)]
enum Job {
    Check(CheckArgs),
    Sums(OsString),
}

impl Job {
    fn command(&self) -> &'static str {
        match self {
            Job::Check(_) => "check",
            Job::Sums(_) => "sums",
        }
    }
}

#[derive(Clone, Debug)]
struct CheckArgs {
    targets: Vec<OsString>,
    expect: Option<Expected>,
    algos: Vec<Algo>,
    private: bool,
    limit: usize,
}

/// The parsed line as VibeVerify's own (`prepare`): what the table cannot say.
fn line(p: &core::Parsed, cwd: &Path) -> Result<Line, Usage> {
    let job = match p.name() {
        "check" => Some(Job::Check(check_args(p)?)),
        "sums" => Some(Job::Sums(p.args[0].clone())),
        _ => None,
    };
    if let Some(job) = job {
        return Ok(match p.started_by() {
            Some(CHILD) => {
                let v = &p.via_args;
                let id = v.first().and_then(|s| s.to_str()).filter(|s| cli_runs::is_id(s)).map(str::to_string);
                let Some(id) = id else { return Err(core::usage(&APP, Some(CHILD), "The background run was started with arguments it cannot read.", None)) };
                Line::Detached { id, file: PathBuf::from(&v[1]), job }
            }
            Some(_) => Line::Start(job, core::command_line(p, cwd)),
            None => match job {
                Job::Check(a) => Line::Check(a),
                Job::Sums(f) => Line::Sums(f),
            },
        });
    }
    Ok(match p.name() {
        "cert" => Line::Cert { file: p.args[0].clone(), key: p.text("--key").map(OsStr::to_os_string) },
        "keys" => Line::Keys,
        "status" => Line::Status(p.args[0].clone()),
        // The table's run-id type has judged it.
        "stop" => Line::Stop(p.arg_str(0)?.unwrap_or_default().to_string()),
        "runs" => Line::Runs(p.number("--limit").unwrap_or_default() as usize),
        _ => Line::Core,
    })
}

/// `check`'s line beyond the table: at most 64 paths, `--expect` with one path only and read as
/// the window reads a pasted value, a background check's `--limit` at most 200.
fn check_args(p: &core::Parsed) -> Result<CheckArgs, Usage> {
    let command = Some(p.started_by().filter(|s| *s != CHILD).unwrap_or(p.name()));
    if p.args.len() > TARGETS_MAX {
        return Err(core::usage(&APP, command, "check takes at most 64 paths.", None));
    }
    let expect = match p.str("--expect")? {
        None => None,
        Some(_) if p.args.len() > 1 => return Err(core::usage(&APP, command, "--expect goes with one path only.", None)),
        Some(v) if v.chars().count() > EXPECT_CAP || v.chars().any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t')) => return Err(core::usage(&APP, command, "--expect takes a hash: at most 1024 characters, no control characters but line breaks and tabs.", Some(OsStr::new(v)))),
        // The target's file name goes with it, as the window gives its own: several lines pasted
        // pick the one for that file (VERIFY-N-6).
        Some(v) => match expected::parse_pasted(v, Path::new(&p.args[0]).file_name().and_then(OsStr::to_str)) {
            Pasted::Value { expected, .. } => Some(expected),
            // The window's words where they tell a person what to do become a code word (F2).
            Pasted::Invalid(why) if why.to_lowercase().contains("paste") => return Err(core::usage(&APP, command, "--expect is not a hash VibeVerify can compare with.", Some(OsStr::new(v))).with_detail("several_hashes")),
            Pasted::Invalid(why) => return Err(core::usage(&APP, command, "--expect is not a hash VibeVerify can compare with.", Some(OsStr::new(v))).with_detail(why)),
            Pasted::Empty => return Err(core::usage(&APP, command, "--expect cannot be empty.", None)),
        },
    };
    let mut algos = Vec::new();
    for w in p.words("--algo") {
        let a = match w {
            "sha512" => Algo::Sha512,
            "sha1" => Algo::Sha1,
            _ => Algo::Md5,
        };
        if !algos.contains(&a) {
            algos.push(a);
        }
    }
    let limit = p.number("--limit").unwrap_or(ITEMS_DEFAULT);
    if p.started_by().is_some() && limit > START_ITEMS_MAX {
        return Err(core::usage(&APP, command, "A background check lists at most 200 rows: --limit takes a whole number from 1 to 200 there.", None));
    }
    Ok(CheckArgs { targets: p.args.clone(), expect, algos, private: p.flag("--private"), limit: limit as usize })
}

/// What the command came to.
fn body(l: Line, call: &Call, svc: &Services) -> Outcome<J> {
    let r = match l {
        // core answers help and version itself.
        Line::Core => return Outcome { result: None, error: None },
        Line::Check(a) => check(&a, svc, &AtomicBool::new(false), &mut |_| {}).map(|r| r.json()),
        Line::Cert { file, key } => return cert(&file, key.as_deref(), call, svc),
        Line::Sums(folder) => sums(&folder, svc, &AtomicBool::new(false), &mut |_| {}).map(|r| r.json()),
        Line::Keys => Ok(keys(call, svc)),
        Line::Start(job, copy) => start(&job, copy, call, svc),
        Line::Detached { id, file, job } => return detached(id, file, job, svc),
        Line::Status(arg) => status(&arg, svc),
        Line::Stop(id) => return stop(&id, svc),
        Line::Runs(limit) => Ok(runs(limit, svc)),
    };
    match r {
        Ok(j) => Outcome::ok(j),
        Err(f) => Outcome::fail(f),
    }
}

// ---------- paths: the family's shared guard (`cli_guard`) ----------
//
// Every path an argument names, a run file's place and every file a checksum list names goes
// through `check` (the path rule's text test, F13) before anything opens it. VibeVerify remembers
// no places and takes no share path at all, also on a server with a drive letter mapped to it (a
// planted path gains its user nothing): `Places` answers with no server, so every `\\server\share`
// path is `unknown_server`, and Windows' table of this logon session is never asked.

impl Places for Services {
    fn remembered(&self) -> Vec<String> {
        Vec::new()
    }
    fn connected(&self) -> Vec<String> {
        Vec::new()
    }
}

/// The folders nothing is written into: VibeVerify's own, and when elevated the system's.
fn protected(svc: &Services) -> Protected {
    Protected::new(vec![svc.paths.config.clone(), svc.paths.local_data.clone()], svc.protect_system)
}

/// The path rule on a value as given (text only: nothing is opened). The one way to a `Checked`.
fn rule(v: &OsStr, what: &str, svc: &Services) -> Result<Checked, Failure> {
    guard::check_path(Path::new(v), &svc.cwd, svc).map_err(|r| core::path_refusal(&APP, what, Path::new(v), r))
}

/// What is at a path the rule took; a file or a folder, or a refusal in core's words (nothing at
/// all is `not_found`).
fn look(c: &Checked, given: &OsStr, what: &str, svc: &Services) -> Result<guard::Probe, Failure> {
    let p = Path::new(given);
    match (svc.probe)(c) {
        k @ (guard::Probe::File | guard::Probe::Folder) => Ok(k),
        guard::Probe::Missing => Err(Failure::new("not_found", format!("There is nothing at the {what} path.")).with_path(p)),
        guard::Probe::Device => Err(core::path_refusal(&APP, what, p, guard::Refusal::Device)),
        guard::Probe::Elsewhere => Err(core::path_refusal(&APP, what, p, guard::Refusal::LinkElsewhere)),
        guard::Probe::Unknown => Err(core::path_refusal(&APP, what, p, guard::Refusal::UnknownFolder)),
    }
}

/// A run file's place as documents show it (no verbatim prefix).
fn shown_place(p: &Path, svc: &Services) -> PathBuf {
    rule(p.as_os_str(), "run file", svc).map(|c| c.shown()).unwrap_or_else(|_| p.to_path_buf())
}

/// A run file's place, as its background copy takes it over or the machinery reads a recorded
/// one: the path rule first, then the output rule (a file already there allowed), except that the
/// runs folder's own `<id>.json` is VibeVerify writing its own data (its folder is the runs folder
/// by the file system, both ways).
fn run_file_place(p: &Path, svc: &Services) -> Result<Checked, Failure> {
    let refused = |r: guard::Refusal| core::file_refusal(&APP, "run file", &[".json"], p, r);
    let c = guard::check_path(p, &svc.cwd, svc).map_err(refused)?;
    let own_name = c.as_path().file_name().and_then(|n| n.to_str()).and_then(|n| n.strip_suffix(".json")).is_some_and(cli_runs::is_id);
    let runs = svc.runs();
    if own_name && let Some(folder) = c.parent() {
        // A folder that cannot be told is refused, never taken for "not the runs folder".
        let is_runs = guard::inside(&folder, std::slice::from_ref(&runs)).map_err(refused)? && guard::contains(&folder, std::slice::from_ref(&runs)).map_err(refused)?;
        if is_runs {
            return match (svc.probe)(&folder) {
                guard::Probe::Folder => Ok(c),
                guard::Probe::Unknown => Err(refused(guard::Refusal::UnknownFolder)),
                guard::Probe::Elsewhere => Err(refused(guard::Refusal::LinkElsewhere)),
                guard::Probe::Missing | guard::Probe::File | guard::Probe::Device => Err(refused(guard::Refusal::NoFolder)),
            };
        }
    }
    guard::check_output(&c, &[".json"], true, &protected(svc), &*svc.probe).map_err(refused)?;
    Ok(c)
}

/// A run file read as input, already through the path rule: the guard's capped reader.
fn read_run_file(c: &Checked, cap: u64) -> Result<Vec<u8>, Failure> {
    use guard::ReadRefusal as R;
    guard::read_capped(c, cap).map_err(|e| {
        let shown = c.shown();
        let p = shown.as_path();
        match e {
            R::Missing => Failure::new("not_found", "There is no such run file.").with_path(p),
            R::Io(io) => Failure::new("io", "The run file could not be read.").with_path(p).with_detail(core::os_words(&io)),
            R::TooBig => Failure::refused("That file is too big to be a run file.", "too_big").with_path(p),
            R::Device => Failure::refused("That names a device, not a file, so it is no run file.", "device").with_path(p),
            R::Link | R::Elsewhere => Failure::refused("That name leads elsewhere, so it is no run file.", e.word()).with_path(p),
            R::NotAFile => Failure::refused("That is not a file, so it is no run file.", "not_a_file").with_path(p),
        }
    })
}

/// A path for a document: as the rule shows it (no verbatim prefix), lossy when not Unicode.
fn shown(c: &Checked) -> String {
    core::lossy_os(c.shown().as_os_str()).0
}

/// A path the engine handed back (a verbatim one it built from a `Checked`), shown without the
/// verbatim prefix.
fn shown_engine(p: &Path) -> String {
    crate::host::shown(p)
}

/// Outside words cleaned for a data field (`minisign::clean`: invisible characters out) and cut
/// to `cap` characters: at the source, so a run file read back holds to the same.
fn clean(s: &str, cap: usize) -> String {
    crate::minisign::clean(s, cap)
}

/// A path or relative name for a data field: exact, but at most `PATH_CAP` characters (Windows
/// names are shorter; a list's line is at most 32 KB).
fn capped_path(s: &str) -> String {
    if s.chars().count() <= PATH_CAP { s.to_string() } else { s.chars().take(PATH_CAP).collect() }
}

/// The caller's own file or folder name, for a `summary`: cleaned and cut.
fn said_name(given: &OsStr) -> String {
    let name = Path::new(given).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| given.to_string_lossy().into_owned());
    core::clean_name(&name, SUMMARY_NAME)
}

// ---------- the trusted keys (read only) ----------

/// The keys signatures are checked with, as the window has them: VibeWare's built-in key and the
/// ones the person added (prefs.json, read read-only through the guard with a cap: never the
/// window's loader, never a write); and whether prefs.json was there but could not be read.
struct Trusted {
    prefs: crate::Prefs,
    keys: Vec<Key>,
    unreadable: bool,
}

fn trusted(svc: &Services) -> Trusted {
    let vibeware = Key::vibeware();
    let path = svc.paths.config.join("prefs.json");
    let (prefs, unreadable) = match guard::check_path(&path, &svc.cwd, svc) {
        Err(_) => (crate::Prefs::default(), true),
        Ok(c) => match guard::read_capped(&c, PREFS_CAP) {
            Err(guard::ReadRefusal::Missing) => (crate::Prefs::default(), false),
            Err(_) => (crate::Prefs::default(), true),
            Ok(b) => match serde_json::from_slice::<crate::Prefs>(&b) {
                Ok(p) => (p, false),
                Err(_) => (crate::Prefs::default(), true),
            },
        },
    };
    let keys = prefs.keys(&vibeware);
    Trusted { prefs, keys, unreadable }
}

fn keys(call: &Call, svc: &Services) -> J {
    let t = trusted(svc);
    let vibeware = Key::vibeware();
    let mut rows = vec![obj! { "name" => vibeware.name.as_str(), "key_id" => vibeware.id_text(), "builtin" => true, "usable" => true }];
    for k in &t.prefs.keys {
        let name = clean(k.name.trim(), 60);
        match Key::parse(&k.name, &k.key) {
            Ok(key) if key.id != vibeware.id => rows.push(obj! { "name" => key.name.as_str(), "key_id" => key.id_text(), "builtin" => false, "usable" => true }),
            // The built-in key added again is not used twice (`Prefs::keys`).
            Ok(key) => rows.push(obj! { "name" => key.name.as_str(), "key_id" => key.id_text(), "builtin" => false, "usable" => false }),
            Err(_) => rows.push(obj! { "name" => name, "key_id" => J::Null, "builtin" => false, "usable" => false }),
        }
    }
    let usable = t.keys.len();
    let summary = match (t.unreadable, usable) {
        (true, _) => "Only the built-in VibeWare key is known: prefs.json could not be read, so the keys added in the window are not.".to_string(),
        (false, 1) => "VibeVerify trusts its built-in VibeWare key and no key added in the window.".to_string(),
        (false, n) => format!("VibeVerify trusts its built-in VibeWare key and {} key{} added in the window.", n - 1, if n == 2 { "" } else { "s" }),
    };
    let mut r = J::result(summary, vec![]);
    core::put_list(&mut r, call.parsed(), "keys", rows);
    r.set("keys_unreadable", t.unreadable);
    r
}

// ---------- check ----------

/// A target, judged and looked at before any work: what it is.
enum Target {
    File(Checked),
    Folder(Checked),
}

/// Progress of a check or a sums run, for a background run's file.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Progress {
    files_done: u64,
    files_total: Option<u64>,
    bytes_done: u64,
    bytes_total: Option<u64>,
}

/// Every target through the path rule and looked at, before anything is read: a refusal or a
/// target that is not there stops the whole check. A file target must be a plain file on this PC
/// (no link, no device, not online only: `plain_file`), and so must every file the engine looks
/// for beside it (its checksum files, its signatures, their signatures); a folder target must not
/// be online only, and neither may the checksum lists at its top (VERIFY-N-1).
fn targets(a: &CheckArgs, svc: &Services) -> Result<Vec<(Target, OsString)>, Failure> {
    let mut out = Vec::new();
    for t in &a.targets {
        let c = rule(t, "target", svc)?;
        let k = look(&c, t, "target", svc)?;
        if k == guard::Probe::Folder {
            if let Some(w @ "online_only") = (svc.plain)(&c) {
                return Err(Failure::refused("The target is a folder that is not on this PC (online only), so nothing was read.", w).with_path(Path::new(t)));
            }
            for p in beside_folder(c.as_path()) {
                not_plain(&p, svc)?;
            }
            out.push((Target::Folder(c), t.clone()));
        } else {
            if let Some(w) = (svc.plain)(&c) {
                return Err(Failure::refused("The target is a link, a device or a file that is not on this PC, so nothing was read.", w).with_path(Path::new(t)));
            }
            for p in beside_file(c.as_path()) {
                not_plain(&p, svc)?;
            }
            out.push((Target::File(c), t.clone()));
        }
    }
    Ok(out)
}

/// The files the engine looks for beside a file, by name (`inspect::gather`: its checksum files
/// and signature files; `sums::list_signature`: each checksum file's own signature).
fn beside_file(file: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = crate::minisign::signature_files(file).into_iter().collect();
    for (p, _) in crate::sums::sidecars(file) {
        let mut sig = p.as_os_str().to_os_string();
        sig.push(".minisig");
        out.push(p);
        out.push(PathBuf::from(sig));
    }
    out
}

/// The checksum lists the engine looks for at a folder's top (`sums::folder_sums`) and their
/// signatures.
fn beside_folder(dir: &Path) -> Vec<PathBuf> {
    crate::sums::FOLDER_SUMS.iter().flat_map(|n| [dir.join(n), dir.join(format!("{n}.minisig"))]).collect()
}

/// A file the engine would read by name, judged first: Ok when nothing is there or it is a plain
/// file, else `refused` with the guard's word (or `online_only`).
fn not_plain(p: &Path, svc: &Services) -> Result<(), Failure> {
    match guard_read(p, svc) {
        None => Ok(()),
        Some(w) => Err(Failure::refused("A file the check would read beside the target is a link, a device or not on this PC, so nothing was read.", w).with_path(Path::new(&shown_engine(p)))),
    }
}

/// Why the engine may not read the file at this path (a path it built): the path rule's word, or
/// `plain_file`'s; None when it may.
fn guard_read(p: &Path, svc: &Services) -> Option<&'static str> {
    match guard::check_path(p, &svc.cwd, svc) {
        Err(r) => Some(r.word()),
        Ok(c) => (svc.plain)(&c),
    }
}

/// Before an engine read by name (VERIFY-N-1): why the file at this path may not be read as a
/// plain file on this PC: an online-only cloud placeholder (reading it downloads it, by its
/// attributes, read without opening it), a link (a symbolic link or junction: it may lead to
/// another machine; a folder link too), a folder (a file place holds none), a path that leads off
/// the drive its text names, a device. None when nothing is there, or a plain file, or something
/// the engine itself answers as unreadable (in use). The name itself is looked at first, never
/// followed, then `cli_guard::open_input`'s rule; the engine then opens the file by its name
/// itself (what remains: a link swapped in between this look and that open).
pub fn plain_file(c: &Checked) -> Option<&'static str> {
    use std::os::windows::fs::MetadataExt;
    const OFFLINE: u32 = 0x1000;
    const RECALL_ON_OPEN: u32 = 0x4_0000;
    const RECALL_ON_DATA_ACCESS: u32 = 0x40_0000;
    if let Ok(m) = std::fs::symlink_metadata(c.as_path()) {
        if m.file_attributes() & (OFFLINE | RECALL_ON_OPEN | RECALL_ON_DATA_ACCESS) != 0 {
            return Some("online_only");
        }
        // A link of any kind, a folder's included (Rust counts junctions and every name
        // surrogate): judged on the name itself, never followed (VERIFY-R2-1: the guard's reader
        // tests "a folder" first and a directory link answered "not a file").
        if m.file_type().is_symlink() {
            return Some("link");
        }
        // A folder at a place the engine reads a file by name (a folder named SHA256SUMS is no
        // list); a folder target asks only whether it is online only.
        if m.is_dir() {
            return Some("is_folder");
        }
    }
    match guard::open_input(c) {
        Ok(_) => None,
        Err(guard::ReadRefusal::Link) => Some("link"),
        Err(guard::ReadRefusal::Elsewhere) => Some("link_elsewhere"),
        Err(guard::ReadRefusal::Device) => Some("device"),
        Err(guard::ReadRefusal::Missing | guard::ReadRefusal::NotAFile | guard::ReadRefusal::TooBig | guard::ReadRefusal::Io(_)) => None,
    }
}

/// `check`: each target as the window checks it.
fn check(a: &CheckArgs, svc: &Services, cancel: &AtomicBool, progress: &mut dyn FnMut(Progress)) -> Result<CheckReport, Failure> {
    let list = targets(a, svc)?;
    let t = trusted(svc);
    let mut budget = a.limit;
    let mut done = Progress { files_total: Some(0), bytes_total: Some(0), ..Progress::default() };
    let mut reports = Vec::new();
    for (target, given) in &list {
        // Stopped (a background check's stop): what is not looked at yet says so, never left out.
        let stopped = cancel.load(Ordering::Relaxed);
        let r = match target {
            Target::Folder(c) if stopped => TargetR::Folder(FolderR { folder: shown(c), verdict: VerdictR::new(2, "stopped"), detail: None }),
            Target::File(c) if stopped => TargetR::File(Box::new(FileR::not_read(c, "stopped", None))),
            Target::Folder(c) => folder_report(c, a, &t, &mut budget, svc, cancel, progress, &mut done),
            Target::File(c) => file_or_list(c, a, &t, &mut budget, svc, cancel, progress, &mut done),
        };
        reports.push((r, said_name(given)));
    }
    let items_total = reports.iter().map(|(r, _)| if let TargetR::List(l) = r { l.items_total } else { 0 }).sum();
    let items_kept: u64 = reports.iter().map(|(r, _)| if let TargetR::List(l) = r { l.items.len() as u64 } else { 0 }).sum();
    let worst = reports.iter().map(|(r, _)| r.verdict().code).max_by_key(|c| rank(*c)).unwrap_or(2);
    let proof = match reports.as_slice() {
        [(one, _)] => one.proof().clone(),
        _ => None,
    };
    let reason = reports.iter().map(|(r, _)| r.verdict()).find(|v| v.code == worst).map(|v| v.reason.clone()).unwrap_or_else(|| "nothing_to_compare".into());
    let names: Vec<String> = reports.iter().map(|(_, n)| n.clone()).collect();
    Ok(CheckReport {
        verdict: VerdictR::new(worst, &reason),
        proof,
        keys_unreadable: t.unreadable,
        targets: reports.into_iter().map(|(r, _)| r).collect(),
        items_total,
        more: items_total > items_kept,
        withheld: if a.private { Vec::new() } else { WITHHELD.iter().map(|w| w.to_string()).collect() },
        names,
    })
}

/// The order verdicts win in: a failure, then nothing to check against, then intact, then verified.
fn rank(code: u8) -> u8 {
    match code {
        1 => 3,
        2 => 2,
        3 => 1,
        _ => 0,
    }
}

/// A folder: checked against the checksum list at its top (`sums::folder_sums`, the window's), or
/// nothing to check against.
#[allow(clippy::too_many_arguments)]
fn folder_report(c: &Checked, a: &CheckArgs, t: &Trusted, budget: &mut usize, svc: &Services, cancel: &AtomicBool, progress: &mut dyn FnMut(Progress), done: &mut Progress) -> TargetR {
    match crate::sums::folder_sums(c.as_path()) {
        Ok((Some((list, s)), _)) => list_report(c, &list, &s, a, t, budget, svc, cancel, progress, done),
        Ok((None, why)) => TargetR::Folder(FolderR { folder: shown(c), verdict: VerdictR::new(2, "no_list"), detail: why.map(|w| clean(&w, DETAIL_CAP)) }),
        Err(why) => TargetR::Folder(FolderR { folder: shown(c), verdict: VerdictR::new(2, "list_unreadable"), detail: Some(clean(&why, DETAIL_CAP)) }),
    }
}

/// A file: a checksum list (no `--expect`): the file it is for, or every file it names; else the
/// file itself, as `VibeVerify.exe --check` decides it.
#[allow(clippy::too_many_arguments)]
fn file_or_list(c: &Checked, a: &CheckArgs, t: &Trusted, budget: &mut usize, svc: &Services, cancel: &AtomicBool, progress: &mut dyn FnMut(Progress), done: &mut Progress) -> TargetR {
    let p = c.as_path();
    let name = p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    if a.expect.is_none()
        && let Some(kind) = crate::sums::sums_kind(&name)
        && let Ok(s) = crate::sums::read_sums(p, kind)
    {
        if let Some((file, e)) = companion_of(c, &s, svc) {
            return file_report(&file, Some((Expected { algo: e.algo, hex: e.hex }, Source::File(p.to_path_buf()))), a, t, svc, cancel, progress, done);
        }
        if s.entries.iter().any(|e| !e.name.is_empty())
            && let Some(dir) = c.parent()
        {
            return list_report(&dir, p, &s, a, t, budget, svc, cancel, progress, done);
        }
    }
    file_report(c, a.expect.clone().map(|e| (e, Source::Argument)), a, t, svc, cancel, progress, done)
}

/// The one file a checksum list is for, as `sums::companion` finds it, but every path built from
/// the list goes through the path rule (and must stay in the list's folder) before it is looked
/// at: `x.iso.sha256` holding a bare hash is for `x.iso`; a list of one line for the file it
/// names, when that file is there.
fn companion_of(list: &Checked, s: &expected::Sums, svc: &Services) -> Option<(Checked, expected::Entry)> {
    let p = list.as_path();
    let dir = list.parent()?;
    let name = p.file_name()?.to_string_lossy().to_string();
    let (file, e) = match s.entries.as_slice() {
        [e] if e.name.is_empty() => {
            let base = if name.to_ascii_lowercase().ends_with(".txt") { p.file_stem()? } else { p.file_name()? };
            let stem = Path::new(base).file_stem().filter(|x| *x != base)?;
            (dir.as_path().join(stem), e)
        }
        [e] => (dir.as_path().join(crate::sums::safe_rel(&e.name).ok()?), e),
        _ => return None,
    };
    let c = guard::check_path(&file, &svc.cwd, svc).ok()?;
    // Inside the list's folder, a file there, and a plain one (a link named so is never read:
    // the list is then checked as a list, and its row says so).
    // Judged on its name first (`plain`: a folder link named so is never followed), then looked at.
    if !guard::inside_by_text(c.as_path(), &[dir.as_path().to_path_buf()]) || (svc.plain)(&c).is_some() || (svc.probe)(&c) != guard::Probe::File {
        return None;
    }
    Some((c, e.clone()))
}

/// One file's checks (`cli::file_facts`), as a target.
#[allow(clippy::too_many_arguments)]
fn file_report(c: &Checked, expected: Option<(Expected, Source)>, a: &CheckArgs, t: &Trusted, svc: &Services, cancel: &AtomicBool, progress: &mut dyn FnMut(Progress), done: &mut Progress) -> TargetR {
    let size = std::fs::metadata(c.as_path()).map(|m| m.len()).ok();
    done.files_total = done.files_total.map(|n| n + 1);
    done.bytes_total = done.bytes_total.map(|n| n + size.unwrap_or(0));
    progress(*done);
    // The file and every file the engine reads beside it, judged first (VERIFY-N-1; a target was
    // judged already, the one file a checksum list is for is judged here).
    let barred = (svc.plain)(c).or_else(|| beside_file(c.as_path()).iter().find_map(|p| guard_read(p, svc)));
    let r = match barred {
        Some(w) => FileR::not_read(c, "refused", Some(w)),
        None => match crate::cli::file_facts(c.as_path(), expected, &t.keys, &a.algos, cancel) {
            Ok(f) => file_r(c, &f, a.private),
            Err(why) => FileR::not_read(c, "unreadable", Some(&why)),
        },
    };
    done.files_done += 1;
    done.bytes_done += r.size;
    progress(*done);
    TargetR::File(Box::new(r))
}

/// A checksum list's check (`cli::list_facts`), as a target; every listed file the folder holds
/// goes through the path rule before it is opened, and must be inside the folder.
#[allow(clippy::too_many_arguments)]
fn list_report(dir: &Checked, list: &Path, s: &expected::Sums, _a: &CheckArgs, t: &Trusted, budget: &mut usize, svc: &Services, cancel: &AtomicBool, progress: &mut dyn FnMut(Progress), done: &mut Progress) -> TargetR {
    let folder = vec![dir.as_path().to_path_buf()];
    // Before each listed file is opened: the path rule, inside the folder, a plain file on this
    // PC (no link, device or online-only placeholder). The why is a code word.
    let refuse = |p: &Path| -> Option<String> {
        match guard::check_path(p, &svc.cwd, svc) {
            Err(r) => Some(r.word().to_string()),
            Ok(c) if !guard::inside_by_text(c.as_path(), &folder) => Some("outside_folder".into()),
            Ok(c) => (svc.plain)(&c).map(str::to_string),
        }
    };
    let base = *done;
    let mut step = |l: crate::cli::ListProgress| {
        let now = Progress {
            files_done: base.files_done + l.files_done,
            files_total: base.files_total.map(|n| n + l.files_total),
            bytes_done: base.bytes_done + l.bytes_done,
            bytes_total: base.bytes_total.map(|n| n + l.bytes_total),
        };
        *done = now;
        progress(now);
    };
    let list_shown = shown_engine(list);
    match crate::cli::list_facts(dir.as_path(), list, s, &t.keys, false, &refuse, cancel, &mut step) {
        Err(_) if cancel.load(Ordering::Relaxed) => TargetR::List(Box::new(ListR::empty(list_shown, shown(dir), s, true))),
        Err(why) => TargetR::Folder(FolderR { folder: shown(dir), verdict: VerdictR::new(2, "list_unreadable"), detail: Some(clean(&why, DETAIL_CAP)) }),
        Ok(f) => TargetR::List(Box::new(list_r(list_shown, shown(dir), s, &f, budget))),
    }
}

// ---------- check's answer: typed, written as JSON and read back from a run file ----------
//
// The writer (`json`) and the reader (`serde::Deserialize`, then `valid`) share these types: a
// background check's answer in its run file is rebuilt from them, every word checked against the
// lists above and every text against the cap and characters its writer holds it to, so `status`
// never reprints a file anyone could write.

/// Text a writer here put in a data field: within `cap` characters, none below U+0020 (a path's
/// may hold U+007F to U+009F; outside words were cleaned of every control character).
fn text_ok(s: &str, cap: usize) -> bool {
    s.chars().count() <= cap && !s.chars().any(|c| c < ' ')
}

fn opt_text_ok(s: &Option<String>, cap: usize) -> bool {
    s.as_deref().is_none_or(|s| text_ok(s, cap))
}

fn word_ok(list: &[&str], s: &str) -> bool {
    list.contains(&s)
}

fn opt_word_ok(list: &[&str], s: &Option<String>) -> bool {
    s.as_deref().is_none_or(|s| word_ok(list, s))
}

/// A time this app writes (`Services::iso`): `YYYY-MM-DDTHH:MM:SS+HH:MM`.
fn time_ok(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 25 && b[4] == b'-' && b[7] == b'-' && b[10] == b'T' && b[13] == b':' && b[16] == b':' && matches!(b[19], b'+' | b'-') && b[22] == b':' && b.iter().enumerate().all(|(i, c)| [4, 7, 10, 13, 16, 19, 22].contains(&i) || c.is_ascii_digit())
}

fn hex_ok(s: &str, a: Algo) -> bool {
    s.len() == a.hex_len() && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[derive(Clone, Debug, PartialEq, serde::Deserialize)]
struct VerdictR {
    code: u8,
    word: String,
    reason: String,
}

impl VerdictR {
    fn new(code: u8, reason: &str) -> VerdictR {
        VerdictR { code, word: VERDICT_WORDS[usize::from(code.min(3))].to_string(), reason: reason.to_string() }
    }

    fn valid(&self) -> bool {
        self.code <= 3 && self.word == VERDICT_WORDS[usize::from(self.code)] && word_ok(REASONS, &self.reason)
    }

    /// Its reason is one a target of this kind gives with this code (VERIFY-N-3): what the writer
    /// writes (`reason`, `list_r`, `folder_report`), never `verified` for a mismatch.
    fn fits(&self, kind: &str) -> bool {
        const FILE: [&[&str]; 4] = [
            &["vibeware_signature", "given_match", "signed_list_match", "publisher_signature"],
            &["mismatch", "signature_bad", "list_signature_bad", "windows_invalid"],
            &["unreadable", "changed", "stopped", "refused", "signed_for_another_name", "unknown_key", "windows_signed_only", "windows_untrusted", "nothing_to_compare"],
            &["weak_match", "unsigned_list_match"],
        ];
        const LIST: [&[&str]; 4] = [&["signed_list_match"], &["list_signature_bad", "mismatch", "missing", "unreadable", "refused", "bad_lines"], &["stopped", "nothing_matched"], &["weak_match", "unsigned_list_match"]];
        const FOLDER: [&[&str]; 4] = [&[], &[], &["no_list", "list_unreadable", "stopped"], &[]];
        let table = match kind {
            "file" => FILE,
            "list" => LIST,
            _ => FOLDER,
        };
        self.valid() && table[usize::from(self.code)].contains(&self.reason.as_str())
    }

    fn json(&self) -> J {
        obj! { "code" => u64::from(self.code), "word" => self.word.as_str(), "reason" => self.reason.as_str() }
    }
}

#[derive(Clone, Debug, PartialEq, serde::Deserialize)]
struct CheckReport {
    verdict: VerdictR,
    proof: Option<String>,
    keys_unreadable: bool,
    targets: Vec<TargetR>,
    items_total: u64,
    more: bool,
    withheld: Vec<String>,
    /// The caller's own names of the targets (cleaned and cut), for the summary only; not in the
    /// document.
    #[serde(skip)]
    names: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum TargetR {
    File(Box<FileR>),
    List(Box<ListR>),
    Folder(FolderR),
}

impl TargetR {
    fn verdict(&self) -> &VerdictR {
        match self {
            TargetR::File(f) => &f.verdict,
            TargetR::List(l) => &l.verdict,
            TargetR::Folder(f) => &f.verdict,
        }
    }

    fn proof(&self) -> &Option<String> {
        match self {
            TargetR::File(f) => &f.proof,
            TargetR::List(l) => &l.proof,
            TargetR::Folder(_) => &None,
        }
    }

    fn valid(&self) -> bool {
        match self {
            TargetR::File(f) => f.valid(),
            TargetR::List(l) => l.valid(),
            TargetR::Folder(f) => text_ok(&f.folder, PATH_CAP) && f.verdict.fits("folder") && opt_text_ok(&f.detail, DETAIL_CAP),
        }
    }

    fn json(&self) -> J {
        match self {
            TargetR::File(f) => f.json(),
            TargetR::List(l) => l.json(),
            TargetR::Folder(f) => obj! { "kind" => "folder", "folder" => f.folder.as_str(), "verdict" => f.verdict.json(), "detail" => f.detail.as_deref() },
        }
    }
}

#[derive(Clone, Debug, PartialEq, serde::Deserialize)]
struct FolderR {
    folder: String,
    verdict: VerdictR,
    detail: Option<String>,
}

#[derive(Clone, Debug, PartialEq, serde::Deserialize)]
struct Hashes {
    sha256: Option<String>,
    sha512: Option<String>,
    sha1: Option<String>,
    md5: Option<String>,
}

#[derive(Clone, Debug, PartialEq, serde::Deserialize)]
struct Problem {
    state: String,
    detail: Option<String>,
}

#[derive(Clone, Debug, PartialEq, serde::Deserialize)]
struct ExpectedR {
    algo: String,
    value: String,
    from: String,
    file: Option<String>,
    matches: bool,
    weak: bool,
}

#[derive(Clone, Debug, PartialEq, serde::Deserialize)]
struct Unread {
    file: String,
    detail: String,
}

/// A minisign signature's outcome (the file's own, or a checksum list's).
#[derive(Clone, Debug, PartialEq, serde::Deserialize)]
struct SigR {
    state: String,
    signer: Option<String>,
    vibeware: bool,
    key_id: Option<String>,
    product: Option<String>,
    version: Option<String>,
    signed_for: Option<String>,
    names_file: Option<bool>,
    detail: Option<String>,
}

impl SigR {
    fn of(o: &Signed) -> SigR {
        let base = |state: &str| SigR { state: state.into(), signer: None, vibeware: false, key_id: None, product: None, version: None, signed_for: None, names_file: None, detail: None };
        let t = |s: &str| Some(clean(s, TEXT_CAP));
        match o {
            Signed::Good { signer, vibeware, product, version, names_file, .. } => SigR { signer: t(signer), vibeware: *vibeware, product: product.as_deref().and_then(t), version: version.as_deref().and_then(t), names_file: Some(*names_file), ..base("good") },
            Signed::WrongName { signer, signed_for } => SigR { signer: t(signer), signed_for: t(signed_for), ..base("wrong_name") },
            Signed::NotARelease { signer, why } => SigR { signer: t(signer), detail: Some(clean(why, DETAIL_CAP)), ..base("not_a_release") },
            Signed::Tampered { signer, why } => SigR { signer: t(signer), detail: Some(clean(why, DETAIL_CAP)), ..base("bad") },
            Signed::UnknownKey { id } => SigR { key_id: t(id), ..base("unknown_key") },
            // The engine's "changed since it was read; check it again" (a list read twice): a code (F2).
            Signed::Unsupported(why) if why.contains("changed since it was read") => base("changed"),
            Signed::Unsupported(why) => SigR { detail: Some(clean(why, DETAIL_CAP)), ..base("unsupported") },
        }
    }

    fn not_one(state: &str, detail: Option<String>) -> SigR {
        SigR { state: state.into(), signer: None, vibeware: false, key_id: None, product: None, version: None, signed_for: None, names_file: None, detail }
    }

    fn valid(&self, states: &[&str]) -> bool {
        word_ok(states, &self.state)
            && [&self.signer, &self.key_id, &self.product, &self.version, &self.signed_for].iter().all(|s| opt_text_ok(s, TEXT_CAP))
            && opt_text_ok(&self.detail, DETAIL_CAP)
    }

    fn json(&self) -> J {
        obj! {
            "state" => self.state.as_str(),
            "signer" => self.signer.as_deref(),
            "vibeware" => self.vibeware,
            "key_id" => self.key_id.as_deref(),
            "product" => self.product.as_deref(),
            "version" => self.version.as_deref(),
            "signed_for" => self.signed_for.as_deref(),
            "names_file" => self.names_file,
            "detail" => self.detail.as_deref(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, serde::Deserialize)]
struct WindowsR {
    state: String,
    signer: Option<String>,
    catalog: bool,
    note: Option<String>,
    detail: Option<String>,
    revocation_checked: bool,
}

#[derive(Clone, Debug, PartialEq, serde::Deserialize)]
struct FromR {
    zone: Option<u32>,
    zone_name: Option<String>,
    host_url: Option<String>,
    referrer_url: Option<String>,
}

#[derive(Clone, Debug, PartialEq, serde::Deserialize)]
struct FileR {
    path: String,
    size: u64,
    modified: Option<String>,
    hashes: Option<Hashes>,
    hash_problem: Option<Problem>,
    expected: Option<ExpectedR>,
    expected_unread: Option<Unread>,
    list_signature: Option<SigR>,
    minisign: SigR,
    windows: WindowsR,
    from: Option<FromR>,
    from_unreadable: Option<String>,
    marks_kept: bool,
    verdict: VerdictR,
    proof: Option<String>,
}

impl FileR {
    /// A file not checked: it could not even be looked at (`unreadable`: gone, no access), or the
    /// run was stopped before it (`stopped`).
    fn not_read(c: &Checked, problem: &str, why: Option<&str>) -> FileR {
        let why = why.map(|w| clean(w, DETAIL_CAP));
        FileR {
            path: shown(c),
            size: 0,
            modified: None,
            hashes: None,
            hash_problem: Some(Problem { state: problem.into(), detail: why.clone() }),
            expected: None,
            expected_unread: None,
            list_signature: None,
            minisign: SigR::not_one("not_checked", None),
            windows: WindowsR { state: "error".into(), signer: None, catalog: false, note: None, detail: why, revocation_checked: false },
            from: None,
            from_unreadable: None,
            marks_kept: true,
            verdict: VerdictR::new(2, problem),
            proof: None,
        }
    }

    fn valid(&self) -> bool {
        let hashes = self.hashes.as_ref().is_none_or(|h| {
            [(&h.sha256, Algo::Sha256), (&h.sha512, Algo::Sha512), (&h.sha1, Algo::Sha1), (&h.md5, Algo::Md5)].iter().all(|(v, a)| v.as_deref().is_none_or(|v| hex_ok(v, *a)))
        });
        let expected = self.expected.as_ref().is_none_or(|e| {
            let algo = algo_of(&e.algo);
            algo.is_some_and(|a| hex_ok(&e.value, a)) && word_ok(FROM_WORDS, &e.from) && opt_text_ok(&e.file, PATH_CAP)
        });
        text_ok(&self.path, PATH_CAP)
            && self.modified.as_deref().is_none_or(time_ok)
            && hashes
            && self.hash_problem.as_ref().is_none_or(|p| word_ok(PROBLEMS, &p.state) && opt_text_ok(&p.detail, DETAIL_CAP))
            && expected
            && self.expected_unread.as_ref().is_none_or(|u| text_ok(&u.file, TEXT_CAP) && text_ok(&u.detail, DETAIL_CAP))
            && self.list_signature.as_ref().is_none_or(|s| s.valid(SIG_STATES))
            && self.minisign.valid(MINISIGN_STATES)
            && word_ok(WINDOWS_STATES, &self.windows.state)
            && opt_text_ok(&self.windows.signer, TEXT_CAP)
            && opt_word_ok(WINDOWS_NOTES, &self.windows.note)
            && opt_text_ok(&self.windows.detail, DETAIL_CAP)
            && !self.windows.revocation_checked
            && self.from.as_ref().is_none_or(|f| opt_word_ok(ZONES, &f.zone_name) && opt_text_ok(&f.host_url, MARK_URL_CAP) && opt_text_ok(&f.referrer_url, MARK_URL_CAP))
            && opt_text_ok(&self.from_unreadable, DETAIL_CAP)
            && self.verdict.fits("file")
            && opt_word_ok(PROOFS, &self.proof)
    }

    fn json(&self) -> J {
        let hashes = self.hashes.as_ref().map(|h| {
            let mut o = J::obj(vec![]);
            for (k, v) in [("sha256", &h.sha256), ("sha512", &h.sha512), ("sha1", &h.sha1), ("md5", &h.md5)] {
                if let Some(v) = v {
                    o.set(k, v.as_str());
                }
            }
            o
        });
        obj! {
            "kind" => "file",
            "path" => self.path.as_str(),
            "size" => self.size,
            "modified" => self.modified.as_deref(),
            "hashes" => hashes,
            "hash_problem" => self.hash_problem.as_ref().map(|p| obj! { "state" => p.state.as_str(), "detail" => p.detail.as_deref() }),
            "expected" => self.expected.as_ref().map(|e| obj! { "algo" => e.algo.as_str(), "value" => e.value.as_str(), "from" => e.from.as_str(), "file" => e.file.as_deref(), "matches" => e.matches, "weak" => e.weak }),
            "expected_unread" => self.expected_unread.as_ref().map(|u| obj! { "file" => u.file.as_str(), "detail" => u.detail.as_str() }),
            "list_signature" => self.list_signature.as_ref().map(SigR::json),
            "minisign" => self.minisign.json(),
            "windows" => obj! { "state" => self.windows.state.as_str(), "signer" => self.windows.signer.as_deref(), "catalog" => self.windows.catalog, "note" => self.windows.note.as_deref(), "detail" => self.windows.detail.as_deref(), "revocation_checked" => false },
            "from" => self.from.as_ref().map(|f| obj! { "zone" => f.zone.map(u64::from), "zone_name" => f.zone_name.as_deref(), "host_url" => f.host_url.as_deref(), "referrer_url" => f.referrer_url.as_deref() }),
            "from_unreadable" => self.from_unreadable.as_deref(),
            "marks_kept" => self.marks_kept,
            "verdict" => self.verdict.json(),
            "proof" => self.proof.as_deref(),
        }
    }
}

/// The download mark's addresses, as motw.rs keeps them (scheme, host and path, at most 2048
/// characters, the query never), and without `--private` scheme and host only.
const MARK_URL_CAP: usize = 2048;

fn algo_word(a: Algo) -> &'static str {
    match a {
        Algo::Sha256 => "sha256",
        Algo::Sha512 => "sha512",
        Algo::Sha1 => "sha1",
        Algo::Md5 => "md5",
    }
}

fn algo_of(s: &str) -> Option<Algo> {
    crate::hash::ALL.into_iter().find(|a| algo_word(*a) == s)
}

fn proof_word(p: Proof) -> &'static str {
    match p {
        Proof::Given => "given",
        Proof::SignedList => "signed_list",
        Proof::Unsigned => "unsigned",
        Proof::Weak => "weak",
    }
}

/// An address of the download mark: without `--private` its scheme and host only (the path can
/// carry an account's id: `/file/d/<id>`, a user's folder), and an address that has no
/// `scheme://host` is left out (null); with it, as motw.rs keeps it.
fn mark_url(u: &Option<String>, private: bool) -> Option<String> {
    let u = u.as_deref()?;
    if private {
        return Some(clean(u, MARK_URL_CAP));
    }
    let (scheme, rest) = u.split_once("://")?;
    // The host ends at the first `/`, `\` (browsers read it as `/`), `?` or `#`; user info before
    // an `@` is dropped (VERIFY-N-2).
    let authority = rest.split(['/', '\\', '?', '#']).next().unwrap_or("");
    let host = authority.rsplit('@').next().unwrap_or("");
    (!scheme.is_empty() && !host.is_empty()).then(|| clean(&format!("{scheme}://{host}"), MARK_URL_CAP))
}

fn zone_word(z: u32) -> &'static str {
    match z {
        0 => "this_computer",
        1 => "local_intranet",
        2 => "trusted_sites",
        3 => "internet",
        4 => "restricted_sites",
        _ => "unknown",
    }
}

/// Why the verdict is what it is, as a code word: the window's headline (`verdict::headline`) in
/// the same order, danger first, never its sentences (they tell a person what to click).
fn reason(f: &Facts) -> &'static str {
    use crate::authenticode::Verdict as Win;
    use crate::hash::HashError;
    use crate::verdict::Compare;
    if f.error.is_some() {
        return "unreadable";
    }
    match &f.hashed {
        Some(Err(HashError::Cancelled)) => return "stopped",
        Some(Err(HashError::Changed)) => return "changed",
        Some(Err(HashError::Io(_))) | None => return "unreadable",
        Some(Ok(_)) => {}
    }
    let cmp = crate::verdict::compare(f);
    if matches!(cmp, Compare::Mismatch { .. }) {
        return "mismatch";
    }
    if matches!(f.sig, Sig::Done(Signed::Tampered { .. })) {
        return "signature_bad";
    }
    if matches!((&f.expected, &f.list_sig), (Some((_, Source::File(_))), Some(Signed::Tampered { .. }))) {
        return "list_signature_bad";
    }
    if matches!(f.windows, Some(Win::Invalid { .. })) {
        return "windows_invalid";
    }
    if matches!(f.sig, Sig::Done(Signed::Good { vibeware: true, .. })) {
        return "vibeware_signature";
    }
    let proof = crate::verdict::proof(f);
    match (proof, &f.list_sig) {
        (Some(Proof::Given), _) => return "given_match",
        (Some(Proof::SignedList), Some(Signed::Good { .. })) => return "signed_list_match",
        _ => {}
    }
    if matches!(f.sig, Sig::Done(Signed::Good { .. })) {
        return "publisher_signature";
    }
    match proof {
        Some(Proof::Weak) => return "weak_match",
        Some(Proof::Unsigned) => return "unsigned_list_match",
        _ => {}
    }
    match &f.sig {
        Sig::Done(Signed::WrongName { .. }) => return "signed_for_another_name",
        Sig::Done(Signed::UnknownKey { .. }) => return "unknown_key",
        _ => {}
    }
    match &f.windows {
        Some(Win::Signed { .. }) => "windows_signed_only",
        Some(Win::Untrusted { .. }) => "windows_untrusted",
        _ => "nothing_to_compare",
    }
}

/// One file's facts as its target in the answer.
fn file_r(c: &Checked, ff: &crate::cli::FileFacts, private: bool) -> FileR {
    use crate::authenticode::Verdict as Win;
    use crate::hash::HashError;
    let f = &ff.facts;
    let g = &ff.gathered;
    let (hashes, problem) = match &f.hashed {
        Some(Ok(h)) => {
            let get = |a: Algo| h.get(a).map(str::to_string);
            (Some(Hashes { sha256: get(Algo::Sha256), sha512: get(Algo::Sha512), sha1: get(Algo::Sha1), md5: get(Algo::Md5) }), None)
        }
        Some(Err(HashError::Cancelled)) => (None, Some(Problem { state: "stopped".into(), detail: None })),
        Some(Err(HashError::Changed)) => (None, Some(Problem { state: "changed".into(), detail: None })),
        Some(Err(HashError::Io(e))) => (None, Some(Problem { state: "unreadable".into(), detail: Some(clean(e, DETAIL_CAP)) })),
        None => (None, Some(Problem { state: "unreadable".into(), detail: None })),
    };
    let expected = f.expected.as_ref().map(|(e, from)| ExpectedR {
        algo: algo_word(e.algo).into(),
        value: e.hex.to_ascii_lowercase(),
        from: if matches!(from, Source::File(_)) { "file" } else { "argument" }.into(),
        file: if let Source::File(p) = from { Some(capped_path(&shown_engine(p))) } else { None },
        matches: crate::verdict::compare(f) == crate::verdict::Compare::Match,
        weak: e.algo.weak(),
    });
    let list_signature = match &f.expected {
        Some((_, Source::File(_))) => f.list_sig.as_ref().map(SigR::of),
        _ => None,
    };
    let minisign = match &f.sig {
        Sig::None => SigR::not_one("none", None),
        Sig::Pending => SigR::not_one("not_checked", None),
        Sig::Unreadable(why) => SigR::not_one("unreadable", Some(clean(why, DETAIL_CAP))),
        Sig::Pgp => SigR::not_one("pgp", None),
        Sig::Done(o) => SigR::of(o),
    };
    let t = |s: &str| clean(s, TEXT_CAP);
    let d = |s: &str| clean(s, DETAIL_CAP);
    let base = |state: &str| WindowsR { state: state.into(), signer: None, catalog: false, note: None, detail: None, revocation_checked: false };
    let windows = match &f.windows {
        Some(Win::Signed { signer, catalog, note }) => WindowsR { signer: Some(t(signer)), catalog: *catalog, note: note.as_ref().map(|_| "revocation_not_checked".to_string()), ..base("signed") },
        Some(Win::NotSigned) => base("not_signed"),
        Some(Win::NotSignable) => base("not_signable"),
        Some(Win::Invalid { signer, why }) => WindowsR { signer: signer.as_deref().map(t), detail: Some(d(why)), ..base("invalid") },
        Some(Win::Untrusted { signer, why }) => WindowsR { signer: signer.as_deref().map(t), detail: Some(d(why)), ..base("untrusted") },
        // The engine's words that tell a person what to do become code words (F2).
        Some(Win::Error(e)) if e == crate::authenticode::IN_USE => WindowsR { note: Some("in_use".into()), ..base("error") },
        Some(Win::Error(e)) if e == crate::authenticode::CHANGED => WindowsR { note: Some("changed".into()), ..base("error") },
        Some(Win::Error(e)) => WindowsR { detail: Some(d(e)), ..base("error") },
        None => base("error"),
    };
    let (from, from_unreadable) = match &g.mark {
        Ok(Some(m)) => (Some(FromR { zone: m.zone, zone_name: m.zone.map(|z| zone_word(z).to_string()), host_url: mark_url(&m.host_url, private), referrer_url: mark_url(&m.referrer_url, private) }), None),
        Ok(None) => (None, None),
        Err(why) => (None, Some(d(why))),
    };
    let code = ff.code.clamp(0, 3) as u8;
    FileR {
        path: shown(c),
        size: f.hashed.as_ref().and_then(|h| h.as_ref().ok()).map_or(g.size, |h| h.bytes),
        modified: g.modified.and_then(crate::time::unix).and_then(|s| core::rfc3339_at(s as i64, core::local_offset_min(s as i64)?)),
        hashes,
        hash_problem: problem,
        expected,
        expected_unread: g.sidecar_unread.as_ref().map(|(n, why)| Unread { file: t(n), detail: d(why) }),
        list_signature,
        minisign,
        windows,
        from,
        from_unreadable,
        marks_kept: !g.marks_lost,
        verdict: VerdictR::new(code, reason(f)),
        proof: crate::verdict::proof(f).map(|p| proof_word(p).to_string()),
    }
}

#[derive(Clone, Debug, PartialEq, serde::Deserialize)]
struct Counts {
    matched: u64,
    mismatch: u64,
    missing: u64,
    not_listed: u64,
    unreadable: u64,
    refused: u64,
    bad_lines: u64,
}

#[derive(Clone, Debug, PartialEq, serde::Deserialize)]
struct BadLine {
    line: u64,
    detail: String,
}

#[derive(Clone, Debug, PartialEq, serde::Deserialize)]
struct ItemR {
    path: String,
    state: String,
    detail: Option<String>,
}

#[derive(Clone, Debug, PartialEq, serde::Deserialize)]
struct ListR {
    list: String,
    folder: String,
    counts: Counts,
    bad_lines: Vec<BadLine>,
    bad_lines_total: u64,
    items: Vec<ItemR>,
    items_total: u64,
    signature: Option<SigR>,
    stopped: bool,
    verdict: VerdictR,
    proof: Option<String>,
}

impl ListR {
    /// A list check stopped before its folder was listed: nothing looked at.
    fn empty(list: String, folder: String, s: &expected::Sums, stopped: bool) -> ListR {
        let (bad_lines, bad_lines_total) = bad_lines(s);
        ListR {
            list: capped_path(&list),
            folder,
            counts: Counts { matched: 0, mismatch: 0, missing: 0, not_listed: 0, unreadable: 0, refused: 0, bad_lines: bad_lines_total },
            bad_lines,
            bad_lines_total,
            items: Vec::new(),
            items_total: 0,
            signature: None,
            stopped,
            verdict: VerdictR::new(if bad_lines_total > 0 { 1 } else { 2 }, if bad_lines_total > 0 { "bad_lines" } else { "stopped" }),
            proof: None,
        }
    }

    fn valid(&self) -> bool {
        text_ok(&self.list, PATH_CAP)
            && text_ok(&self.folder, PATH_CAP)
            && self.bad_lines.len() <= expected::MAX_SKIPPED
            && self.bad_lines.iter().all(|b| text_ok(&b.detail, DETAIL_CAP))
            && self.items.len() as u64 <= self.items_total
            && self.items.len() as u64 <= ITEMS_MAX
            && self.items.iter().all(|i| text_ok(&i.path, PATH_CAP) && word_ok(ITEM_STATES, &i.state) && opt_text_ok(&i.detail, DETAIL_CAP))
            && self.signature.as_ref().is_none_or(|s| s.valid(SIG_STATES))
            && self.verdict.fits("list")
            && opt_word_ok(PROOFS, &self.proof)
    }

    fn json(&self) -> J {
        let c = &self.counts;
        obj! {
            "kind" => "list",
            "list" => self.list.as_str(),
            "folder" => self.folder.as_str(),
            "counts" => obj! { "matched" => c.matched, "mismatch" => c.mismatch, "missing" => c.missing, "not_listed" => c.not_listed, "unreadable" => c.unreadable, "refused" => c.refused, "bad_lines" => c.bad_lines },
            "bad_lines" => J::Arr(self.bad_lines.iter().map(|b| obj! { "line" => b.line, "detail" => b.detail.as_str() }).collect()),
            "bad_lines_total" => self.bad_lines_total,
            "items" => J::Arr(self.items.iter().map(|i| obj! { "path" => i.path.as_str(), "state" => i.state.as_str(), "detail" => i.detail.as_deref() }).collect()),
            "items_total" => self.items_total,
            "signature" => self.signature.as_ref().map(SigR::json),
            "stopped" => self.stopped,
            "verdict" => self.verdict.json(),
            "proof" => self.proof.as_deref(),
        }
    }
}

/// A list's lines that could not be read: the engine's first reasons (they quote nothing but a
/// line number), and how many there were.
fn bad_lines(s: &expected::Sums) -> (Vec<BadLine>, u64) {
    (s.skipped.iter().map(|(n, why)| BadLine { line: *n as u64, detail: clean(why, DETAIL_CAP) }).collect(), s.skipped_count as u64)
}

/// A list check's facts as its target in the answer; its rows within what is left of `--limit`.
fn list_r(list: String, folder: String, s: &expected::Sums, f: &crate::cli::ListFacts, budget: &mut usize) -> ListR {
    use crate::cli::ItemState;
    let (bad, bad_total) = bad_lines(s);
    let total = f.items.len() as u64;
    let items: Vec<ItemR> = f
        .items
        .iter()
        .take(*budget)
        .map(|i| {
            let (state, detail) = match &i.state {
                ItemState::Mismatch => ("mismatch", None),
                ItemState::Unreadable(e) if *e == crate::hash::HashError::Changed.to_string() => ("changed", None),
                ItemState::Unreadable(e) => ("unreadable", Some(clean(e, DETAIL_CAP))),
                ItemState::Missing => ("missing", None),
                ItemState::Refused(why) => ("refused", Some(clean(why, DETAIL_CAP))),
                ItemState::NotListed => ("not_listed", None),
            };
            ItemR { path: capped_path(&i.rel), state: state.into(), detail }
        })
        .collect();
    *budget -= items.len();
    let failed = f.code == 1;
    let reason = if matches!(f.sig, Some(Signed::Tampered { .. })) {
        "list_signature_bad"
    } else if f.mismatch > 0 {
        "mismatch"
    } else if f.missing > 0 {
        "missing"
    } else if f.unreadable > 0 {
        "unreadable"
    } else if f.refused > 0 {
        "refused"
    } else if bad_total > 0 {
        "bad_lines"
    } else if f.stopped {
        "stopped"
    } else if f.matched == 0 {
        "nothing_matched"
    } else if f.code == 0 {
        "signed_list_match"
    } else if f.weak > 0 {
        "weak_match"
    } else {
        "unsigned_list_match"
    };
    let proof = match f.code {
        0 => Some("signed_list"),
        3 if f.weak > 0 => Some("weak"),
        3 => Some("unsigned"),
        _ => None,
    };
    debug_assert!(!failed || ["list_signature_bad", "mismatch", "missing", "unreadable", "refused", "bad_lines"].contains(&reason));
    ListR {
        list: capped_path(&list),
        folder,
        counts: Counts { matched: f.matched as u64, mismatch: f.mismatch as u64, missing: f.missing as u64, not_listed: f.not_listed as u64, unreadable: f.unreadable as u64, refused: f.refused as u64, bad_lines: bad_total },
        bad_lines: bad,
        bad_lines_total: bad_total,
        items,
        items_total: total,
        signature: f.sig.as_ref().map(SigR::of),
        stopped: f.stopped,
        verdict: VerdictR::new(f.code.clamp(0, 3) as u8, reason),
        proof: proof.map(str::to_string),
    }
}

impl CheckReport {
    fn valid(&self) -> bool {
        // The verdict on top is the worst target's, said as that target says it.
        let worst = self.targets.iter().map(|t| t.verdict().code).max_by_key(|c| rank(*c));
        self.verdict.valid()
            && worst == Some(self.verdict.code)
            && self.targets.iter().any(|t| *t.verdict() == self.verdict)
            && opt_word_ok(PROOFS, &self.proof)
            && self.targets.len() <= TARGETS_MAX
            && self.targets.iter().all(TargetR::valid)
            && self.withheld.iter().all(|w| word_ok(WITHHELD, w))
    }

    fn json(&self) -> J {
        J::result(
            self.summary(),
            vec![
                ("verdict", self.verdict.json()),
                ("proof", J::from(self.proof.as_deref())),
                ("keys_unreadable", J::from(self.keys_unreadable)),
                ("withheld", J::Arr(self.withheld.iter().map(|w| J::from(w.as_str())).collect())),
                ("targets", J::Arr(self.targets.iter().map(TargetR::json).collect())),
                ("items_total", J::from(self.items_total)),
                ("more", J::from(self.more)),
            ],
        )
    }

    /// One or two plain sentences from the verdicts and counts alone: for one target its name as
    /// the caller gave it (cleaned, cut), never a name from the files or a list.
    fn summary(&self) -> String {
        let words = |t: &TargetR| -> &'static str {
            let list = matches!(t, TargetR::List(_));
            match t.verdict().reason.as_str() {
                "mismatch" if list => "failed: files do not match the checksum list",
                "mismatch" => "failed: its hash does not match",
                "signature_bad" => "failed: its signature does not check out",
                "list_signature_bad" => "failed: the checksum list's signature does not check out",
                "windows_invalid" => "failed: its Windows code signature is invalid",
                "missing" => "failed: files the list names are missing",
                "unreadable" if list => "failed: files the list names could not be read",
                "unreadable" => "not checked: it could not be read",
                "refused" => "failed: the list names paths that are not followed",
                "bad_lines" => "failed: lines of the list cannot be read",
                "changed" => "not checked: it changed while it was read",
                "stopped" => "stopped before it was checked to the end",
                "vibeware_signature" => "verified: signed by VibeWare",
                "given_match" => "verified against the value given only (a match says nothing about who made it)",
                "signed_list_match" => "verified: matches a checksum list signed with a trusted key",
                "publisher_signature" => "verified: signed with a key added in the window",
                "weak_match" => "intact, not verified: matched by MD5 or SHA-1 only",
                "unsigned_list_match" => "intact, not verified: matches a checksum list with no signature that counts",
                "signed_for_another_name" => "not verified: its signature is for another file name",
                "unknown_key" => "not verified: signed with a key VibeVerify does not trust",
                "windows_signed_only" => "not verified: only Windows' code signature, nothing to compare its hash with",
                "windows_untrusted" => "not verified: its code signature is intact but Windows does not trust the signer",
                "nothing_matched" => "nothing to check: the list names no file found",
                "no_list" => "nothing to check against: no checksum list at its top",
                "list_unreadable" => "nothing to check against: its checksum list could not be read",
                _ => "not verified: nothing to compare it with",
            }
        };
        let mut s = match self.targets.as_slice() {
            [one] => {
                // The caller's own name; a run file read back has none (it is not rebuilt from text).
                let mut s = match self.names.as_slice() {
                    [name] => format!("{name}: {}.", words(one)),
                    _ => format!("The target: {}.", words(one)),
                };
                if let TargetR::List(l) = one {
                    let c = &l.counts;
                    s.push_str(&format!(" {} matched, {} mismatch, {} missing, {} not listed, {} unreadable or refused.", c.matched, c.mismatch, c.missing, c.not_listed, c.unreadable + c.refused + c.bad_lines));
                }
                s
            }
            all => {
                let n = |code: u8| all.iter().filter(|t| t.verdict().code == code).count();
                format!("{} targets checked: {} verified, {} failed, {} intact but not verified, {} with nothing to check against.", all.len(), n(0), n(1), n(3), n(2))
            }
        };
        if self.keys_unreadable {
            s.push_str(" prefs.json could not be read, so keys added in the window are not known.");
        }
        s
    }
}

// ---------- cert ----------

fn cert(file: &OsStr, key: Option<&OsStr>, call: &Call, svc: &Services) -> Outcome<J> {
    match cert_read(file, key, call, svc) {
        Ok(o) => o,
        Err(f) => Outcome::fail(f),
    }
}

/// A certificate or key file through the path rule, looked at and read (at most 4 MB; the bytes
/// are wiped once used, as in the window).
fn cert_bytes(given: &OsStr, what: &str, svc: &Services) -> Result<(Checked, zeroize::Zeroizing<Vec<u8>>), Failure> {
    let c = rule(given, what, svc)?;
    if look(&c, given, what, svc)? == guard::Probe::Folder {
        return Err(Failure::refused(format!("The {what} path is a folder, not a file."), "is_folder").with_path(Path::new(given)));
    }
    // Not online only (reading it would download it), then read through the guard's capped
    // reader: a regular file on a disk from one checked handle, never a link, a device or a path
    // that leads elsewhere (VERIFY-N-1). Nothing is opened by its name again.
    if let Some(w @ "online_only") = (svc.plain)(&c) {
        return Err(Failure::refused(format!("The {what} is not on this PC (online only), so it was not read."), w).with_path(Path::new(given)));
    }
    use guard::ReadRefusal as R;
    let b = guard::read_capped(&c, crate::cert::MAX_BYTES).map_err(|e| {
        let p = Path::new(given);
        match e {
            R::TooBig => Failure::refused(format!("The {what} is larger than a certificate file can be (4 MB), so it was not read."), "too_big").with_path(p),
            R::Missing => Failure::new("not_found", format!("There is nothing at the {what} path.")).with_path(p),
            R::Io(io) => Failure::new("io", format!("The {what} could not be read.")).with_path(p).with_detail(core::os_words(&io)),
            R::Link | R::Elsewhere | R::Device | R::NotAFile => Failure::refused(format!("The {what} path is a link, a device or not a regular file, so it was not read."), e.word()).with_path(p),
        }
    })?;
    Ok((c, zeroize::Zeroizing::new(b)))
}

fn cert_read(file: &OsStr, key: Option<&OsStr>, call: &Call, svc: &Services) -> Result<Outcome<J>, Failure> {
    use crate::cert::{self, Kind, Pfx};
    let (_, bytes) = cert_bytes(file, "file", svc)?;
    // The empty password only: the command line never takes one (F7, F18).
    let mut ins = cert::inspect(&bytes, None);
    drop(bytes);
    let name = said_name(file);
    if ins.pfx == Pfx::Locked || ins.pfx == Pfx::WrongPassword {
        let r = J::result(format!("{name}: a PFX file protected by a password; it was not opened."), vec![("format", J::from("PFX")), ("pfx", J::from("locked"))]);
        return Ok(Outcome { result: Some(r), error: Some(Failure::refused("This PFX file is protected by a password, and the command line never takes one.", "needs_window").with_path(Path::new(file))) });
    }
    // A key file to compare with (Match a key… in the window).
    let mut key_notes: Vec<String> = Vec::new();
    if let Some(k) = key {
        let (_, kb) = cert_bytes(k, "--key", svc)?;
        let ki = cert::inspect(&kb, None);
        drop(kb);
        if ki.pfx != Pfx::No {
            return Err(Failure::refused("The --key file is a PFX, which holds its own key, so it was not compared.", if ki.pfx == Pfx::Open { "key_file_pfx" } else { "needs_window" }).with_path(Path::new(k)));
        }
        if ki.keys.is_empty() {
            let f = Failure::refused("The --key file holds no private key VibeVerify reads.", "no_key").with_path(Path::new(k));
            return Err(if ki.keys_not_read.is_empty() { f } else { f.with_detail(clean(&ki.keys_not_read.join("; "), DETAIL_CAP)) });
        }
        for mut kf in ki.keys {
            kf.source = "key_file".into();
            ins.keys.push(kf);
        }
        key_notes.extend(ki.notes.iter().map(|n| clean(&format!("in the --key file, {n}"), DETAIL_CAP)));
    }
    let limit = call.parsed().number("--limit").unwrap_or(ENTRIES_DEFAULT) as usize;
    let chainer = cert::Chainer::new(&ins.entries).ok();
    for e in ins.entries.iter_mut().take(limit).filter(|e| e.kind == Kind::Certificate) {
        // Offline: no address in the certificate is fetched (Look online stays in the window).
        e.chain = Some(match &chainer {
            Some(ch) => ch.chain(&e.der, false),
            None => Err("Windows could not make a store for the file's certificates".into()),
        });
    }
    let now = (svc.now_ms)().div_euclid(1000);
    let first = cert::first_shown(&ins.entries, &ins.keys);
    let mut unread = ins.keys_not_read.clone();
    unread.extend(key_notes.iter().cloned());
    let (tone, _, _) = cert::headline(&ins, &ins.keys, first, now, &unread);
    let entries: Vec<J> = ins.entries.iter().enumerate().map(|(i, e)| entry_json(&ins, i, e, now, svc)).collect();
    let keys: Vec<J> = ins
        .keys
        .iter()
        .map(|k| {
            let belongs = (0..ins.entries.len()).find(|&i| matches!(cert::key_match(&ins.entries, std::slice::from_ref(k), i), cert::KeyMatch::Matches(_)));
            obj! { "kind" => clean(&k.what, TEXT_CAP), "source" => if k.source == "key_file" { "key_file" } else { "in_file" }, "matches" => belongs }
        })
        .collect();
    let format = (!ins.format.is_empty()).then_some(ins.format);
    let summary = cert_summary(&name, &ins, first, now);
    let mut r = J::result(
        summary,
        vec![
            ("format", J::from(format)),
            ("pfx", J::from(if ins.pfx == Pfx::Open { "open" } else { "none" })),
            ("tone", J::from(tone_word(tone))),
            ("first", J::from((!ins.entries.is_empty()).then_some(first))),
        ],
    );
    core::put_list(&mut r, call.parsed(), "entries", entries);
    r.set("keys", J::Arr(keys));
    r.set("keys_not_read", J::Arr(unread.iter().map(|n| J::from(clean(n, DETAIL_CAP))).collect()));
    let mut notes: Vec<J> = ins.notes.iter().filter(|n| !ins.keys_not_read.contains(n)).map(|n| J::from(clean(n, DETAIL_CAP))).collect();
    notes.extend(key_notes.iter().map(|n| J::from(n.as_str())));
    r.set("notes", J::Arr(notes));
    Ok(Outcome::ok(r))
}

fn tone_word(t: crate::verdict::Tone) -> &'static str {
    use crate::verdict::Tone;
    match t {
        Tone::Ok => "ok",
        Tone::Warn => "warn",
        Tone::Danger => "danger",
        Tone::Neutral | Tone::Busy => "neutral",
    }
}

/// A chain's state as a code word: `cert::chain_words` in the same order.
fn chain_state(c: &crate::cert::Chain) -> &'static str {
    use crate::cert::trust::*;
    let e = c.errors;
    let invalid = INVALID_EXTENSION | INVALID_POLICY | INVALID_BASIC_CONSTRAINTS | INVALID_NAME_CONSTRAINTS | CYCLIC | UNSUPPORTED_CRITICAL_EXT | NOT_VALID_FOR_USAGE | NO_ISSUANCE_POLICY;
    let unknown_alg = c.links.iter().any(|l| matches!(l.signature_alg.as_str(), crate::der::ED25519 | crate::der::ED448));
    if e & EXPLICIT_DISTRUST != 0 {
        "distrusted"
    } else if e & REVOKED != 0 {
        "revoked"
    } else if e & NOT_SIGNATURE_VALID != 0 && unknown_alg {
        "unchecked_algorithm"
    } else if e & NOT_SIGNATURE_VALID != 0 {
        "bad_signature"
    } else if e & NOT_TIME_VALID != 0 {
        "not_time_valid"
    } else if e & invalid != 0 {
        "invalid"
    } else if e & PARTIAL_CHAIN != 0 {
        "incomplete"
    } else if e & UNTRUSTED_ROOT != 0 && c.links.len() == 1 {
        "self_signed_untrusted"
    } else if e & UNTRUSTED_ROOT != 0 {
        "untrusted_root"
    } else if e & WEAK_SIGNATURE != 0 {
        "weak_signature"
    } else if e & !(REVOCATION_UNKNOWN | OFFLINE_REVOCATION) != 0 {
        "doubts"
    } else {
        "trusted"
    }
}

fn problems(bits: u32) -> J {
    J::Arr(TRUST_PROBLEMS.iter().filter(|(b, _)| bits & b != 0).map(|(_, w)| J::from(*w)).collect())
}

/// A moment of a certificate (unix seconds, UTC; before 1970 too) as local RFC 3339; null when it
/// cannot be written (beyond year 9999).
fn cert_time(unix: Option<i64>) -> Option<String> {
    let u = unix?;
    core::rfc3339_at(u, core::local_offset_min(u).unwrap_or(0))
}

fn validity(nb: Option<i64>, na: Option<i64>, now: i64) -> J {
    let (nb, na) = (nb.unwrap_or(i64::MIN), na.unwrap_or(i64::MAX));
    let (state, days) = if now < nb {
        ("not_yet_valid", (nb - now) / 86_400)
    } else if now >= na {
        ("expired", (now - na) / 86_400)
    } else if (na - now) / 86_400 < 30 {
        ("expiring", (na - now) / 86_400)
    } else {
        ("valid", na.saturating_sub(now) / 86_400)
    };
    obj! { "state" => state, "days" => days }
}

fn entry_json(ins: &crate::cert::Inspected, i: usize, e: &crate::cert::Entry, now: i64, _svc: &Services) -> J {
    use crate::cert::{Kind, KeyMatch};
    let n = |s: &str| clean(s, NAME_CAP);
    let km = crate::cert::key_match(&ins.entries, &ins.keys, i);
    let (key_match, key_index) = match &km {
        KeyMatch::NoKey => ("no_key", None),
        KeyMatch::Matches(k) => ("matches", Some(*k)),
        KeyMatch::ForAnother(_) => ("for_another", None),
        KeyMatch::NoMatch => ("no_match", None),
        KeyMatch::Unknown(_) => ("cannot_tell", None),
    };
    let mut o = obj! { "index" => i, "kind" => if e.kind == Kind::Certificate { "certificate" } else { "request" } };
    match &e.fields {
        Err(why) => {
            o.set("fields_error", clean(why, DETAIL_CAP));
        }
        Ok(f) => {
            let (sans, sans_total) = match &f.ext.names {
                Some(Ok(v)) => (v.iter().take(SANS_LISTED).map(|(k, v)| obj! { "type" => *k, "value" => n(v) }).collect::<Vec<_>>(), v.len()),
                _ => (Vec::new(), 0),
            };
            let (sig_name, weak) = crate::x509::signature_name(&f.signature_alg);
            let ca = match &f.ext.ca {
                Some(Ok((ca, len))) => (Some(*ca), *len),
                _ => (None, None),
            };
            o.set("subject", n(&f.subject.display()));
            o.set("subject_name", n(&f.subject.short()));
            o.set("issuer", f.issuer.as_ref().map(|x| n(&x.display())));
            o.set("sans", J::Arr(sans));
            o.set("sans_total", sans_total);
            o.set("sans_more", sans_total > SANS_LISTED);
            o.set("not_before", cert_time(f.not_before));
            o.set("not_after", cert_time(f.not_after));
            if e.kind == Kind::Certificate {
                o.set("validity", validity(f.not_before, f.not_after, now));
            }
            o.set("key", clean(&f.key_words(), TEXT_CAP));
            o.set("signature_alg", clean(&sig_name, TEXT_CAP));
            o.set("weak_signature", weak);
            o.set("key_usage", match &f.ext.key_usage {
                Some(Ok(bits)) => J::Arr(crate::x509::key_usage_words(*bits).into_iter().map(J::from).collect()),
                _ => J::Arr(Vec::new()),
            });
            o.set("ext_key_usage", match &f.ext.ext_key_usage {
                Some(Ok(v)) => J::Arr(v.iter().take(SANS_LISTED).map(|x| J::from(clean(&crate::x509::eku_name(x), TEXT_CAP))).collect()),
                _ => J::Arr(Vec::new()),
            });
            o.set("ca", ca.0);
            o.set("path_len", ca.1);
            o.set("serial", f.serial.as_ref().map(|s| crate::hash::hex(s).to_ascii_uppercase()));
        }
    }
    o.set("sha256", e.sha256.as_str());
    o.set("sha1", e.sha1.as_str());
    let chain = match (&e.kind, &e.chain) {
        (Kind::Certificate, Some(Ok(c))) => obj! {
            "state" => chain_state(c),
            "links" => J::Arr(c.links.iter().map(|l| obj! { "name" => n(&l.name), "in_file" => l.in_file, "problems" => problems(l.errors) }).collect()),
            "revocation_checked" => false,
        },
        (Kind::Certificate, Some(Err(why))) => obj! { "state" => "not_built", "links" => J::Arr(Vec::new()), "revocation_checked" => false, "detail" => clean(why, DETAIL_CAP) },
        _ => J::Null,
    };
    o.set("chain", chain);
    o.set("request_signature", match &e.signature_ok {
        Some(Ok(true)) => J::from("ok"),
        Some(Ok(false)) => J::from("bad"),
        Some(Err(_)) => J::from("unknown"),
        None => J::Null,
    });
    o.set("key_match", key_match);
    o.set("key_index", key_index);
    o
}

/// The certificate file in a few words, from what was read (the caller's file name, counts, the
/// first entry's validity and chain as code words, never a name from the file).
fn cert_summary(name: &str, ins: &crate::cert::Inspected, first: usize, now: i64) -> String {
    use crate::cert::Kind;
    let certs = ins.entries.iter().filter(|e| e.kind == Kind::Certificate).count();
    let reqs = ins.entries.len() - certs;
    if ins.entries.is_empty() && ins.keys.is_empty() {
        return if ins.format.is_empty() { format!("{name}: no certificate, request or private key VibeVerify reads is in it.") } else { format!("{name}: a {} file, but nothing in it was read.", ins.format) };
    }
    let plural = |n: usize, one: &str, many: &str| format!("{n} {}", if n == 1 { one } else { many });
    let mut parts = Vec::new();
    if certs > 0 {
        parts.push(plural(certs, "certificate", "certificates"));
    }
    if reqs > 0 {
        parts.push(plural(reqs, "request", "requests"));
    }
    if !ins.keys.is_empty() {
        parts.push(plural(ins.keys.len(), "private key", "private keys"));
    }
    let mut s = format!("{name}: {} ({}).", parts.join(", "), ins.format);
    if let Some(e) = ins.entries.get(first)
        && let Ok(f) = &e.fields
    {
        if e.kind == Kind::Certificate {
            let (nb, na) = (f.not_before.unwrap_or(i64::MIN), f.not_after.unwrap_or(i64::MAX));
            if now < nb {
                s.push_str(" The first is not valid yet.");
            } else if now >= na {
                s.push_str(&format!(" The first expired {} days ago.", (now - na) / 86_400));
            } else {
                s.push_str(&format!(" The first expires in {} days.", (na - now) / 86_400));
            }
            if let Some(Ok(c)) = &e.chain {
                s.push_str(&format!(" Its chain: {}.", chain_state(c).replace('_', " ")));
            }
        }
        match crate::cert::key_match(&ins.entries, &ins.keys, first) {
            crate::cert::KeyMatch::Matches(_) => s.push_str(" The private key matches it."),
            crate::cert::KeyMatch::NoMatch => s.push_str(" The private key matches nothing here."),
            _ => {}
        }
    }
    s
}

// ---------- sums ----------

/// `sums`' answer: typed, written as JSON and read back from a run file.
#[derive(Clone, Debug, PartialEq, serde::Deserialize)]
struct SumsReport {
    file: String,
    folder: String,
    files: u64,
    bytes: u64,
    /// Files left out because they are named like the guard's own temporary file (`~` and 12 hex
    /// digits `.tmp`: what a killed writer can leave behind; VERIFY-N-7).
    temp_skipped: u64,
}

impl SumsReport {
    fn valid(&self) -> bool {
        text_ok(&self.file, PATH_CAP) && text_ok(&self.folder, PATH_CAP)
    }

    fn json(&self) -> J {
        let size = crate::time::size(self.bytes);
        J::result(
            format!("SHA256SUMS written: {} file{} ({size}).", self.files, if self.files == 1 { "" } else { "s" }),
            vec![("file", J::from(self.file.as_str())), ("folder", J::from(self.folder.as_str())), ("files", J::from(self.files)), ("bytes", J::from(self.bytes)), ("temp_skipped", J::from(self.temp_skipped))],
        )
    }
}

/// A failure that lists paths (`items`, at most 50; `detail` says how many there were).
fn with_paths(f: Failure, paths: Vec<String>) -> Failure {
    let n = paths.len();
    let f = f.with_items(paths.into_iter().take(ERROR_ITEMS).map(J::from).collect());
    if n > ERROR_ITEMS { f.with_detail(format!("{n} in all")) } else { f }
}

/// `sums <folder>`: the window's Create SHA256SUMS, by its own steps (the window's are UI code):
/// the folder listed (`sums::list`), every file hashed, the folder looked at again (nothing
/// changed since), and the list put in place by the guard's writer, never replacing anything.
fn sums(folder: &OsStr, svc: &Services, cancel: &AtomicBool, progress: &mut dyn FnMut(Progress)) -> Result<SumsReport, Failure> {
    let given = Path::new(folder);
    let (dir, target) = sums_precheck(folder, svc)?;
    let leave = crate::sums::own_files("SHA256SUMS");
    let listing = match crate::sums::list(dir.as_path(), &leave, cancel) {
        Ok(l) => l,
        Err(_) if cancel.load(Ordering::Relaxed) => return Err(Failure::new("stopped", "The run was stopped before every file was hashed, so no SHA256SUMS was written.")),
        Err(why) if why.starts_with("More than") => return Err(Failure::refused("The folder holds more than 200 000 files, so no SHA256SUMS was written.", "too_many").with_path(given)),
        Err(why) => return Err(Failure::new("io", "The folder could not be listed, so no SHA256SUMS was written.").with_path(given).with_detail(clean(&why, DETAIL_CAP))),
    };
    if !listing.skipped.is_empty() {
        let paths = listing.skipped.iter().map(|(rel, _)| capped_path(rel)).collect();
        return Err(with_paths(Failure::refused("Some items could not be listed (links, unreadable folders, names a list cannot spell), so no SHA256SUMS was written.", "skipped").with_path(given), paths));
    }
    // The guard's own temporary files never go into a list (VERIFY-N-7); every other file must be
    // a plain file on this PC before it is read: a file link or an online-only placeholder in the
    // folder is refused, never followed or downloaded (VERIFY-N-1, N-8).
    let all = listing.files.len();
    let files: Vec<&crate::sums::Listed> = listing.files.iter().filter(|f| !guard_temp(&f.rel)).collect();
    let temp_skipped = (all - files.len()) as u64;
    let barred: Vec<String> = files.iter().filter(|f| guard_read(&f.path, svc).is_some()).map(|f| capped_path(&f.rel)).collect();
    if !barred.is_empty() {
        return Err(with_paths(Failure::refused("Some files are links or not on this PC (online only), so no SHA256SUMS was written.", "skipped").with_path(given), barred));
    }
    let total_bytes: u64 = files.iter().map(|f| f.size).sum();
    let mut at = Progress { files_done: 0, files_total: Some(files.len() as u64), bytes_done: 0, bytes_total: Some(total_bytes) };
    progress(at);
    let mut lines: Vec<(String, String)> = Vec::new();
    let mut hashed: Vec<(String, Stamp)> = Vec::new();
    let mut failed: Vec<String> = Vec::new();
    for f in &files {
        match crate::hash::hash_file(&f.path, &[Algo::Sha256], None, cancel, &mut |_, _| {}) {
            Err(crate::hash::HashError::Cancelled) => return Err(Failure::new("stopped", "The run was stopped before every file was hashed, so no SHA256SUMS was written.")),
            Ok(h) => {
                lines.push((h.get(Algo::Sha256).unwrap_or_default().to_string(), f.rel.clone()));
                hashed.push((f.rel.clone(), (h.bytes, h.modified, h.id)));
            }
            Err(_) => failed.push(capped_path(&f.rel)),
        }
        at.files_done += 1;
        at.bytes_done += f.size;
        progress(at);
    }
    if !failed.is_empty() {
        return Err(with_paths(Failure::new("io", "Some files could not be read, so no SHA256SUMS was written.").with_state("unreadable").with_path(given), failed));
    }
    // What was hashed is a plan, not a fact: the folder is looked at again right before writing.
    match changed_since(dir.as_path(), &hashed) {
        Ok(0) => {}
        Ok(_) => return Err(Failure::new("changed", "Files changed after they were hashed, so no SHA256SUMS was written.").with_state("changed_since").with_path(given)),
        Err(why) => return Err(Failure::new("io", "The folder could not be looked at again, so no SHA256SUMS was written.").with_path(given).with_detail(clean(&why, DETAIL_CAP))),
    }
    let body = crate::sums::render(&lines);
    guard::write_output(&target, body.as_bytes(), false, &protected(svc)).map_err(|e| core::write_failure(&APP, "SHA256SUMS", &target.shown(), e))?;
    Ok(SumsReport { file: shown(&target), folder: shown(&dir), files: lines.len() as u64, bytes: total_bytes, temp_skipped })
}

/// What `sums` judges before any work, also before a background sums starts (VERIFY-N-5): the
/// folder through the path rule and there, not online only, no checksum list at its top (one
/// mechanism: check it instead), and the output rule on its SHA256SUMS (not protected, nothing of
/// that name there: sums never replaces a file). The folder and its SHA256SUMS path.
fn sums_precheck(folder: &OsStr, svc: &Services) -> Result<(Checked, Checked), Failure> {
    let given = Path::new(folder);
    let dir = rule(folder, "folder", svc)?;
    if look(&dir, folder, "folder", svc)? != guard::Probe::Folder {
        return Err(Failure::refused("The folder path is a file, not a folder.", "not_a_folder").with_path(given));
    }
    if let Some(w @ "online_only") = (svc.plain)(&dir) {
        return Err(Failure::refused("The folder is not on this PC (online only), so nothing was read.", w).with_path(given));
    }
    for p in beside_folder(dir.as_path()) {
        if let Some(w) = guard_read(&p, svc) {
            return Err(Failure::refused("A checksum list's name at the folder's top is a link or not on this PC, so no SHA256SUMS was written.", w).with_path(Path::new(&shown_engine(&p))));
        }
    }
    let target = guard::check_path(&dir.as_path().join("SHA256SUMS"), &svc.cwd, svc).map_err(|r| core::path_refusal(&APP, "folder", given, r))?;
    match crate::sums::folder_sums(dir.as_path()) {
        Ok((Some(_), _)) => return Err(Failure::refused("The folder already has a checksum list at its top, so no SHA256SUMS was written.", "has_list").with_path(given)),
        Err(why) => return Err(Failure::refused("A checksum list at the folder's top could not be read, so no SHA256SUMS was written.", "list_unreadable").with_path(given).with_detail(clean(&why, DETAIL_CAP))),
        Ok((None, _)) => {}
    }
    guard::check_output(&target, &["SHA256SUMS"], false, &protected(svc), &*svc.probe).map_err(|r| match r {
        guard::Refusal::Exists => Failure::refused("The folder already holds a file named SHA256SUMS, and sums never replaces one.", "exists").with_path(&target.shown()),
        r => core::file_refusal(&APP, "SHA256SUMS", &["SHA256SUMS"], &target.shown(), r),
    })?;
    Ok((dir, target))
}

/// A name like the guard's own temporary file: `~`, 12 hex digits, `.tmp` (its last part).
fn guard_temp(rel: &str) -> bool {
    let name = rel.rsplit('/').next().unwrap_or(rel);
    let b = name.as_bytes();
    b.len() == 17 && b[0] == b'~' && name[1..13].bytes().all(|c| c.is_ascii_hexdigit()) && name[13..].eq_ignore_ascii_case(".tmp")
}

/// How many of the hashed files (relative path, size, time and file hashed) the folder no
/// longer holds as they were: changed, gone, another file under the name, or new beside them.
/// The window's own rule (`changed_since`, private to the window's code), its few lines copied:
/// each file is opened again by its path; a file whose id Windows cannot give counts as changed.
type Stamp = (u64, Option<std::time::SystemTime>, Option<crate::host::FileId>);

fn changed_since(root: &Path, hashed: &[(String, Stamp)]) -> Result<usize, String> {
    let now = crate::sums::list(root, &crate::sums::own_files("SHA256SUMS"), &AtomicBool::new(false))?;
    if !now.skipped.is_empty() {
        return Err(format!("{} item(s) could not be listed", now.skipped.len()));
    }
    let mut was: std::collections::HashMap<&str, Stamp> = hashed.iter().map(|(r, at)| (r.as_str(), *at)).collect();
    let mut changed = 0;
    for f in now.files.iter().filter(|f| !guard_temp(&f.rel)) {
        let same = match was.remove(f.rel.as_str()) {
            Some(at) => at.2.is_some() && crate::host::file_id_of(&f.path).ok().and_then(|(file, id)| Some((file.metadata().ok()?, id))).is_some_and(|(m, id)| at == (m.len(), m.modified().ok(), id)),
            None => false,
        };
        if !same {
            changed += 1;
        }
    }
    Ok(changed + was.len())
}

// ---------- start, the background run, status, stop, runs ----------

/// The local time now as `YYYYMMDD-HHMMSS` (a run id's start).
fn stamp(svc: &Services) -> String {
    let now = (svc.now_ms)();
    let off = (svc.offset)(now.div_euclid(1000)).unwrap_or(0);
    let local = now.div_euclid(1000) + i64::from(off) * 60;
    let (y, m, d) = core::civil_from_days(local.div_euclid(86_400));
    let s = local.rem_euclid(86_400);
    format!("{y:04}{m:02}{d:02}-{:02}{:02}{:02}", s / 3600, s / 60 % 60, s % 60)
}

/// A background run's file: the run's state, its id and process, its progress and, once done, the
/// command's own answer. Typed, so `status` and `runs` rebuild it from checked fields.
#[derive(Clone, Debug, PartialEq)]
struct RunDoc {
    state: RunState,
    run: RunMeta,
    progress: Progress,
    answer: Option<Answer>,
}

#[derive(Clone, Debug, PartialEq)]
struct RunMeta {
    id: String,
    file: PathBuf,
    pid: Option<u32>,
    pid_started: Option<i64>,
    command: &'static str,
}

#[derive(Clone, Debug, PartialEq)]
enum Answer {
    Check(Box<CheckReport>),
    Sums(SumsReport),
}

impl Answer {
    fn json(&self) -> J {
        match self {
            Answer::Check(r) => r.json(),
            Answer::Sums(r) => r.json(),
        }
    }
}

fn progress_json(p: &Progress) -> J {
    obj! { "files_done" => p.files_done, "files_total" => p.files_total, "bytes_done" => p.bytes_done, "bytes_total" => p.bytes_total }
}

impl RunDoc {
    fn json(&self) -> J {
        let (file, lossy) = core::lossy_os(self.run.file.as_os_str());
        let mut run = obj! { "id" => self.run.id.as_str(), "file" => file, "pid" => self.run.pid, "pid_started" => self.run.pid_started, "command" => self.run.command };
        if lossy {
            run.set("lossy", true);
        }
        J::result(
            self.summary(),
            vec![
                ("state", J::from(self.state.word())),
                ("run", run),
                ("progress", progress_json(&self.progress)),
                ("answer", self.answer.as_ref().map_or(J::Null, Answer::json)),
            ],
        )
    }

    /// From the numbers alone: while going, how far; once done, the answer's own summary.
    fn summary(&self) -> String {
        let p = &self.progress;
        let size = crate::time::size;
        match (&self.answer, self.state) {
            (Some(a), _) => match a.json().get("summary").and_then(J::as_str) {
                Some(s) => s.to_string(),
                None => "The run is done.".into(),
            },
            (None, RunState::Waiting) => format!("The background {} has not begun yet.", self.run.command),
            (None, RunState::Running) => match p.files_total {
                Some(t) => format!("So far {} of {} files ({} of {}).", p.files_done, t, size(p.bytes_done), size(p.bytes_total.unwrap_or(0))),
                None => "The files are being listed.".into(),
            },
            (None, RunState::Stopped) => format!("The run was stopped after {} files.", p.files_done),
            (None, RunState::Failed) => "The run failed.".into(),
            (None, RunState::Done) => "The run is done.".into(),
            // No app state of its own is configured; one in a file is refused before this.
            (None, RunState::Other(_)) => "The run has ended.".into(),
        }
    }
}

/// `start check|sums ...`: the job detached. The background copy's line is `_detached <id>
/// <file>` and the job's own line as the table writes it (`cli_core::command_line`: its paths
/// made absolute, the copy starts elsewhere). The paths are judged here first, so a wrong one is
/// refused before anything starts.
fn start(job: &Job, copy: Vec<OsString>, call: &Call, svc: &Services) -> Result<J, Failure> {
    precheck(job, svc)?;
    let cfg = svc.runs_config();
    let host = RunHost { svc };
    let out = call.file("--out");
    let shown_out = out.map(|o| o.path.shown());
    let command = job.command();
    let first = |id: &str, file: &Path| {
        let doc = RunDoc { state: RunState::Waiting, run: RunMeta { id: id.to_string(), file: shown_out.clone().unwrap_or_else(|| file.to_path_buf()), pid: None, pid_started: None, command }, progress: Progress::default(), answer: None };
        run_document(command, &doc.json(), None).into_bytes()
    };
    let args = |_: &str, _: &Path| copy.clone();
    let place = out.map(|o| (o.path.as_path(), call.overwrite));
    let s = cli_runs::start(&cfg, &host, cli_runs::Detach { place, stamp: stamp(svc), first: &first, args: &args })?;
    let file = shown_out.unwrap_or_else(|| s.file.clone());
    let (file_text, lossy) = core::lossy_os(file.as_os_str());
    let mut run = obj! { "id" => s.id.as_str(), "file" => file_text, "pid" => s.pid, "pid_started" => s.pid_started };
    if lossy {
        run.set("lossy", true);
    }
    let summary = match job {
        Job::Check(a) => format!("A background check of {} path{} has begun.", a.targets.len(), if a.targets.len() == 1 { "" } else { "s" }),
        Job::Sums(_) => "A background sums run has begun: SHA256SUMS is written when every file is hashed.".to_string(),
    };
    Ok(J::result(summary, vec![("run", run)]))
}

/// The job's paths judged before anything starts (and again by the copy): the path rule and a
/// look at each.
fn precheck(job: &Job, svc: &Services) -> Result<(), Failure> {
    match job {
        Job::Check(a) => targets(a, svc).map(|_| ()),
        Job::Sums(f) => sums_precheck(f, svc).map(|_| ()),
    }
}

/// The background copy: `_detached <id> <file> check|sums <its line>`. Its document goes to its
/// run file; stdout is nobody's. Its own checks first (the paths), then it takes over only the
/// file `start` prepared, holding its lock and a slot (`cli_runs::take_over`). The work runs on a
/// worker thread; this thread saves the file every few seconds and turns a stop request into the
/// engine's cancel flag.
fn detached(id: String, file: PathBuf, job: Job, svc: &Services) -> Outcome<J> {
    let cfg = svc.runs_config();
    let host = RunHost { svc };
    let command = job.command();
    if let Err(f) = precheck(&job, svc) {
        let mut r = cli_runs::Refusal::new(f.code, "The background run did not begin.");
        if let Some(s) = f.state {
            r = r.state(s);
        }
        cli_runs::refuse_start(&cfg, &id, &r);
        return Outcome::fail(f);
    }
    let c = cli_runs::Child { id: id.clone(), file: file.clone(), command: command.into(), rest: Vec::new() };
    let taken = match cli_runs::take_over(&cfg, &host, &c, false) {
        Ok(t) => t,
        Err(f) => return Outcome::fail(f),
    };
    let shown = shown_place(&file, svc);
    let meta = RunMeta { id: id.clone(), file: shown, pid: Some(std::process::id()), pid_started: cli_runs::own_start(), command };
    let save = |doc: &RunDoc, error: Option<&Failure>| {
        let result = doc.json();
        let text = run_document(command, &result, error);
        // What a panic marks failed from now on (the whole result, as saved).
        *LIVE_RUN.lock().unwrap_or_else(|e| e.into_inner()) = Some((result, command));
        let _ = cli_runs::save(&file, text.as_bytes());
    };
    let mut doc = RunDoc { state: RunState::Running, run: meta, progress: Progress::default(), answer: None };
    // Before its first save, the result a panic would mark: a whole one, with nothing done yet.
    *LIVE_RUN.lock().unwrap_or_else(|e| e.into_inner()) = Some((doc.json(), command));
    #[cfg(feature = "dev-hooks")]
    if dev("detached") {
        panic!("a panic on purpose (VIBEVERIFY_DEV_PANIC)");
    }
    save(&doc, None);
    let cancel = AtomicBool::new(false);
    let shared: Mutex<Progress> = Mutex::new(Progress::default());
    let result: Result<Answer, Failure> = std::thread::scope(|s| {
        let worker = s.spawn(|| {
            let mut tell = |p: Progress| *shared.lock().unwrap_or_else(|e| e.into_inner()) = p;
            match &job {
                Job::Check(a) => check(a, svc, &cancel, &mut tell).map(|r| Answer::Check(Box::new(r))),
                Job::Sums(f) => sums(f, svc, &cancel, &mut tell).map(Answer::Sums),
            }
        });
        let mut saved = (svc.now_ms)();
        while !worker.is_finished() {
            if !cancel.load(Ordering::Relaxed) && cli_runs::pending(&cfg, &id, "stop") {
                cancel.store(true, Ordering::Relaxed);
            }
            let now = (svc.now_ms)();
            if now >= saved + SAVE_MS as i64 {
                doc.progress = *shared.lock().unwrap_or_else(|e| e.into_inner());
                save(&doc, None);
                saved = now;
            }
            (svc.pause)(POLL_MS);
        }
        worker.join().unwrap_or_else(|_| Err(Failure::new("internal", INTERNAL)))
    });
    doc.progress = *shared.lock().unwrap_or_else(|e| e.into_inner());
    let (state, error) = match &result {
        Ok(a) => {
            doc.answer = Some(a.clone());
            // Stopped only when the stop left something unchecked; one that came after the last
            // file stopped nothing (the window's rule, sweep 2 C33).
            let cut = matches!(a, Answer::Check(r) if r.targets.iter().any(|t| t.verdict().reason == "stopped" || matches!(t, TargetR::List(l) if l.stopped)));
            (if cut { RunState::Stopped } else { RunState::Done }, None)
        }
        Err(f) if f.code == "stopped" => (RunState::Stopped, None),
        // Held at the source to what `rebuilt_error` takes back: Windows' or the engine's words
        // cleaned and cut (paths and items are a path's already, at most 50).
        Err(f) => (RunState::Failed, Some(Failure { detail: f.detail.as_deref().map(|d| clean(d, DETAIL_CAP)), ..f.clone() })),
    };
    doc.state = state;
    save(&doc, error.as_ref());
    cli_runs::finish(&cfg, &id, state);
    let outcome = Outcome { result: Some(doc.json()), error };
    drop(taken);
    outcome
}

// ---------- rebuilding a run file (status, runs) ----------

type V = serde_json::Value;

/// A run file's document, rebuilt from its typed fields (every one checked); None when it is not
/// a VibeVerify run's document.
fn run_doc_of(doc: &V, cfg: &cli_runs::Config) -> Option<RunDoc> {
    if doc.get("app")?.as_str()? != APP_NAME {
        return None;
    }
    let command = one_of(&["check", "sums"], doc.get("command")?.as_str()?)?;
    let r = doc.get("result")?;
    let state = cfg.state(r.get("state")?.as_str()?)?;
    let m = r.get("run")?;
    if m.get("command")?.as_str()? != command {
        return None;
    }
    let file = m.get("file")?.as_str()?;
    if !text_ok(file, PATH_CAP) {
        return None;
    }
    let run = RunMeta {
        id: m.get("id")?.as_str().filter(|s| cli_runs::is_id(s))?.to_string(),
        file: PathBuf::from(file),
        pid: match m.get("pid")? {
            V::Null => None,
            x => Some(u32::try_from(x.as_u64()?).ok()?),
        },
        pid_started: match m.get("pid_started")? {
            V::Null => None,
            x => Some(x.as_i64()?),
        },
        command,
    };
    let p = r.get("progress")?;
    let opt = |k: &str| -> Option<Option<u64>> {
        match p.get(k)? {
            V::Null => Some(None),
            x => x.as_u64().map(Some),
        }
    };
    let progress = Progress { files_done: p.get("files_done")?.as_u64()?, files_total: opt("files_total")?, bytes_done: p.get("bytes_done")?.as_u64()?, bytes_total: opt("bytes_total")? };
    let answer = match r.get("answer")? {
        V::Null => None,
        a if command == "check" => {
            let mut c: CheckReport = serde_json::from_value(a.clone()).ok()?;
            if !c.valid() {
                return None;
            }
            // The names a summary says are the caller's: a run file read back has none.
            c.names = Vec::new();
            Some(Answer::Check(Box::new(c)))
        }
        a => {
            let s: SumsReport = serde_json::from_value(a.clone()).ok()?;
            if !s.valid() {
                return None;
            }
            Some(Answer::Sums(s))
        }
    };
    Some(RunDoc { state, run, progress, answer })
}

/// A run file's own error, rebuilt: its code one of the contract's, its message replaced by ours,
/// its state a word VibeVerify declares; None (outer) when it has one that is not.
fn rebuilt_error(doc: &V) -> Option<Option<J>> {
    let Some(e) = doc.get("error") else { return Some(None) };
    let code = ["partial", "io", "internal", "refused", "busy", "not_found", "changed", "stopped"].into_iter().find(|c| e.get("code").and_then(V::as_str) == Some(*c))?;
    let state = match e.get("state") {
        None => None,
        Some(s) => Some(word(s.as_str()?)?),
    };
    let message = match code {
        "internal" => "The run failed.",
        _ => "The run did not finish as asked.",
    };
    let mut j = obj! { "code" => code, "message" => message };
    if let Some(s) = state {
        j.set("state", s);
    }
    // What the error was about (a failed sums names the files it could not read), each field held
    // to what the writer writes (VERIFY-N-4): a path, Windows' or the engine's words, at most 50
    // paths.
    if let Some(p) = e.get("path") {
        j.set("path", p.as_str().filter(|p| text_ok(p, PATH_CAP))?);
    }
    if let Some(d) = e.get("detail") {
        j.set("detail", d.as_str().filter(|d| text_ok(d, DETAIL_CAP))?);
    }
    if let Some(items) = e.get("items") {
        let items = items.as_array().filter(|a| a.len() <= ERROR_ITEMS)?.iter().map(|i| i.as_str().filter(|i| text_ok(i, PATH_CAP)).map(J::from)).collect::<Option<Vec<J>>>()?;
        j.set("items", J::Arr(items));
    }
    Some(Some(j))
}

fn not_run_file(p: &Path) -> Failure {
    Failure::refused("That is not a VibeVerify run file.", "not_run_file").with_path(p)
}

/// A run whose copy is gone (killed, or ended by a crash the panic hook could not mark), settled
/// (F22, `cli_runs::settle`: only once no copy holds the run's lock): its file rewritten from its
/// own typed fields with state failed and error io `ended_unfinished`. None when it could not be.
fn settle_dead(cfg: &cli_runs::Config, host: &RunHost, id: &str) -> Option<cli_runs::Settle> {
    let rewrite = |rf: &cli_runs::RunFile| -> cli_runs::Settled {
        let mut d = run_doc_of(&rf.doc, cfg).filter(|d| d.run.id == id)?;
        d.state = RunState::Failed;
        let f = Failure::new("io", "The run's process ended before it finished.").with_state("ended_unfinished");
        Some((RunState::Failed, run_document(d.run.command, &d.json(), Some(&f)).into_bytes()))
    };
    cli_runs::settle(cfg, host, id, &rewrite).ok()
}

fn status(arg: &OsStr, svc: &Services) -> Result<J, Failure> {
    let cfg = svc.runs_config();
    let host = RunHost { svc };
    let mut st = cli_runs::status(&cfg, &host, arg)?;
    // A going run whose copy is gone, by its id: settled first (failed), and said so.
    let mut settled = false;
    if st.stale()
        && st.run.pid.is_some()
        && let cli_runs::Source::Id(id) = &st.source
        && matches!(settle_dead(&cfg, &host, id), Some(cli_runs::Settle::Rewritten(_)))
    {
        settled = true;
        st = cli_runs::status(&cfg, &host, arg)?;
    }
    let file = if st.source == cli_runs::Source::File { st.file.clone() } else { shown_place(&st.file, svc) };
    let mut doc = run_doc_of(&st.run.doc, &cfg).ok_or_else(|| not_run_file(&file))?;
    doc.run.file = file.clone();
    let error = rebuilt_error(&st.run.doc).ok_or_else(|| not_run_file(&file))?;
    let mut result = doc.json();
    if let Some(e) = error {
        result.set("error", e);
    }
    if st.stale() {
        result.set("stale", true);
    }
    if st.run.going {
        result.set("quiet_ms", st.run.quiet_ms());
    }
    if st.source == cli_runs::Source::File {
        result.set("source", "file");
    }
    if settled {
        result.set("settled", true);
    }
    Ok(result)
}

fn stop(id: &str, svc: &Services) -> Outcome<J> {
    let (cfg, host) = (svc.runs_config(), RunHost { svc });
    match cli_runs::stop(&cfg, &host, id) {
        // Its copy is gone without finishing: settled (failed), and that is the state it ended in.
        Err(f) if f.state == Some("gone") => match settle_dead(&cfg, &host, id) {
            Some(cli_runs::Settle::Rewritten(s) | cli_runs::Settle::Ended(s)) => Outcome::ok(J::result(stop_said(Some(s.word())), vec![("id", J::from(id)), ("state", J::from(s.word())), ("settled", J::from(true))])),
            _ => Outcome::fail(f),
        },
        Err(f) => Outcome::fail(f),
        Ok(cli_runs::Asked::Answer(state)) => {
            let state = svc.runs_config().state(&state).map(RunState::word);
            Outcome::ok(J::result(stop_said(state), vec![("id", J::from(id)), ("state", J::from(state))]))
        }
        Ok(cli_runs::Asked::Ended(s)) => Outcome::ok(J::result(stop_said(Some(s.word())), vec![("id", J::from(id)), ("state", J::from(s.word()))])),
        Ok(cli_runs::Asked::NoAnswer { state, quiet_ms }) => Outcome {
            result: Some(J::result("The run was asked to stop and has not finished yet.", vec![("id", J::from(id)), ("state", J::from(state.map(RunState::word))), ("quiet_ms", J::from(quiet_ms))])),
            error: Some(Failure::new("busy", "The run was asked to stop and has not finished within 10 seconds.").with_state("not_finished")),
        },
    }
}

/// `stop`'s summary: the state the run ended in, in words.
fn stop_said(state: Option<&str>) -> String {
    match state {
        Some(w) => format!("The run has ended: {w}."),
        None => "The run has ended.".to_string(),
    }
}

fn runs(limit: usize, svc: &Services) -> J {
    let cfg = svc.runs_config();
    let mut going = 0;
    let host = RunHost { svc };
    let listing = cli_runs::list(&cfg, &host, limit, |id, file, run, held| {
        // A going run whose copy is gone is settled as it is listed (`settle_dead`: failed).
        let rewritten = run.stale(held) && run.pid.is_some() && matches!(settle_dead(&cfg, &host, id), Some(cli_runs::Settle::Rewritten(_)));
        let run = if rewritten { cli_runs::read_run(&cfg, &host, file).ok()? } else { run };
        let stale = run.stale(cli_runs::held(&cfg, id));
        let d = run_doc_of(&run.doc, &cfg).filter(|d| d.run.id == id)?;
        going += usize::from(run.going && !stale);
        Some(obj! { "id" => id, "file" => core::lossy_os(shown_place(file, svc).as_os_str()).0, "state" => d.state.word(), "stale" => stale, "command" => d.run.command, "summary" => d.summary() })
    });
    let summary = match (listing.total, listing.rows.len()) {
        (0, _) => "There are no runs.".to_string(),
        (t, n) => format!("{t} run{}; the newest {n} listed, {going} of them going on.", if t == 1 { "" } else { "s" }),
    };
    J::result(summary, vec![("runs", J::Arr(listing.rows)), ("runs_total", J::from(listing.total)), ("more", J::from(listing.more)), ("skipped", J::from(listing.skipped))])
}
