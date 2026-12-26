//! The command line companion, for scripts and AI agents: `VibeVerify-cli.exe <command>
//! [arguments]` (contract 2, the same in every VibeWare app), a console program beside the
//! window's exe (src/bin/vibeverify-cli.rs hands over here). This file is `companion.rs`, not
//! `cli.rs`: the window's exe already has its own `cli.rs` (`VibeVerify.exe <file> [hash]` and the
//! old text `--check`). Exactly one JSON document on stdout and an exit code; no
//! window, dialog, elevation or release-list check, no prefs write but the trusted keys (`keys add`
//! / `remove`), and no network traffic of its own (`cert --online` lets Windows fetch issuers, as
//! the window's Look online does).
//!
//! It judges as the window does, with the window's engine: `check` is the window's one-file
//! checks and its checksum-list run (`cli::file_facts_by`, `cli::list_facts`: the facts `--check`
//! prints from, so the two never judge one file differently; the companion reaches every file
//! through the guard, `Guarded`), `cert` its certificate view
//! (`cert::inspect` with the password from standard input or none, chains built offline unless
//! `--online`), `sums` its "Create SHA256SUMS"
//! (the folder listed and each file hashed as `sums::list` and `hash::hash_file` do, through the
//! guard; `sums::render`), `keys` the keys it trusts. A verdict is a
//! result, not an error: `ok` true, exit 0, `verdict.code` keeping `--check`'s numbers.
//!
//! Trust: VibeWare's built-in key and the keys the person trusts, read from prefs.json through the
//! guard with a cap (never the window's loader, which can keep a garbled file aside); `keys add` /
//! `keys remove` change that list as the window's Keys… does (the
//! key only from `--key` or standard input, its id said), written the window's way through the
//! guard's own-folder writer. A key file beside a download is never used. A PFX password comes
//! from standard input only (`--password-stdin`); Look online is `cert --online`.
//!
//! Paths (strict for this app): every path argument, and every path a checksum list names,
//! becomes a `cli_guard::Checked` before anything opens it, and no `\\server\share` path is taken
//! at all (VibeVerify remembers no places and a planted share gains its user nothing): network
//! files are read through a mapped drive letter only (`mapped`). Every file the engine reads is then judged
//! and read through the guard's walk, never by its name ("the engine's reads, through the guard"
//! below: a link, a placeholder, an odd name or an error is never taken as fine; an online-only
//! file only with `--download-online`). The files it writes: SHA256SUMS (`sums`), put in place by
//! the guard's writer (replacing only with `--replace`, only the very file seen), and prefs.json
//! (`keys add` / `remove`).
//!
//! The family's shared plumbing does the rest (`cli_core`: the command table below is what the
//! parser takes and what `help` says, the envelope, `--out` checked before any work, the panic
//! document; `cli_guard`: the path rule and the writers; `cli_runs`: `start check|sums`, `status`,
//! `stop`, `runs`). An error's `message` is always one of the fixed sentences here or in the
//! shared files: what the caller typed and what came from outside goes beside it, in `path`,
//! `value`, `detail`, `state`, `items` and `lossy`.

// Core's `Failure` is the error of every step here (some 180 bytes), handed straight up to core.
#![allow(clippy::result_large_err)]

use crate::cli_core::{self as core, Arg, Call, Cmd, Def, Failure, J, Kind, Opt, Outcome, PROFILE_OFF_PC, Type, Usage};
use crate::cli_guard::{self as guard, Checked, Places, Protected};
use crate::cli_runs::{self, RunState};
use crate::expected::{self, Expected, Pasted};
use crate::hash::{Algo, HashError};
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
/// `check --max` by default: under the two minutes a caller's command often gets.
const MAX_DEFAULT: std::time::Duration = std::time::Duration::from_secs(110);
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
const ITEM_STATES: &[&str] = &["mismatch", "unreadable", "changed", "missing", "refused", "not_listed", "not_checked"];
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

/// `--download-online` (check, sums): the window reads such files, and so Windows downloads them.
const DOWNLOAD_ONLINE: &str = "Also read files that are online only (a OneDrive or other cloud file not on this PC yet), as the window reads them: reading one makes Windows' sync client download it, which is network traffic of the sync client's, and the file then stays on this PC. Without it such a file is never opened (online_only). Online-only FOLDERS are still not gone into.";

const CHECK_RESULT: &str = "summary (the worst verdict and, for one path, its file or folder name as given, cut to 40 characters), verdict { code, word, reason } (the worst of the targets': 1 failed, then 2 nothing, then 3 intact, then 0 verified), proof (one target: its proof; several: null), keys_unreadable (true: prefs.json could not be read, so keys the person added are not known and a signature may read unknown_key wrongly), withheld, targets [ one per path, in order, each with kind: file { path, size, modified, hashes { sha256, sha512, sha1, md5 } (the ones computed; null when the file could not be read), hash_problem { state, detail } (null when it was read), expected { algo, value, from (argument: --expect; file: the checksum file beside it), file (that checksum file's path), matches, weak } (null: nothing to compare with), expected_unread { file, detail } (a checksum file beside it that could not be read), list_signature { state, signer, vibeware, key_id, detail } (the minisign signature of that checksum file; null: none beside it, or no checksum file), minisign { state, signer, vibeware, key_id, product, version, signed_for, names_file, detail } (the file's own <file>.minisig or <file>.sig), windows { state, signer, catalog, note, detail, revocation_checked (always false) }, from { zone, zone_name, host_url, referrer_url } (the download mark; null: none), from_unreadable (Windows' words when a mark may be there and could not be read), marks_kept (false: its drive keeps no download marks, so none says nothing), verdict { code, word, reason }, proof } | list { list, folder, counts { matched, mismatch, missing, not_listed, unreadable, refused, bad_lines, not_checked }, bad_lines [ { line, detail } ] (the first 50 lines of the list that could not be read), bad_lines_total, items [ { path, state, detail } ] (every listed or unlisted file that is not a match, relative to the folder, within --limit), items_total, signature { state, signer, vibeware, key_id, detail } (the list's own <list>.minisig; null: none), stopped, verdict { code, word, reason }, proof } | folder { folder, verdict { code, word, reason }, detail } (a folder with no checksum list at its top: nothing to check against) ], items_total, more, cancelled (true: the check stopped at its time limit, --max: ok false, error partial, what was not looked at by then is stopped or not_checked), rows_capped (true: more than 200 000 list rows were asked for in one check; the rest are not_checked, ok false, error partial). A file named on several lines of a list is read once per algorithm.";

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
        Opt::value("--max", Type::Duration { min_ms: 1000, max_ms: 24 * 3_600_000 }, Def::Text("110s"), "The check's time limit, a background check's too. A check still going then stops and answers with what it found: ok false, error.code partial, the result kept with cancelled true (exit 1); files and list rows not looked at by then are said (verdict stopped, rows not_checked), never verified. The default stays under the two minutes a caller's command often gets."),
        Opt::flag("--download-online", DOWNLOAD_ONLINE),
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
        "Every file is read through VibeVerify's path guard, never by its name: its folder is walked from the drive down with each step opened as itself (a junction onto a folder of this PC's own disks, such as a Downloads folder moved to another drive, is judged by where it leads and passed), the file is looked at as itself there, and read through the folder in parts, closed between them. A target, a listed file, a checksum or signature file beside a target, a certificate or --key file that is a symbolic link, a junction at a file's place or one that leads elsewhere, a device, a name that is not one plain name, an online-only cloud placeholder (reading it would download it: online_only, never hashed, unless --download-online asks for it: then it is opened by its walked path through the path guard's checked open, never through a link, and read as the window reads it), a folder, or anything Windows cannot answer for (any error but not found) is never opened: a target or a file beside one stops the check (state link, link_elsewhere, device, network, odd_name, too_deep, online_only, is_folder, unknown_folder; or error io, busy or changed), a listed file is a refused row with that word as detail (a list with such a row fails, verdict 1). Folders a list names that are online only, a link or cannot be read are not gone into; the files it names there are refused rows (online_only, link, io). The download mark is read through the file's own handle and a program file's code signature through the handle opened through its folder. What remains: Windows reads the code signature of any other kind by name, on the path the walk found, so a folder on the way swapped for a link between the walk and that check would be followed; the file's identity is compared after, a change voids the answer, and the name is held for the check. A file on a mapped network drive is read from that drive (see the notes).",
        "Windows' code signature is checked with its cache only for revocation lists and missing certificates (WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT); when revocation could not be checked from the cache, windows.note says revocation_not_checked, and revocation_checked is always false. Which file Windows reads depends on its kind: a program file (exe, dll and other portable executables) is read through the handle VibeVerify holds, so it stays free to delete, rename or move while Windows checks it (one deleted, renamed, replaced or written to meanwhile gets no answer: windows.note changed); every other kind (an MSI or MSIX installer, a script, a catalog) is held by its name for the check, since Windows reads some of them by name: it cannot be renamed, moved or deleted until the check ends, and one another program holds with delete access is in use (windows.note in_use). A background check's stop waits for that check of the file under way to end.",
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
        Opt::flag("--password-stdin", "Open a PFX protected by a password: the password is read from standard input (one line, at most 1024 characters), as the window's password field takes it. It is never an argument, never shown, never kept, and wiped from memory once used."),
        Opt::flag("--online", "Build each listed certificate's chain as the window's Look online does: Windows may fetch missing issuer certificates from the addresses the certificate itself names (its Authority Information Access), and may update its root list (ctldl.windowsupdate.com), with 15 seconds per address. Those hosts are chosen by whoever made the certificate file. Revocation is still not asked. Without it, chains are built offline."),
    ],
    examples: &["cert C:\\certs\\fullchain.pem --key C:\\certs\\privkey.pem", "cert D:\\Downloads\\server.crt", "cert C:\\certs\\bundle.p7b --limit 100", "cert C:\\certs\\site.pfx --password-stdin", "cert D:\\Downloads\\server.crt --online"],
    result: "summary (the file name as given, cut to 40 characters, what is in it and the first certificate's validity and chain in words), format (PEM, DER certificate, PKCS #7 bundle, PFX, PKCS #10 request, DER private key; null: nothing VibeVerify reads), pfx, tone (the window's headline colour for the entry it shows first), first (that entry's index), entries [ { index, kind (certificate or request), subject, subject_name, issuer, sans [ { type, value } ], sans_total, sans_more, not_before, not_after, validity { state, days }, key, signature_alg, weak_signature, key_usage [], ext_key_usage [], ca, path_len, serial, sha256, sha1, chain { state, links [ { name, in_file, problems [] } ], online (built with --online), revocation_checked (always false) } (certificates; null for a request), request_signature (requests: ok, bad or unknown), key_match, key_index, fields_error } ], entries_total, more, keys [ { kind, source, matches (the entry index it belongs to, or null) } ], keys_not_read [ the window's notes on keys that are there but were not read ], notes [ the window's notes on what else was not read ]. A PFX that needs a password and got none is refused (needs_password), one whose password did not open it too (wrong_password; a PFX without an integrity check cannot tell a wrong password from damage); one that is not a certificate file at all is a result with format null.",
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
        "A PFX is opened with the empty password first (as the window tries first); with --password-stdin, with the password read from standard input instead. A private key's secret is never read out, whatever the password opens.",
        "Chains are built offline unless --online: no address in a certificate is fetched, Windows' root list is not updated and revocation is not asked.",
        "Names, addresses and other text in a certificate are the file's own content, given as it holds them (control and direction-changing characters dropped, at most 512 characters each).",
    ],
    ..Cmd::EMPTY
};

const SUMS: Cmd = Cmd {
    name: "sums",
    purpose: "Create SHA256SUMS for a folder, as the window's Create SHA256SUMS: one line per file (GNU sha256sum format, / between folders, sorted). Without --replace it adds one new file and replaces none: a folder that already has a checksum list at its top is refused (check it instead); with --replace an existing SHA256SUMS is replaced, as the window replaces it once the person agrees.",
    args: &[Arg { name: "folder", ty: Type::Path, required: true, many: false, meaning: "The folder (every file under it, every level)." }],
    options: &[
        Opt::flag("--replace", "Replace the SHA256SUMS already at the folder's top with the hashes of the files there now (the window's Replace). It is replaced only while it is still the very file seen when sums began (the same file by identity); one changed or swapped meanwhile is left alone (changed, state changed_since). Its .minisig, if any, is left as it is (it no longer matches). Another kind of checksum list at the top (SHA512SUMS, checksums.txt, ...) is still refused (has_list)."),
        Opt::flag("--download-online", DOWNLOAD_ONLINE),
    ],
    examples: &["sums D:\\Archive\\2025", "sums D:\\Photos\\Trip --out D:\\Temp\\sums.json", "sums D:\\Archive\\2025 --replace"],
    result: "summary, file (the SHA256SUMS written), folder, files, bytes, temp_skipped (files left out because they are named like a temporary file a killed sums can leave: ~ and 12 hex digits .tmp), replaced (true: an existing SHA256SUMS was replaced, --replace). Nothing is written when any file could not be listed or read (state skipped or unreadable, the paths in error.items; a file link, or an online-only file without --download-online, is skipped), a file changed while it was hashed (changed, state changed_while_reading) or after it was hashed (changed, state changed_since), the folder holds a checksum list (has_list, list_unreadable; SHA256SUMS itself only without --replace) or more than 200 000 files (too_many), or something took the name meanwhile (appeared). A folder inside VibeVerify's own folders kept on a server (a drive letter mapped to their share) is refused by its text (own_folder) before anything opens it.",
    notes: &["SHA256SUMS goes in place only at the end, under a temporary name first (~ and 12 hex digits .tmp in that folder) and then moved without replacing anything (with --replace: replacing only the SHA256SUMS seen at the start); a run killed in that moment can leave that temporary file behind (a later sums leaves such files out of its list, temp_skipped). Links and junctions are not gone into or read, and a folder with one is refused (skipped), as are online-only cloud folders (and online-only files, unless --download-online). A background sums is judged as a foreground one before it starts (a list already there: has_list; SHA256SUMS there without --replace: exists)."],
    startable: true,
    ends: true,
    ..Cmd::EMPTY
};

const KEYS: Cmd = Cmd {
    name: "keys",
    purpose: "The minisign keys VibeVerify trusts: its built-in VibeWare key and the publishers' keys the person added; keys add and keys remove change that list as the window's Keys… does.",
    args: &[
        Arg { name: "what", ty: Type::Words(&["add", "remove"]), required: false, many: false, meaning: "Left out: list the keys. add: trust a publisher's key (its name, and the key from --key or --stdin). remove: stop trusting one (its key id, as keys lists it)." },
        Arg { name: "name or key id", ty: Type::Text("name or key id"), required: false, many: false, meaning: "add: the publisher's name for the key (at most 60 characters; not VibeWare, which is the built-in key's). remove: the key id (16 hex digits)." },
    ],
    options: &[
        core::limit(1, KEYS_MAX, KEYS_DEFAULT, "How many keys are listed."),
        Opt::value("--key", Type::Text("minisign public key"), Def::None, "add: the publisher's minisign public key, the line that starts with RW (a public key: nothing secret)."),
        Opt::flag("--stdin", "add: read the key from standard input instead: the RW line, or a whole minisign.pub (its untrusted comment line and the key line), at most 4 KB."),
    ],
    examples: &["keys", "keys add \"Example Publisher\" --key RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3", "keys remove E7620F1842B4E81F"],
    result: "keys: summary, keys [ { name, key_id, builtin, usable (false: a saved key that does not read as one; it is not used) } ], keys_total, more, keys_unreadable (true: prefs.json is there but could not be read or is garbled, or VibeVerify's own folders are not on this PC, or a portable copy's VibeVerify-data, or config or local in it, is a link, so the person's keys are not known: only the built-in key is listed). keys add and keys remove: summary (naming the key and its id), key { name, key_id } (the key now trusted, or no longer trusted), keys_total (the keys trusted now, the built-in one included). Refused: the built-in key (builtin), a key already trusted (already_trusted, the key id in detail), text that is not a minisign public key (bad_key, the window's words in detail), no key given (usage), a key id not in the list (not_found), prefs.json there but unreadable or garbled (prefs_unreadable: it is never written over), VibeVerify's own folders not on this PC (profile_off_pc), or a window or another command saving the settings at that moment (busy: nothing changed).",
    notes: &[
        "keys add changes the trust every later verified rests on, as the window's Keys… does: the key comes only from --key or standard input, never from a file beside a download or inside a list, and the answer names its id so the caller can see exactly what became trusted. A key taken from the same page as a download proves only that the page's publisher signed it.",
        "The list is saved in the window's prefs.json the window's way: read afresh, the one change made, written whole or not at all. A window that is open shows the change when it is opened again.",
    ],
    ..Cmd::EMPTY
};

const START: Cmd = Cmd {
    examples: &["start check D:\\Archive\\2025 --limit 200"],
    result: "summary; run { id, file, pid, pid_started (the process's start, ms since 1970: with pid it names the process) }. start answers only once the background copy holds its place, so ok means the run has begun.",
    notes: &[
        "A background copy of VibeVerify-cli.exe does the work (no window, not tied to the caller). Its file holds state (waiting | running | done | stopped | failed), run, progress { files_done, files_total, bytes_done, bytes_total } and, once done, answer: the command's own result as it answers in the foreground. It is rewritten whole at least every 5 seconds; while the run goes it holds counts only. Run files live in the app's runs folder (or at start's --out) and go after 30 days. While a run is going its file is replaced whole now and then: a reader that finds it missing for an instant should try once more. A link at VibeVerify's own runs folder refuses background runs (error.state link).",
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
    result: "summary; runs [ { id, file, state, stale, command, summary } ]; runs_total; cut (true when the runs folder held more entries than one listing reads: runs_total is then only the runs among those read, at least that many); more; skipped (files that are not VibeVerify run files).",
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
    "needs_password", "wrong_password", "builtin", "already_trusted", "bad_key", "prefs_unreadable", "online_only", "is_folder", "not_a_folder", "no_key", "key_file_pfx", "has_list", "list_unreadable", "skipped", "unreadable", "changed_since", "changed_while_reading", "too_many",
    // The guard's walk: a folder on another machine, a name that is not one plain
    // name, too many junctions on the way (an online-only folder is `online_only`; a runs folder
    // that is a cloud placeholder is the run module's `placeholder`).
    "network", "odd_name", "too_deep", "placeholder",
    "not_finished", "not_run_file", "ended_unfinished", "waiting", "running", "done", "stopped", "failed", "gone", "cap", "live_run", "relative_place", "bad_body", "bad_name", "bad_config", "bad_settle", "ended_at_start", "lock_broken", "slot_broken", "moved",
    "needs_admin", "not_begun", "not_ended", "not_ours", "not_prepared", "other_build", "pending", "place_refused", "place_unpinned", "record_broken",
    // VibeVerify's own folders are not on this PC (a profile kept on a server)
    PROFILE_OFF_PC,
];

/// VibeVerify's command line as `cli_core` takes it.
pub static APP: core::App = core::App {
    name: APP_NAME,
    title: "VibeVerify",
    exe: "VibeVerify-cli.exe",
    version: crate::VERSION,
    purpose: "Is this download the file you meant to get? Hashes, checksum lists, minisign signatures and Windows' code signature, checked offline, and certificate files read in plain facts. It does not judge whether a file is safe to run, scans for no malware, looks nothing up online unless asked (cert --online), and trusts a publisher's key only when told to (keys add).",
    internal: INTERNAL,
    // No \\server\share path at all (only drive letters, mapped network drives included): core's
    // help says so plainly, and `Places for Services` knows no server (`core::check_no_shares`).
    servers: "",
    commands: &[CHECK, CERT, SUMS, KEYS, START, STATUS, STOP, RUNS, core::HELP, core::VERSION, DETACHED],
    states: STATES,
    // Files are read as input: prefs.json, a run file named by its path, certificate and key files.
    reads_files: true,
    notes: &[
        "It never opens a window, a dialog or Explorer, never asks for administrator rights, never changes the window's settings (its trusted keys only through keys add and keys remove), never checks for updates, and writes nothing but SHA256SUMS when sums is asked (and its own run files). File names, signer names, certificate fields and the lines of a checksum list are such text.",
        "It sends nothing over the network itself: no checksum, key or reputation is looked up online. Windows' own checks: cert builds chains fully offline unless --online (no URL fetched, Windows' root list not updated, revocation not asked: CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL, CERT_CHAIN_DISABLE_AIA, CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE; with --online Windows may fetch from the addresses the certificate names, as the window's Look online); check's code-signature check (WinVerifyTrust) takes revocation lists and missing certificates from Windows' cache only (WTD_CACHE_ONLY_URL_RETRIEVAL). Windows' own automatic root-certificate update is not switched off by any flag VibeVerify sets for that check, so Windows may contact ctldl.windowsupdate.com during it. Nothing online-only (a cloud file not on this PC) is read unless --download-online asks for it: reading it makes the sync client download it.",
        "No \\\\server\\share path is taken, not even on a server with a drive letter mapped to it: network files are read through a mapped drive letter (Z:\\...) only. The path guard walks this PC's own disks; a file on a mapped network drive is read from that drive instead: its path through the path rule, then the file itself opened without following a link at its last step (links on the server are the server's business), its folder listed by name, and its code signature checked as the window checks it; looking at it contacts that drive's server. Nothing else off this PC is read: a junction or subst on this PC that leads to a share is refused (state network).",
        "Sizes are bytes, times local RFC 3339 with the offset; unknown is null. Hashes are lowercase hex.",
        "Run from an elevated shell it reads the same and judges the same (nothing it does needs administrator rights), and refuses to write into Windows, Program Files or a Startup folder.",
        "VibeVerify's own folders are named without Windows checking them, and a profile kept on a server is not opened: then check and keys run with the built-in key only (keys_unreadable true: the keys the person added are not known, so a signature by one reads unknown_key), keys add, keys remove and the background runs are refused (error.state profile_off_pc), cert and sums run as always, and an output inside those folders is refused (own_folder) by its text alone.",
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

/// A word that refuses a checked path before the guard looks at it (`judge`): the system's says
/// none (the guard judges everything); the tests' stands in for a file symbolic link, which this
/// account cannot make.
pub type Plain = Box<dyn Fn(&Checked) -> Option<&'static str> + Send + Sync>;

/// The guard's walk, as a service (`Services::walk`).
pub type Walk = Box<dyn Fn(&Checked, guard::WalkRules) -> Result<guard::Walked, guard::WalkRefusal> + Send + Sync>;

/// What the commands need from the outside world; the tests hand in fakes. Everything here is
/// shared with a background run's worker thread, so `Send + Sync`.
pub struct Services {
    /// The app's folders (`folders`): run files go to `local_data\runs`, prefs.json (the trusted
    /// keys) is read from `config`, and written there only by `keys add` and `keys remove`.
    pub paths: crate::host::Paths,
    /// The other place the window's folders could be (installed or portable): never written into.
    pub also: Vec<PathBuf>,
    /// A portable copy's exe folder: its `VibeVerify-data` is made right before the first write.
    pub portable: Option<PathBuf>,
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
    /// Before the guard judges a file the engine reads (`judge`): a word that refuses it at once,
    /// or None. The system's is always None; the tests stand in for file links, which need rights.
    pub plain: Plain,
    /// The guard's walk (`cli_guard::walk`); the tests answer `network` for a scratch folder, to
    /// try the mapped-drive route without a real network drive.
    pub walk: Walk,
    /// Whether the companion's token is elevated (`cli_guard::elevation`), for the document.
    pub elevated: Option<bool>,
    /// Whether Windows, Program Files and the Startup folders are refused as outputs too: unless
    /// the token clearly says it is not elevated (fails closed).
    pub protect_system: bool,
    /// What a relative path is relative to (the caller's folder, read once).
    pub cwd: PathBuf,
    /// The caller asked for online-only files to be read (`--download-online`, check and sums):
    /// set once by the one command this process runs, before its work starts.
    pub online: AtomicBool,
    /// Standard input, at most this many bytes (one more says there was more): a PFX password
    /// (`cert --password-stdin`) or a key (`keys add --stdin`). The tests hand in their text.
    pub stdin: Stdin,
    /// A certificate's chain as Windows builds it (`cert::Chainer::chain`); online only with
    /// `cert --online`. The tests' never goes online.
    pub chain: ChainFn,
    /// This logon session's drive table (`cli_guard::dos_target`), for judging a path against
    /// VibeVerify's own folders off this PC by its text (a mapped letter onto their share). The
    /// tests hand in a fake.
    pub drive_table: fn(u16) -> Option<Vec<u16>>,
}

/// Reads standard input up to a cap (`Services::stdin`).
pub type Stdin = Box<dyn Fn(usize) -> Result<zeroize::Zeroizing<Vec<u8>>, String> + Send + Sync>;

/// Builds one certificate's chain (`Services::chain`).
pub type ChainFn = Box<dyn Fn(&crate::cert::Chainer, &[u8], bool) -> Result<crate::cert::Chain, String> + Send + Sync>;

/// Standard input, at most `cap` + 1 bytes (the bytes wiped once dropped).
fn read_stdin(cap: usize) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
    use std::io::Read;
    let mut b = zeroize::Zeroizing::new(Vec::new());
    std::io::stdin().take(cap as u64 + 1).read_to_end(&mut b).map_err(|e| crate::host::io_words(&e))?;
    Ok(b)
}

impl Services {
    /// The real services: the system's clocks and files, these folders.
    pub fn system(home: Home) -> Services {
        let Home { paths, also, portable } = home;
        let elevated = guard::elevation();
        Services {
            paths,
            also,
            portable,
            pause: Box::new(|ms| std::thread::sleep(std::time::Duration::from_millis(ms))),
            now_ms: Box::new(|| std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64)),
            offset: core::local_offset_min,
            spawn: Box::new(cli_runs::spawn_detached),
            alive: Box::new(cli_runs::process_alive),
            probe: Box::new(guard::probe),
            plain: Box::new(|_| None),
            walk: Box::new(guard::walk),
            elevated,
            protect_system: elevated != Some(false),
            cwd: std::env::current_dir().unwrap_or_default(),
            online: AtomicBool::new(false),
            stdin: Box::new(read_stdin),
            chain: Box::new(|ch, der, online| ch.chain(der, online)),
            drive_table: guard::dos_target,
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

/// Where the window keeps its folders, as the command line takes them.
#[derive(Clone, Debug)]
pub struct Home {
    /// The app's folders: the profile's, a portable copy's beside its exe, or a dev home's.
    pub paths: crate::host::Paths,
    /// The other place the window's folders could be (installed or portable): never written into.
    pub also: Vec<PathBuf>,
    /// A portable copy's exe folder.
    pub portable: Option<PathBuf>,
}

/// The app's own folders, as the window takes them: the profile's, named without Windows opening
/// them (`host::paths_unverified`; judged by `cli_guard::on_this_pc` before anything opens them),
/// or a portable copy's beside the exe (a `portable` file there, or a removable disk:
/// `portable::has_marker`, `portable::on_removable`, decided without the window's `detect`, which
/// writes a probe file), or a dev home's in a dev-hooks build with VIBEVERIFY_DEV_HOME set, as the
/// window's `main` takes it.
pub fn folders() -> Home {
    let exe = crate::portable::final_path(&std::env::current_exe().unwrap_or_default());
    let installed = crate::host::paths_unverified();
    let dir = exe.parent().map(Path::to_path_buf);
    let portable = dir.as_deref().filter(|d| crate::portable::has_marker(d) || crate::portable::on_removable(&exe)).map(Path::to_path_buf);
    let beside = dir.as_deref().map(crate::portable::paths);
    #[allow(unused_mut)]
    let mut home = match portable {
        Some(d) => Home { paths: crate::portable::paths(&d), also: vec![installed.config, installed.local_data], portable: Some(d) },
        None => Home { paths: installed, also: beside.map(|b| vec![b.config, b.local_data]).unwrap_or_default(), portable: None },
    };
    // Live checks only: a dev home stands in for the profile's folders. Never in a shipped build.
    #[cfg(feature = "dev-hooks")]
    if let Some(h) = std::env::var_os("VIBEVERIFY_DEV_HOME").map(PathBuf::from) {
        home = Home { paths: crate::host::Paths { config: h.join("config"), local_data: h.join("local") }, also: Vec::new(), portable: None };
    }
    home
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
        // The hooks write into the runs folder: only one on this PC is handed to them.
        if guard::on_this_pc(&s.paths.local_data) {
            let _ = RUNS_DIR.set(s.runs());
        }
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
    // The own folders off this PC (a profile kept on a server) are never opened: an output inside
    // one refused by its text; check and keys run with the built-in key alone (`trusted`); a
    // change of the trusted keys and the runs are refused (`profile_off_pc`, `needs_own`). cert
    // and sums never touch them and run as always.
    let (protected, off) = guard::protected_on_pc(&own(svc), svc.protect_system);
    let world = core::World { places: svc, probe: &*svc.probe, write: &guard::write_output, protected, elevated: svc.elevated, cwd: cwd.clone() };
    if let Some(refused) = core::off_pc_refusal_with(&APP, args, &world, &off, &svc.drive_table) {
        return refused;
    }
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
    Cert { file: OsString, key: Option<OsString>, password: bool, online: bool },
    Sums(SumsArgs),
    Keys(KeysLine),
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
    Sums(SumsArgs),
}

/// `sums`' line: the folder, `--replace`, `--download-online`.
#[derive(Clone, Debug)]
struct SumsArgs {
    folder: OsString,
    replace: bool,
    online: bool,
}

/// `keys`, `keys add`, `keys remove`.
#[derive(Clone, Debug)]
enum KeysLine {
    List,
    /// The name, and the key's text from `--key` (None: read it from standard input).
    Add { name: String, key: Option<String> },
    Remove { id: String },
}

impl Job {
    fn command(&self) -> &'static str {
        match self {
            Job::Check(_) => "check",
            Job::Sums(_) => "sums",
        }
    }

    /// `--download-online` was asked.
    fn online(&self) -> bool {
        match self {
            Job::Check(a) => a.online,
            Job::Sums(a) => a.online,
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
    /// The time limit (--max): the check stops then and answers what it found (partial).
    max: std::time::Duration,
    /// `--download-online`: online-only files are read (Windows downloads them).
    online: bool,
}

/// The parsed line as VibeVerify's own (`prepare`): what the table cannot say.
fn line(p: &core::Parsed, cwd: &Path) -> Result<Line, Usage> {
    let job = match p.name() {
        "check" => Some(Job::Check(check_args(p)?)),
        "sums" => Some(Job::Sums(SumsArgs { folder: p.args[0].clone(), replace: p.flag("--replace"), online: p.flag("--download-online") })),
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
        "cert" => Line::Cert { file: p.args[0].clone(), key: p.text("--key").map(OsStr::to_os_string), password: p.flag("--password-stdin"), online: p.flag("--online") },
        "keys" => Line::Keys(keys_line(p)?),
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
        // pick the one for that file.
        Some(v) => match expected::parse_pasted(v, Path::new(&p.args[0]).file_name().and_then(OsStr::to_str)) {
            Pasted::Value { expected, .. } => Some(expected),
            // The window's words where they tell a person what to do become a code word.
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
    Ok(CheckArgs { targets: p.args.clone(), expect, algos, private: p.flag("--private"), limit: limit as usize, max: p.duration("--max").unwrap_or(MAX_DEFAULT), online: p.flag("--download-online") })
}

/// `keys`' line beyond the table: add takes a name and exactly one of `--key` and `--stdin`;
/// remove takes a key id; the list takes neither, and no key.
fn keys_line(p: &core::Parsed) -> Result<KeysLine, Usage> {
    let what = p.arg_str(0)?;
    let target = p.arg_str(1)?;
    let key = p.str("--key")?;
    let stdin = p.flag("--stdin");
    let bad = |s: &str| Err(core::usage(&APP, Some("keys"), s, None));
    match what {
        None if target.is_some() || key.is_some() || stdin => bad("keys alone lists the keys: add and remove say what to change."),
        None => Ok(KeysLine::List),
        Some("add") => {
            let Some(name) = target.map(str::trim).filter(|n| !n.is_empty()) else { return bad("keys add takes the key's name.") };
            if name.chars().count() > 60 || name.chars().any(char::is_control) {
                return Err(core::usage(&APP, Some("keys"), "A key's name takes at most 60 characters, none of them control characters.", Some(OsStr::new(name))));
            }
            match (key, stdin) {
                (Some(_), true) | (None, false) => bad("keys add takes the key from --key or from --stdin, one of them."),
                (Some(k), false) => Ok(KeysLine::Add { name: name.to_string(), key: Some(k.to_string()) }),
                (None, true) => Ok(KeysLine::Add { name: name.to_string(), key: None }),
            }
        }
        Some(_) => {
            if key.is_some() || stdin {
                return bad("keys remove takes a key id only.");
            }
            let Some(id) = target.filter(|t| t.len() == 16 && t.bytes().all(|b| b.is_ascii_hexdigit())) else { return Err(core::usage(&APP, Some("keys"), "keys remove takes a key id: 16 hex digits, as keys lists it.", target.map(OsStr::new))) };
            Ok(KeysLine::Remove { id: id.to_ascii_uppercase() })
        }
    }
}

/// What the command came to.
fn body(l: Line, call: &Call, svc: &Services) -> Outcome<J> {
    // The folders this copy uses (the other place may be off this PC without stopping anything).
    if needs_own(&l) && !guard::split_on_pc(&[svc.paths.config.clone(), svc.paths.local_data.clone()]).1.is_empty() {
        return Outcome::fail(profile_off_pc());
    }
    // A fresh portable copy whose window never ran has no VibeVerify-data yet: it is made right
    // before the first write (a change of the keys, a background run's files). A failure is left
    // to the writer, which then refuses in its own words (a write-protected stick).
    // A link at that name, or at config or local in it, is refused for every command that needs
    // VibeVerify's own folders, naming the folder that is the link: the shared library would go
    // through the first (check and keys list then trust the built-in key alone, `trusted`).
    if let Some(dir) = &svc.portable
        && needs_own(&l)
    {
        if matches!(&l, Line::Keys(KeysLine::Add { .. } | KeysLine::Remove { .. }) | Line::Start(..) | Line::Detached { .. }) {
            let _ = crate::portable::make_data_root(dir);
        }
        if let Some(link) = crate::portable::data_link(dir) {
            let named = link.strip_prefix(dir).unwrap_or(&link).display().to_string();
            return Outcome::fail(Failure::refused(format!("{named} beside the exe leads elsewhere through a link, which the command line never follows, so nothing was done."), "link").with_path(&link));
        }
    }
    let r = match l {
        // core answers help and version itself.
        Line::Core => return Outcome { result: None, error: None },
        Line::Check(a) => {
            svc.online.store(a.online, Ordering::SeqCst);
            match check(&a, svc, &AtomicBool::new(false), &mut |_| {}) {
                Ok(r) => return Outcome { result: Some(r.json()), error: r.partial() },
                Err(f) => Err(f),
            }
        }
        Line::Cert { file, key, password, online } => return cert(&file, key.as_deref(), CertAsk { password, online }, call, svc),
        Line::Sums(a) => {
            svc.online.store(a.online, Ordering::SeqCst);
            sums(&a, svc, &AtomicBool::new(false), &mut |_| {}).map(|r| r.json())
        }
        Line::Keys(KeysLine::List) => Ok(keys(call, svc)),
        Line::Keys(KeysLine::Add { name, key }) => key_add(&name, key.as_deref(), svc),
        Line::Keys(KeysLine::Remove { id }) => key_remove(&id, svc),
        Line::Start(job, copy) => {
            svc.online.store(job.online(), Ordering::SeqCst);
            start(&job, copy, call, svc)
        }
        Line::Detached { id, file, job } => return detached(id, file, job, svc),
        Line::Status(arg) => status(&arg, svc),
        Line::Stop(id) => return stop(&id, svc),
        Line::Runs(limit) => runs(limit, svc),
    };
    match r {
        Ok(j) => Outcome::ok(j),
        Err(f) => Outcome::fail(f),
    }
}

/// Whether the line cannot run without VibeVerify's own folders: a change of the trusted keys
/// (keys add, keys remove) or the runs folder (start, the background copy, status, stop, runs).
/// check and keys run with the built-in key alone when those folders are not on this PC
/// (`trusted`: keys_unreadable).
fn needs_own(l: &Line) -> bool {
    !matches!(l, Line::Core | Line::Cert { .. } | Line::Sums(_) | Line::Check(_) | Line::Keys(KeysLine::List))
}

// ---------- paths: the family's shared guard (`cli_guard`) ----------
//
// Every path an argument names, a run file's place and every file a checksum list names goes
// through `check` (the path rule's text test) before anything opens it. VibeVerify remembers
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

/// VibeVerify's own folders, as the exe names them (unverified: nothing opened yet), and the other
/// place the window's folders could be (installed or portable).
fn own(svc: &Services) -> Vec<PathBuf> {
    let mut own = vec![svc.paths.config.clone(), svc.paths.local_data.clone()];
    own.extend(svc.also.iter().cloned());
    own
}

/// The folders nothing is written into: VibeVerify's own that are on this PC, and when elevated
/// the system's (`cli_guard::protected_on_pc`: `Protected` opens what it holds, so an own folder
/// off this PC is never handed to it, `off_pc`).
fn protected(svc: &Services) -> Protected {
    guard::protected_on_pc(&own(svc), svc.protect_system).0
}

/// VibeVerify's own folders that are not on this PC: never opened, an output inside one refused
/// by its text (`cli_core::off_pc_refusal`).
fn off_pc(svc: &Services) -> Vec<PathBuf> {
    guard::split_on_pc(&own(svc)).1
}

// ---------- a profile kept off this PC (the known folders fetched unverified) ----------
//
// The exe names the app's folders without Windows checking that they are there
// (`host::paths_unverified`): that check opens the folder, so AppData redirected to a share (HKCU
// `User Shell Folders`, no administrator needed) would be contacted with the person's sign-in
// before any rule here saw its text. The text is judged instead, by the shared guard
// (`cli_guard::on_this_pc`, `protected_on_pc`) and core (`off_pc_refusal`: an output inside an own
// folder off this PC refused by its text alone, in core's order and under core's command name).

/// The refusal of a command that needs VibeVerify's own folders when they are not on this PC.
fn profile_off_pc() -> core::Failure {
    core::Failure::refused("VibeVerify's own folders are on another computer (this user's profile is kept on a server), so they were not opened and nothing was done.", PROFILE_OFF_PC)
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
    // VibeVerify's own folder off this PC (a profile kept on a server) is never opened: the
    // built-in key alone, said.
    // A portable copy's VibeVerify-data that is a link, or has one as its config or local, is never
    // read through either: keys planted where it leads are not trusted.
    if !guard::on_this_pc(&svc.paths.config) || svc.portable.as_deref().is_some_and(crate::portable::data_root_is_link) {
        return Trusted { prefs: crate::Prefs::default(), keys: vec![vibeware], unreadable: true };
    }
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

/// The most of a key read from standard input (a minisign.pub is about 110 bytes).
const KEY_STDIN_CAP: usize = 4096;

/// The window's prefs.json changed the window's way (`prefs::Store::flush`: read afresh, the one
/// change put onto it, written whole or not at all): VibeVerify's config folder held as its own
/// (`guard::own_folder`, made when missing, no link taken from it down), the file read and written
/// through that handle. A file that is there but cannot be read, or is garbled, is never written
/// over (`prefs_unreadable`); the window would keep a garbled one aside, the command line leaves it
/// to the window. The change gets the prefs read and says what to answer (or refuses).
fn change_prefs(svc: &Services, change: &mut dyn FnMut(&mut crate::Prefs) -> Result<(), Failure>) -> Result<crate::Prefs, Failure> {
    let own = guard::own_folder(&svc.paths.config, &[], true).map_err(|r| Failure::refused("VibeVerify's settings folder could not be held as its own, so the keys were not changed.", walk_word(r)).with_path(&svc.paths.config))?;
    // The lock the window's store takes for each write too (`prefs::cross_lock`): a window's save
    // and this change never write over each other. Held by another, or just being let go by one:
    // busy (`lock_or_busy`), never taken for a lock that cannot be had at all.
    let _lock = own.lock_or_busy("prefs.json.lock").map_err(|e| match e {
        guard::AtError::Busy => Failure::new("busy", "VibeVerify's settings are being saved by a window or another command right now, so the keys were not changed."),
        e => Failure::new("io", "VibeVerify's settings could not be locked for the change, so the keys were not changed.").with_detail(e.word()),
    })?;
    let mut prefs = match own.read_capped("prefs.json", PREFS_CAP) {
        Ok(b) => serde_json::from_slice::<crate::Prefs>(&b).map_err(|_| Failure::refused("prefs.json is garbled, so the keys were not changed (it is never written over).", "prefs_unreadable"))?,
        Err(guard::ReadRefusal::Missing) => crate::Prefs::default(),
        Err(e) => return Err(Failure::refused("prefs.json could not be read, so the keys were not changed (it is never written over).", "prefs_unreadable").with_detail(e.word())),
    };
    change(&mut prefs)?;
    let body = serde_json::to_vec_pretty(&prefs).map_err(|_| Failure::new("internal", INTERNAL))?;
    own.write("prefs.json", &body, true).map_err(|e| match e {
        guard::AtError::Busy => Failure::new("busy", "prefs.json is held by another program right now, so the keys were not changed."),
        e => Failure::new("io", "prefs.json could not be written, so the keys were not changed.").with_detail(e.word()),
    })?;
    Ok(prefs)
}

/// `keys add <name>`: the window's Keys… add (`Controller::key_add`: the same parse, the same
/// refusals of the built-in key and of a key already there), the key from `--key` or standard
/// input only, never from a file the command found; the answer names the key id.
fn key_add(name: &str, key: Option<&str>, svc: &Services) -> Result<J, Failure> {
    let text = match key {
        Some(k) => k.to_string(),
        None => {
            let b = (svc.stdin)(KEY_STDIN_CAP).map_err(|e| Failure::new("io", "No key could be read from standard input.").with_detail(clean(&e, DETAIL_CAP)))?;
            if b.len() > KEY_STDIN_CAP {
                return Err(Failure::refused("Standard input holds more than a minisign public key (4 KB), so no key was added.", "bad_key"));
            }
            String::from_utf8(b.to_vec()).map_err(|_| Failure::refused("Standard input is not text, so no key was added.", "bad_key"))?
        }
    };
    let vibeware = Key::vibeware();
    let k = Key::parse(name, &text).map_err(|why| Failure::refused("That is not a minisign public key VibeVerify can trust, so no key was added.", "bad_key").with_detail(clean(&why, DETAIL_CAP)))?;
    if k.id == vibeware.id {
        return Err(Failure::refused("That is VibeWare's own key, which is built in.", "builtin").with_detail(k.id_text()));
    }
    let saved = crate::SavedKey { name: k.name.clone(), key: k.line.clone() };
    let id = k.id;
    let prefs = change_prefs(svc, &mut |p: &mut crate::Prefs| {
        if p.keys(&vibeware).iter().any(|x| x.id == id) {
            return Err(Failure::refused("A key with this id is already trusted, so nothing changed.", "already_trusted").with_detail(minisign_id(&id)));
        }
        p.keys.push(saved.clone());
        Ok(())
    })?;
    let total = prefs.keys(&vibeware).len();
    Ok(J::result(format!("VibeVerify now trusts the key {} (key id {}).", k.name, k.id_text()), vec![("key", obj! { "name" => k.name.as_str(), "key_id" => k.id_text() }), ("keys_total", J::from(total))]))
}

/// `keys remove <key id>`: the window's Keys… remove (`Controller::key_remove`: every saved key
/// that reads as this id goes; the built-in key is never removed).
fn key_remove(id: &str, svc: &Services) -> Result<J, Failure> {
    let vibeware = Key::vibeware();
    if id.eq_ignore_ascii_case(&vibeware.id_text()) {
        return Err(Failure::refused("That is VibeWare's own key, which is built in and never removed.", "builtin").with_detail(vibeware.id_text()));
    }
    let mut gone: Option<Key> = None;
    let prefs = change_prefs(svc, &mut |p: &mut crate::Prefs| {
        let Some(k) = p.keys(&vibeware).into_iter().find(|k| !k.vibeware && k.id_text() == id) else {
            return Err(Failure::new("not_found", "No key with this id is trusted, so nothing changed.").with_detail(id.to_string()));
        };
        let kid = k.id;
        p.keys.retain(|s| Key::parse(&s.name, &s.key).map(|x| x.id != kid).unwrap_or(true));
        gone = Some(k);
        Ok(())
    })?;
    let k = gone.ok_or_else(|| Failure::new("internal", INTERNAL))?;
    let total = prefs.keys(&vibeware).len();
    Ok(J::result(format!("VibeVerify no longer trusts the key {} (key id {}).", k.name, k.id_text()), vec![("key", obj! { "name" => k.name.as_str(), "key_id" => k.id_text() }), ("keys_total", J::from(total))]))
}

/// A key id as minisign prints it.
fn minisign_id(id: &[u8; 8]) -> String {
    crate::minisign::id_text(id)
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
/// as the guard judges it (`judge`: no link, no device, not online only, an odd name or an error
/// never taken as fine), and so must every file the engine looks for beside it (its checksum
/// files, its signatures, their signatures); a folder target must walk (`folder_gate`), and the
/// checksum lists at its top are judged as files.
fn targets(a: &CheckArgs, svc: &Services) -> Result<Vec<(Target, OsString)>, Failure> {
    let mut out = Vec::new();
    for t in &a.targets {
        let c = rule(t, "target", svc)?;
        let k = look(&c, t, "target", svc)?;
        if k == guard::Probe::Folder {
            folder_gate(&c, Path::new(t), "target", svc)?;
            for p in beside_folder(c.as_path()) {
                not_plain(&p, svc)?;
            }
            out.push((Target::Folder(c), t.clone()));
        } else {
            match judge(c.as_path(), svc) {
                Judged::File(_) => {}
                Judged::Absent => return Err(Failure::new("not_found", "There is nothing at the target path.").with_path(Path::new(t))),
                Judged::Refused(w) => return Err(guard_failure(w, "The target is a link, a device or a file that is not on this PC, so nothing was read.", "The target could not be looked at, so nothing was read.", Path::new(t))),
            }
            for p in beside_file(c.as_path()) {
                not_plain(&p, svc)?;
            }
            out.push((Target::File(c), t.clone()));
        }
    }
    Ok(out)
}

/// A folder the engine lists or reads files in (a target, `sums`' folder), walked by the guard
/// from its drive down before anything is read there (`RULES`: a junction onto a folder of this
/// PC's own disks is judged by its target and passed; a symbolic link, a junction elsewhere, an
/// online-only folder, an odd name, an error: refused).
fn folder_gate(c: &Checked, given: &Path, what: &str, svc: &Services) -> Result<(), Failure> {
    let refused = |w: &'static str| guard_failure(w, &format!("The {what} is a folder this PC does not hold as itself (a link, online only, or elsewhere), so nothing was read."), &format!("The {what} could not be walked, so nothing was read."), given);
    if let Some(w) = (svc.plain)(c) {
        return Err(refused(w));
    }
    match (svc.walk)(c, RULES) {
        Ok(_) => Ok(()),
        // A folder on a mapped network drive: read from that drive.
        Err(guard::WalkRefusal::Network) if mapped_drive(c, svc) => Ok(()),
        Err(guard::WalkRefusal::Missing { .. }) => Err(Failure::new("not_found", format!("There is nothing at the {what} path.")).with_path(given)),
        Err(r) => Err(refused(walk_word(r))),
    }
}

/// A word of the guard's as core's failure: Windows' own error (`io`), a file held by another
/// program (`busy`) or one that changed under the look (`changed`) is that error code with the
/// `other` sentence; any other word is the state of a `refused`.
fn guard_failure(w: &'static str, refused: &str, other: &str, path: &Path) -> Failure {
    match w {
        "io" | "busy" | "changed" | "not_found" => Failure::new(w, other).with_path(path),
        NO_FILE_ID_WORDS => Failure::new("io", other).with_path(path).with_detail(NO_FILE_ID_WORDS),
        w => Failure::refused(refused, w).with_path(path),
    }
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

/// A file the engine would read beside a target, judged first: Ok when nothing is there or it is
/// a plain file, else refused with the guard's word (an error other than not-found included).
fn not_plain(p: &Path, svc: &Services) -> Result<(), Failure> {
    match judge(p, svc) {
        Judged::Absent | Judged::File(_) => Ok(()),
        Judged::Refused(w) => Err(guard_failure(w, "A file the check would read beside the target is a link, a device or not on this PC, so nothing was read.", "A file the check would read beside the target could not be looked at, so nothing was read.", Path::new(&shown_engine(p)))),
    }
}

// ---------- the engine's reads, through the guard ----------
//
// Every file the engine reads (a target, a checksum or signature file beside it, a checksum list,
// a file a list names, a file of a folder `sums` hashes) is judged by the guard before anything
// opens it, and then read through it: its folder walked from the drive down with each step opened
// as itself (`cli_guard::walk`, `RULES`), the file looked at as itself in that folder
// (`stat_at`), and its bytes read through the folder's handle (`open_at`, `read_part_at`), never
// by its name. Nothing there is "not found"; anything else that is not a plain file on this PC
// is refused with the guard's word and never opened: a symbolic link, a junction at a file's
// place or one whose target is refused, an odd name, an online-only placeholder (`online_only`:
// never opened, so never downloaded), a folder, a device, and any error but not-found (`io`,
// `busy`, `unknown_folder`). Folders are listed the same way (`tree`). Two engine reads still go
// by name, and get exactly the walked folder's path and the stored name, the file's identity
// compared after: Windows' code-signature check (`authenticode::check`; the MSI SIP reads by
// path) and the download mark (the `:Zone.Identifier` stream). The `Reach` the engine's checks
// are run with (`Guarded`) is made of these.

/// How the companion walks the person's folders: a junction onto a folder of this PC's own disks
/// is judged by its target and passed (a Downloads folder moved to another drive by a junction
/// keeps working); a symbolic link, a junction anywhere else and an online-only folder are refused.
const RULES: guard::WalkRules = guard::WalkRules { junctions: true, placeholder_folders: false };

/// A folder the companion walked from its drive (`guard::walk`, the only walk it makes: it takes
/// no share path) walked again by the same rules and proved to reach the same steps
/// (`Walked::same_as`), else `Changed`: `Walked::rewalk`'s drive half. Not the guard's own
/// `rewalk`, whose share half (`walk_share`) would link the session's connection table
/// (NetUseEnum, netapi32.dll) into an exe that pe.rs pins free of it.
fn rewalk(w: &guard::Walked) -> Result<guard::Walked, guard::WalkRefusal> {
    let c = guard::check_path(w.as_path(), Path::new(""), &guard::NoServers).map_err(|_| guard::WalkRefusal::Changed)?;
    let again = guard::walk(&c, RULES)?;
    if w.same_as(&again) { Ok(again) } else { Err(guard::WalkRefusal::Changed) }
}

/// The most read of a file in one part while it is hashed: per part the folder is walked again,
/// the file opened through it, read and closed (the reader's-handles rule: no handle on the
/// person's folders for longer than one part). Measured 2026-11-24 on a 2 GB file (debug builds,
/// warm cache, `check`): 257 walks and opens (256 parts and the empty one that proves the end),
/// 1.26 s, against 4.73 s for the engine's one handle and 2 048 blocks of 1 MiB; the parts cost
/// next to nothing beside the hashing.
const PART: usize = 8 << 20;

/// FILE_ATTRIBUTE_DIRECTORY.
const DIRECTORY: u32 = 0x10;

/// What the guard found at a file's place (`judge`). A `File` is far larger than the rest since
/// the guard's walk grew (a share root's place in `Walked`); a `Judged` lives for one look and is
/// moved a handful of times, so it is not boxed.
#[allow(clippy::large_enum_variant)]
enum Judged {
    /// Nothing there, nor at some folder on the way.
    Absent,
    File(Seen),
    /// Refused, with the guard's word (`online_only` for a placeholder, `is_folder` for a folder).
    Refused(&'static str),
}

/// A plain file the guard saw: where it is reached, and what the file was through its own look
/// (stored name, identity, size, time).
struct Seen {
    place: Place,
    entry: guard::Entry,
}

/// Where a file the guard saw is reached.
enum Place {
    /// Through its folder as walked from the drive: held right after `judge_kept` (for the first
    /// open), else let go, and walked again (proved the same folders) for each open.
    Walked(Mutex<guard::Walked>),
    /// By its checked path, through the guard's `open_input` (never a link at its last step, never
    /// off the drive its text names): a file on a mapped network drive (the ruling: the walk is for
    /// this PC's own disks; links on the server are the server's business), or an online-only file
    /// the caller asked to read (`--download-online`: the guard's `open_at` never opens a
    /// placeholder, `open_input` does, on the walked folder's verbatim path).
    ByPath(Checked),
}

impl Seen {
    fn name(&self) -> &OsStr {
        &self.entry.name
    }

    /// The verbatim path an engine read that must go by name gets: the walked folder's path (the
    /// stored names, past a judged junction where it really is) and the stored name; on a mapped
    /// drive the checked path.
    fn path(&self) -> PathBuf {
        match &self.place {
            Place::Walked(w) => w.lock().unwrap_or_else(|e| e.into_inner()).as_path().join(&self.entry.name),
            Place::ByPath(c) => c.as_path().to_path_buf(),
        }
    }

    /// Asks `f` of its folder, held for that moment only (the walk `judge_kept` kept, else walked
    /// again from the drive and proved the same folders), then let go; `changed` when the folders
    /// are no longer the ones seen. None on a mapped drive.
    fn in_folder<T>(&self, f: impl FnOnce(&guard::Held) -> T) -> Result<Option<T>, &'static str> {
        let Place::Walked(m) = &self.place else { return Ok(None) };
        let mut w = m.lock().unwrap_or_else(|e| e.into_inner());
        if w.folder().is_none() {
            *w = rewalk(&w).map_err(|r| match walk_word(r) {
                "not_found" => "changed",
                word => word,
            })?;
        }
        let out = w.folder().map(f);
        w.release();
        out.map(Some).ok_or("unknown_folder")
    }

    /// The file opened to read: through its folder's handle (`open_at`, never by name), or on a
    /// mapped drive by the guard's `open_input`; only the very file seen (identity), else `changed`.
    fn open(&self) -> Result<std::fs::File, &'static str> {
        let word = |e: guard::ReadRefusal| match e {
            guard::ReadRefusal::Missing => "changed",
            e => e.word(),
        };
        let f = match &self.place {
            Place::Walked(_) => self.in_folder(|h| guard::open_at(h, self.name()))?.ok_or("unknown_folder")?.map_err(word)?,
            Place::ByPath(c) => guard::open_input(c).map_err(word)?,
        };
        match crate::host::file_id(&f) {
            Some(id) if self.entry.id != [0; 16] && id.id_bytes() == self.entry.id => Ok(f),
            // Its identity cannot be told (a server that gives files no id): not read, and not
            // called changed either. Said in words, since every reader passes this on to a
            // field a person reads.
            None => Err(NO_FILE_ID_WORDS),
            _ if self.entry.id == [0; 16] => Err(NO_FILE_ID_WORDS),
            _ => Err("changed"),
        }
    }

    /// A stamp of the very file seen (its identity known and the same).
    fn same(&self, s: &guard::Stamp) -> bool {
        self.entry.id != [0; 16] && s.id == self.entry.id
    }

    /// Whether its folder is case-sensitive and whether its drive keeps no download marks: through
    /// the folder's handle; on a mapped drive by name, as the window asks.
    fn folder_facts(&self) -> Result<(bool, bool), &'static str> {
        match &self.place {
            Place::Walked(_) => Ok(self.in_folder(|h| (held_case_sensitive(h), held_keeps_streams(h) == Some(false)))?.unwrap_or((false, false))),
            Place::ByPath(c) => Ok((c.as_path().parent().is_some_and(crate::host::case_sensitive), crate::host::keeps_streams(c.as_path()) == Some(false))),
        }
    }
}

/// A walk's refusal as the companion says it: an online-only folder is `online_only`, as an
/// online-only file is; every other word is the guard's.
fn walk_word(r: guard::WalkRefusal) -> &'static str {
    match r {
        guard::WalkRefusal::Placeholder => "online_only",
        r => r.word(),
    }
}

/// The guard's judgement of the file at `p` (a path the caller gave, one beside it, or one a
/// folder listing or a checksum list led to): the path rule (no servers at all), the stand-in of
/// the tests (`Services::plain`), its folder walked by `RULES`, the file looked at as itself in
/// that folder (`stat_at`). Nothing at the file or a folder on the way: `Absent`; a plain file:
/// `File`; anything else is refused with a word, an error other than not-found included. A file
/// on a mapped network drive (the walk answers `network` for the drive itself) takes the window's
/// route instead (`mapped`). Its folder is let go before this returns (`judge_kept` keeps it).
fn judge(p: &Path, svc: &Services) -> Judged {
    judge_with(p, svc, false)
}

/// `judge`, the folder walked kept held for the first open, which follows at once: one walk,
/// not two, per file read.
fn judge_kept(p: &Path, svc: &Services) -> Judged {
    judge_with(p, svc, true)
}

fn judge_with(p: &Path, svc: &Services, keep: bool) -> Judged {
    let c = match guard::check_path(p, &svc.cwd, svc) {
        Ok(c) => c,
        Err(r) => return Judged::Refused(r.word()),
    };
    if let Some(w) = (svc.plain)(&c) {
        return Judged::Refused(w);
    }
    let (Some(folder), Some(name)) = (c.parent(), c.as_path().file_name()) else { return Judged::Refused("not_a_path") };
    let mut walked = match (svc.walk)(&folder, RULES) {
        Ok(w) => w,
        Err(guard::WalkRefusal::Missing { .. }) => return Judged::Absent,
        Err(guard::WalkRefusal::Network) if mapped_drive(&c, svc) => return mapped(c, svc.online.load(Ordering::SeqCst)),
        Err(r) => return Judged::Refused(walk_word(r)),
    };
    let Some(held) = walked.folder() else { return Judged::Refused("unknown_folder") };
    let entry = match guard::stat_at(held, name) {
        Ok(e) => e,
        Err(guard::AtError::Missing) => return Judged::Absent,
        Err(e) => return Judged::Refused(e.word()),
    };
    if !keep {
        walked.release();
    }
    if entry.is_link() {
        Judged::Refused("link")
    } else if entry.is_placeholder() && entry.attributes & DIRECTORY == 0 && svc.online.load(Ordering::SeqCst) {
        // Asked for (--download-online): read as the window reads it, Windows downloading it. By
        // the walked folder's verbatim path (the names the walk found, past a judged junction)
        // and the stored name, through the guard's checked open; the identity seen is required at
        // every open (`Seen::open`).
        let at = walked.as_path().join(&entry.name);
        walked.release();
        match guard::check_path(&at, &svc.cwd, svc) {
            Ok(c) => Judged::File(Seen { place: Place::ByPath(c), entry }),
            Err(r) => Judged::Refused(r.word()),
        }
    } else if entry.is_placeholder() {
        Judged::Refused("online_only")
    } else if entry.attributes & DIRECTORY != 0 {
        Judged::Refused("is_folder")
    } else {
        Judged::File(Seen { place: Place::Walked(Mutex::new(walked)), entry })
    }
}

/// Whether the drive of a checked drive path is a mapped network drive: the walk refuses its root
/// alone as `network` (Windows' own table of drives says so; nothing is opened). A local drive
/// with a junction or subst onto a share under it is no mapped drive: that stays refused.
fn mapped_drive(c: &Checked, svc: &Services) -> bool {
    let text = c.as_path().to_string_lossy();
    let Some(rest) = text.strip_prefix(r"\\?\") else { return false };
    let b = rest.as_bytes();
    if b.len() < 2 || !b[0].is_ascii_alphabetic() || b[1] != b':' {
        return false;
    }
    let root = format!(r"\\?\{}:\", b[0] as char);
    guard::check_path(Path::new(&root), &svc.cwd, svc).is_ok_and(|r| matches!((svc.walk)(&r, RULES), Err(guard::WalkRefusal::Network)))
}

/// FILE_ATTRIBUTE_OFFLINE, RECALL_ON_OPEN and RECALL_ON_DATA_ACCESS: an online-only placeholder.
const PLACEHOLDER: u32 = 0x1000 | 0x4_0000 | 0x40_0000;

/// A file on a mapped network drive, judged as the window's route reads it:
/// the guard's `open_input` on the checked path (a regular file, never a link at its
/// last step, never off the drive its text names); not online only, unless `online`
/// (`--download-online`).
fn mapped(c: Checked, online: bool) -> Judged {
    use std::os::windows::fs::MetadataExt;
    let f = match guard::open_input(&c) {
        Ok(f) => f,
        Err(guard::ReadRefusal::Missing) => return Judged::Absent,
        Err(guard::ReadRefusal::NotAFile) => return Judged::Refused("is_folder"),
        Err(e) => return Judged::Refused(e.word()),
    };
    let Ok(m) = f.metadata() else { return Judged::Refused("io") };
    if m.file_attributes() & PLACEHOLDER != 0 && !online {
        return Judged::Refused("online_only");
    }
    let entry = guard::Entry {
        name: c.as_path().file_name().unwrap_or_default().to_os_string(),
        attributes: m.file_attributes(),
        tag: 0,
        id: crate::host::file_id(&f).map_or([0; 16], |i| i.id_bytes()),
        size: m.len(),
        modified: m.modified().ok(),
    };
    Judged::File(Seen { place: Place::ByPath(c), entry })
}

/// The first `max` bytes of a file the guard saw, read through its folder's handle (or the
/// mapped drive's checked open) and only when it is still the file seen (`changed` otherwise).
fn read_seen(s: &Seen, max: usize) -> Result<Vec<u8>, &'static str> {
    use std::io::Read;
    let f = s.open()?;
    let mut b = Vec::new();
    f.take(max as u64).read_to_end(&mut b).map_err(|_| "io")?;
    Ok(b)
}

/// A checksum file the engine looks at (`sums::Probe`), judged and read through the guard.
fn probe_at(p: &Path, hint: Option<Algo>, svc: &Services) -> crate::sums::Probe {
    use crate::sums::Probe;
    let s = match judge(p, svc) {
        Judged::Absent => return Probe::Absent,
        Judged::Refused(w) => return Probe::Unreadable(w.into()),
        Judged::File(s) => s,
    };
    if s.entry.size > expected::MAX_SUMS_BYTES as u64 {
        return Probe::Read(Err(format!("Too large for a checksum file ({} MB)", s.entry.size >> 20)));
    }
    match read_seen(&s, expected::MAX_SUMS_BYTES + 1) {
        Ok(b) => Probe::Read(expected::parse_sums(&b, hint)),
        Err(w) => Probe::Unreadable(w.into()),
    }
}

/// A checksum file read whole through the guard (`sums::read_sums`, never by name).
fn read_sums_at(p: &Path, hint: Option<Algo>, svc: &Services) -> Result<expected::Sums, String> {
    match probe_at(p, hint, svc) {
        crate::sums::Probe::Read(r) => r,
        crate::sums::Probe::Unreadable(why) => Err(why),
        crate::sums::Probe::Absent => Err("not_found".into()),
    }
}

/// Whether a held folder is case-sensitive (FileCaseSensitiveInfo, through its handle: never by
/// name); false when it cannot be told, as `host::case_sensitive`.
fn held_case_sensitive(h: &guard::Held) -> bool {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{FILE_CASE_SENSITIVE_INFO, FileCaseSensitiveInfo, GetFileInformationByHandleEx};
    let mut info = FILE_CASE_SENSITIVE_INFO::default();
    // SAFETY: the held folder's own open handle and a struct of the size given.
    let ok = unsafe { GetFileInformationByHandleEx(h.as_raw_handle() as _, FileCaseSensitiveInfo, (&mut info as *mut FILE_CASE_SENSITIVE_INFO).cast(), std::mem::size_of::<FILE_CASE_SENSITIVE_INFO>() as u32) } != 0;
    ok && info.Flags & 1 != 0
}

/// Whether the drive a held folder is on keeps alternate data streams (FILE_NAMED_STREAMS, where a
/// download mark lives), through the folder's handle: `host::keeps_streams` without a by-name open.
fn held_keeps_streams(h: &guard::Held) -> Option<bool> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::GetVolumeInformationByHandleW;
    const FILE_NAMED_STREAMS: u32 = 0x0004_0000;
    let mut flags = 0u32;
    // SAFETY: the held folder's own open handle; every out pointer but the flags is null (not asked).
    let ok = unsafe { GetVolumeInformationByHandleW(h.as_raw_handle() as _, std::ptr::null_mut(), 0, std::ptr::null_mut(), std::ptr::null_mut(), &mut flags, std::ptr::null_mut(), 0) } != 0;
    ok.then_some(flags & FILE_NAMED_STREAMS != 0)
}

/// The download mark of an open file (`motw::read`, without a by-name open): its
/// `:Zone.Identifier` stream opened relative to the file's own handle (`NtCreateFile` with the
/// file as RootDirectory and the name `:Zone.Identifier`, the documented way to open a stream of an
/// open file), read up to `motw::MAX_STREAM`. No such stream, or a drive that keeps none: no mark;
/// any other error: the mark may be there and could not be read (Windows' words).
fn mark_of(file: &std::fs::File) -> Result<Option<crate::motw::Mark>, String> {
    use std::io::Read;
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
    use windows_sys::Wdk::Storage::FileSystem::{FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_SYNCHRONOUS_IO_NONALERT, NtCreateFile};
    use windows_sys::Win32::Foundation::{GENERIC_READ, OBJ_CASE_INSENSITIVE, RtlNtStatusToDosError, UNICODE_STRING};
    use windows_sys::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_NORMAL, SYNCHRONIZE};
    use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
    let name: Vec<u16> = ":Zone.Identifier".encode_utf16().collect();
    let bytes = (name.len() * 2) as u16;
    let us = UNICODE_STRING { Length: bytes, MaximumLength: bytes, Buffer: name.as_ptr() as *mut u16 };
    let oa = OBJECT_ATTRIBUTES { Length: std::mem::size_of::<OBJECT_ATTRIBUTES>() as u32, RootDirectory: file.as_raw_handle() as _, ObjectName: &us, Attributes: OBJ_CASE_INSENSITIVE, SecurityDescriptor: std::ptr::null(), SecurityQualityOfService: std::ptr::null() };
    // SAFETY: plain data, filled by the call.
    let mut io: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
    let mut h: windows_sys::Win32::Foundation::HANDLE = std::ptr::null_mut();
    // SAFETY: the file's own open handle as the root; the name and attributes live across the
    // call; the new handle is owned by the File made from it below.
    let status = unsafe { NtCreateFile(&mut h, GENERIC_READ | SYNCHRONIZE, &oa, &mut io, std::ptr::null(), FILE_ATTRIBUTE_NORMAL, 7, FILE_OPEN, FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT, std::ptr::null(), 0) };
    if status < 0 {
        // SAFETY: a plain conversion of a status code.
        let e = std::io::Error::from_raw_os_error(unsafe { RtlNtStatusToDosError(status) } as i32);
        return if crate::host::stream_absent(&e) { Ok(None) } else { Err(crate::host::io_words(&e)) };
    }
    // SAFETY: a handle just opened, owned by nothing else.
    let stream = unsafe { std::fs::File::from_raw_handle(h as _) };
    let mut b = Vec::new();
    stream.take(crate::motw::MAX_STREAM).read_to_end(&mut b).map_err(|e| crate::host::io_words(&e))?;
    Ok(crate::motw::parse(&b))
}

/// What `Seen::open` says of a file whose identity Windows cannot give (a server that reports
/// file id 0): it is not read, since nothing could tell it stayed the same, but it did not change.
/// A sentence, not a code word: the readers of `Seen::open` put it in their detail fields as it is.
const NO_FILE_ID_WORDS: &str = "Windows could not say whether the file read is still the one under this name";

/// What a file the guard saw is now, through the handle `open_at` gave: identity (with the
/// volume, for `hash::FileStamp`), size, last write.
fn stamp_of(f: &std::fs::File) -> Result<(guard::Stamp, Option<crate::host::FileId>), HashError> {
    let m = f.metadata().map_err(|e| HashError::Io(crate::host::io_words(&e)))?;
    let id = crate::host::file_id(f);
    Ok((guard::Stamp { id: id.map_or([0; 16], |i| i.id_bytes()), size: m.len(), modified: m.modified().ok() }, id))
}

/// One part of a file the guard saw, from `offset`, at most `PART` bytes, into `buf`: the file
/// opened through its folder (`Seen::open`: `open_at`, as itself, never followed, shared every
/// way; the folder walked again and proved the same, or the walk `judge_kept` kept for the first
/// part), its stamp before and after the read compared, and closed again. A file gone or replaced
/// meanwhile is `Changed`.
fn read_part(s: &Seen, offset: u64, buf: &mut Vec<u8>) -> Result<(guard::Stamp, Option<crate::host::FileId>), HashError> {
    use std::io::{Read, Seek, SeekFrom};
    let gone = |w: &str| match w {
        "changed" | "not_found" => HashError::Changed,
        NO_FILE_ID_WORDS => HashError::Io(NO_FILE_ID_WORDS.into()),
        w => HashError::Io(w.to_string()),
    };
    let io = |e: std::io::Error| HashError::Io(crate::host::io_words(&e));
    let mut f = s.open().map_err(gone)?;
    let before = stamp_of(&f)?;
    buf.clear();
    f.seek(SeekFrom::Start(offset)).map_err(io)?;
    (&mut f).take(PART as u64).read_to_end(buf).map_err(io)?;
    if stamp_of(&f)?.0 != before.0 {
        return Err(HashError::Changed);
    }
    Ok(before)
}

/// A file the guard saw, hashed with `algos` (every block shown to `tap` too: a minisign
/// verifier), read in parts (`read_part`: no handle held between them; the next part is read on
/// a thread of its own while this one is hashed). Every part must be the file of the first part
/// (identity, size, last write), and the first the file seen; else `Changed`, as a file that
/// changed while it was read is. The hashes, and the stamp of the file read.
fn hash_seen(s: &Seen, algos: &[Algo], mut tap: Option<crate::hash::Tap<'_>>, cancel: &AtomicBool) -> Result<(crate::hash::Hashed, guard::Stamp), HashError> {
    let mut m = crate::hash::Multi::new(algos);
    let mut first = Vec::with_capacity(PART);
    let (st0, id) = read_part(s, 0, &mut first)?;
    if !s.same(&st0) {
        return Err(HashError::Changed);
    }
    let Some(id) = id else { return Err(HashError::Io(NO_FILE_ID_WORDS.into())) };
    let mut total = first.len() as u64;
    m.update(&first);
    if let Some(t) = tap.as_mut() {
        t(&first);
    }
    if cancel.load(Ordering::Relaxed) {
        return Err(HashError::Cancelled);
    }
    if first.len() == PART {
        let stop = AtomicBool::new(false);
        std::thread::scope(|sc| -> Result<(), HashError> {
            type Got = Result<(Vec<u8>, guard::Stamp), HashError>;
            let (full_tx, full_rx) = std::sync::mpsc::sync_channel::<Got>(1);
            let (empty_tx, empty_rx) = std::sync::mpsc::channel::<Vec<u8>>();
            let _ = empty_tx.send(first);
            let _ = empty_tx.send(Vec::with_capacity(PART));
            let stop_r = &stop;
            sc.spawn(move || {
                let mut offset = PART as u64;
                while let Ok(mut buf) = empty_rx.recv() {
                    if stop_r.load(Ordering::Relaxed) {
                        return;
                    }
                    let got: Got = read_part(s, offset, &mut buf).map(|(st, _)| (buf, st));
                    let end = !matches!(&got, Ok((b, _)) if b.len() == PART);
                    offset += PART as u64;
                    if full_tx.send(got).is_err() || end {
                        return;
                    }
                }
            });
            let out = loop {
                if cancel.load(Ordering::Relaxed) {
                    break Err(HashError::Cancelled);
                }
                match full_rx.recv() {
                    Ok(Ok((buf, st))) => {
                        if st != st0 {
                            break Err(HashError::Changed);
                        }
                        m.update(&buf);
                        if let Some(t) = tap.as_mut() {
                            t(&buf);
                        }
                        total += buf.len() as u64;
                        let end = buf.len() < PART;
                        let _ = empty_tx.send(buf);
                        if end {
                            break Ok(());
                        }
                    }
                    Ok(Err(e)) => break Err(e),
                    Err(_) => break Err(HashError::Io("The read stopped".into())),
                }
            };
            stop.store(true, Ordering::Relaxed);
            drop(full_rx);
            drop(empty_tx);
            out
        })?;
    }
    if total != st0.size {
        return Err(HashError::Changed);
    }
    Ok((crate::hash::Hashed { digests: m.finish(), bytes: total, modified: st0.modified, id: Some(id) }, st0))
}

/// A folder's files, every level, listed through the guard as `sums::list` lists them by name:
/// each folder walked from the drive (`RULES`), listed through its handle (`list_at`) and let go
/// before the next; links and online-only folders not gone into (`sums::into_folder`'s words),
/// names Unicode cannot spell and folders that cannot be listed skipped and said, `leave_out` not
/// listed, sorted by relative path. Beside the listing, each file's entry (identity, size, time,
/// attributes) by its relative path.
#[derive(Default)]
struct Tree {
    listing: crate::sums::Listing,
    entries: std::collections::HashMap<String, guard::Entry>,
}

fn tree(dir: &Path, leave_out: &[String], cancel: &AtomicBool, svc: &Services) -> Result<Tree, String> {
    let leave: Vec<String> = leave_out.iter().map(|s| s.replace('/', "\\").to_lowercase()).collect();
    let root = guard::check_path(dir, &svc.cwd, svc).map_err(|r| r.word().to_string())?;
    // A folder on a mapped network drive: listed by name as the window lists it (links
    // on the server are the server's business), its files judged one by one
    // when read (`mapped`). Its entries are not known here (`changed_since` looks at each file).
    if matches!((svc.walk)(&root, RULES), Err(guard::WalkRefusal::Network)) && mapped_drive(&root, svc) {
        return Ok(Tree { listing: crate::sums::list(root.as_path(), leave_out, cancel)?, entries: Default::default() });
    }
    let mut out = Tree::default();
    let mut stack: Vec<String> = vec![String::new()];
    let mut top = true;
    while let Some(rel) = stack.pop() {
        if cancel.load(Ordering::Relaxed) {
            return Err("Stopped".into());
        }
        let listed = (|| -> Result<guard::Listing, String> {
            let here = if rel.is_empty() { root.clone() } else { guard::check_path(&root.as_path().join(rel.trim_end_matches('/').replace('/', "\\")), &svc.cwd, svc).map_err(|r| r.word().to_string())? };
            let w = (svc.walk)(&here, RULES).map_err(|r| walk_word(r).to_string())?;
            let held = w.folder().ok_or("unknown_folder")?;
            guard::list_at(held, crate::sums::MAX_FILES + 1).map_err(|e| match e {
                guard::AtError::Io(io) => crate::host::io_words(&io),
                e => e.word().to_string(),
            })
        })();
        let listing = match listed {
            Ok(l) => l,
            Err(why) if top => return Err(why),
            Err(why) => {
                out.listing.skipped.push((rel.clone(), format!("could not be read: {why}")));
                continue;
            }
        };
        top = false;
        if listing.cut {
            return Err(format!("More than {} files: pick a smaller folder", crate::sums::MAX_FILES));
        }
        for e in listing.entries {
            let Some(n) = e.name.to_str() else {
                out.listing.skipped.push((format!("{rel}{}", e.name.to_string_lossy()), "its name is not valid Unicode, so no checksum file can name it".into()));
                continue;
            };
            let r = format!("{rel}{n}");
            if e.attributes & DIRECTORY != 0 {
                match crate::sums::into_folder(e.attributes, e.is_link()) {
                    Ok(()) => stack.push(format!("{r}/")),
                    Err(why) => out.listing.skipped.push((format!("{r}/"), why.into())),
                }
                continue;
            }
            if leave.contains(&r.replace('/', "\\").to_lowercase()) {
                continue;
            }
            out.listing.files.push(crate::sums::Listed { rel: r.clone(), path: root.as_path().join(r.replace('/', "\\")), size: e.size, modified: e.modified });
            out.entries.insert(r, e);
            if out.listing.files.len() > crate::sums::MAX_FILES {
                return Err(format!("More than {} files: pick a smaller folder", crate::sums::MAX_FILES));
            }
        }
    }
    out.listing.files.sort_by(|a, b| a.rel.cmp(&b.rel));
    out.listing.skipped.sort();
    Ok(out)
}

/// What is known of a file before its bytes are read (`inspect::gather`), every file read through
/// the guard: the file itself (size and time from its own look), its signature file, the
/// checksum files beside it (`sums::find_expected_with`, its folder's case rule told through the
/// folder's handle), whether its drive keeps download marks (through the folder's handle), and the
/// download mark (a stream opened relative to the file's own handle, `mark_of`); after all of it
/// the file must still be the one seen (else `changed`). On a mapped drive the same through the
/// guard's `open_input`, the folder's facts asked by name.
fn gather_at(p: &Path, svc: &Services) -> Result<crate::inspect::Gathered, String> {
    use crate::inspect::SigFile;
    let s = match judge(p, svc) {
        Judged::File(s) => s,
        Judged::Absent => return Err("not_found".into()),
        Judged::Refused(w) => return Err(w.into()),
    };
    let name_os = p.file_name().unwrap_or_default();
    let mut signature = SigFile::None;
    for sp in crate::minisign::signature_files(p) {
        match judge(&sp, svc) {
            Judged::Absent => {}
            Judged::Refused(w) => {
                signature = SigFile::Unreadable { path: sp, why: w.into() };
                break;
            }
            Judged::File(f) => {
                signature = match read_seen(&f, crate::minisign::MAX_SIG_BYTES + 1) {
                    Ok(b) if crate::minisign::is_pgp(&b) => SigFile::Pgp { path: sp },
                    Ok(b) => match crate::minisign::decode_sig_file(&b) {
                        Ok(text) => SigFile::Read { path: sp, text },
                        Err(why) => SigFile::Unreadable { path: sp, why },
                    },
                    Err(w) => SigFile::Unreadable { path: sp, why: w.into() },
                };
                break;
            }
        }
    }
    let (exact, marks_lost) = s.folder_facts()?;
    let (sidecar, sidecar_unread) = crate::sums::find_expected_with(p, &|q, hint| probe_at(q, hint, svc), exact);
    // The download mark: a stream of the very file, opened relative to the file's own handle,
    // never by name.
    let mark = s.open().map_err(String::from).and_then(|f| mark_of(&f));
    match judge(p, svc) {
        Judged::File(now) if now.entry.id == s.entry.id => {}
        _ => return Err("changed".into()),
    }
    Ok(crate::inspect::Gathered {
        path: p.to_path_buf(),
        name: name_os.to_string_lossy().into_owned(),
        exact_name: name_os.to_str().map(String::from),
        size: s.entry.size,
        modified: s.entry.modified,
        sidecar,
        sidecar_unread,
        signature,
        mark,
        marks_lost,
    })
}

/// The engine's checks (`cli::file_facts_by`, `cli::list_facts`) with every file reached through
/// the guard.
/// One check run's: each listed file's entry from the folder listings (`list`), the files already
/// hashed (a file named on many lines is read once per algorithm, keyed by its path
/// and the stamp its listing gave), and the rows asked to be hashed (`ROWS_MAX`).
struct Guarded<'a> {
    svc: &'a Services,
    listed: Mutex<std::collections::HashMap<PathBuf, guard::Entry>>,
    hashed: Mutex<std::collections::HashMap<HashKey, Result<crate::hash::Hashed, HashError>>>,
    rows: std::sync::atomic::AtomicUsize,
    capped: AtomicBool,
}

/// A file read for a list, as `Guarded` remembers it: its path, the stamp its listing gave
/// (identity, size, last write; None where no listing gave one: a mapped drive), the algorithm.
type HashKey = (PathBuf, Option<([u8; 16], u64, Option<std::time::SystemTime>)>, Algo);

/// The most list rows one check hashes (or finds hashed already): past it, rows are not checked
/// and the result says so (`rows_capped`).
const ROWS_MAX: usize = 200_000;

impl<'a> Guarded<'a> {
    fn new(svc: &'a Services) -> Guarded<'a> {
        Guarded { svc, listed: Default::default(), hashed: Default::default(), rows: Default::default(), capped: AtomicBool::new(false) }
    }
}

impl crate::cli::Reach for Guarded<'_> {
    fn gather(&self, p: &Path) -> Result<crate::inspect::Gathered, String> {
        gather_at(p, self.svc)
    }

    fn case_sensitive(&self, dir: &Path) -> bool {
        let Ok(c) = guard::check_path(dir, &self.svc.cwd, self.svc) else { return false };
        match (self.svc.walk)(&c, RULES) {
            Ok(w) => w.folder().is_some_and(held_case_sensitive),
            // A mapped drive: asked by name, as the window asks.
            Err(guard::WalkRefusal::Network) if mapped_drive(&c, self.svc) => crate::host::case_sensitive(c.as_path()),
            Err(_) => false,
        }
    }

    fn list_signature(&self, list: &Path, keys: &[Key], still_gives: &dyn Fn(&expected::Sums) -> bool) -> Option<Signed> {
        let svc = self.svc;
        let look = |p: &Path| match judge(p, svc) {
            Judged::Absent => Ok(false),
            Judged::File(_) => Ok(true),
            Judged::Refused(w) => Err(w.to_string()),
        };
        let read = |p: &Path, cap: usize| match judge(p, svc) {
            Judged::File(s) => read_seen(&s, cap + 1).ok().filter(|b| b.len() <= cap),
            _ => None,
        };
        crate::sums::list_signature_with(list, keys, still_gives, &look, &read).map(|(o, _)| o)
    }

    fn windows(&self, p: &Path) -> (crate::authenticode::Verdict, Option<crate::hash::FileStamp>) {
        use crate::authenticode::Verdict;
        let s = match judge_kept(p, self.svc) {
            Judged::File(s) => s,
            Judged::Absent => return (Verdict::Error("not_found".into()), None),
            Judged::Refused(w) => return (Verdict::Error(w.into()), None),
        };
        let file = match s.open() {
            Ok(f) => f,
            Err("changed") => return (Verdict::Error(crate::authenticode::CHANGED.into()), None),
            Err(w) => return (Verdict::Error(w.into()), None),
        };
        // A program file (PE) is read by Windows through the handle: checked through the one
        // opened through its folder, nothing by name. Any other kind (an MSI, a
        // script) Windows reads by path: checked as the window checks it, on the walked path, its
        // name held for the check (`authenticode::check`); a mapped drive's file too.
        let (v, on) = if matches!(s.place, Place::Walked(_)) && crate::authenticode::is_pe(&file) {
            crate::authenticode::check_handle(&s.path(), &file)
        } else {
            drop(file);
            crate::authenticode::check(&s.path())
        };
        // The answer only for the very file the guard saw.
        match (v, on) {
            (v, Some(on)) if on.id.id_bytes() == s.entry.id => (v, Some(on)),
            (_, Some(_)) => (Verdict::Error(crate::authenticode::CHANGED.into()), None),
            (v, None) => (v, None),
        }
    }

    fn pass(&self, p: &Path, exact_name: Option<&str>, algos: &[Algo], sig: Option<&str>, keys: &[Key], cancel: &AtomicBool) -> crate::inspect::Pass {
        let seen = judge_kept(p, self.svc);
        let mut hash = |tap: Option<crate::hash::Tap<'_>>| match &seen {
            Judged::File(s) => hash_seen(s, algos, tap, cancel).map(|(h, _)| h),
            Judged::Absent => Err(HashError::Io("not_found".into())),
            Judged::Refused(w) => Err(HashError::Io((*w).into())),
        };
        crate::inspect::pass_with(&mut hash, exact_name, sig, keys)
    }

    fn list(&self, dir: &Path, leave: &[String], _listed: Option<&expected::Sums>, cancel: &AtomicBool) -> Result<crate::sums::Listing, String> {
        let t = tree(dir, leave, cancel, self.svc)?;
        let mut listed = self.listed.lock().unwrap_or_else(|e| e.into_inner());
        for f in &t.listing.files {
            if let Some(e) = t.entries.get(&f.rel) {
                listed.insert(f.path.clone(), e.clone());
            }
        }
        Ok(t.listing)
    }

    /// One listed file hashed: once per run for a file and an algorithm (the table keyed by its
    /// path and the stamp its listing gave), judged and read with one walk (`judge_kept`), and a
    /// file that is no longer what its listing saw is changed. Past `ROWS_MAX` rows: not checked.
    fn hash(&self, path: &Path, algo: Algo, cancel: &AtomicBool) -> Result<Result<crate::hash::Hashed, HashError>, crate::cli::Unhashed> {
        if self.rows.fetch_add(1, Ordering::Relaxed) >= ROWS_MAX {
            self.capped.store(true, Ordering::Relaxed);
            return Err(crate::cli::Unhashed::NotChecked);
        }
        let stamp = self.listed.lock().unwrap_or_else(|e| e.into_inner()).get(path).map(|e| (e.id, e.size, e.modified));
        let key: HashKey = (path.to_path_buf(), stamp, algo);
        if let Some(r) = self.hashed.lock().unwrap_or_else(|e| e.into_inner()).get(&key) {
            return Ok(r.clone());
        }
        let r = match judge_kept(path, self.svc) {
            Judged::File(s) if stamp.is_some_and(|st| st != (s.entry.id, s.entry.size, s.entry.modified)) => Err(HashError::Changed),
            Judged::File(s) => hash_seen(&s, &[algo], None, cancel).map(|(h, _)| h),
            Judged::Absent => Err(HashError::Io("not_found".into())),
            Judged::Refused(w) => return Err(crate::cli::Unhashed::Refused(w.into())),
        };
        if !matches!(r, Err(HashError::Cancelled)) {
            self.hashed.lock().unwrap_or_else(|e| e.into_inner()).insert(key, r.clone());
        }
        Ok(r)
    }
}

/// `check`: each target as the window checks it.
fn check(a: &CheckArgs, svc: &Services, cancel: &AtomicBool, progress: &mut dyn FnMut(Progress)) -> Result<CheckReport, Failure> {
    let list = targets(a, svc)?;
    let t = trusted(svc);
    let reach = Guarded::new(svc);
    let mut budget = a.limit;
    let mut done = Progress { files_total: Some(0), bytes_total: Some(0), ..Progress::default() };
    let mut reports = Vec::new();
    // The deadline (--max): a watcher turns it, or a stop asked, into the one flag
    // the engine looks at between files and blocks; what is not looked at by then says so.
    let deadline = std::time::Instant::now() + a.max;
    let (cut, timed, over) = (AtomicBool::new(false), AtomicBool::new(false), AtomicBool::new(false));
    std::thread::scope(|sc| {
        sc.spawn(|| {
            while !over.load(Ordering::Relaxed) {
                if cancel.load(Ordering::Relaxed) {
                    cut.store(true, Ordering::Relaxed);
                }
                if std::time::Instant::now() >= deadline {
                    timed.store(true, Ordering::Relaxed);
                    cut.store(true, Ordering::Relaxed);
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        });
        for (target, given) in &list {
            // Stopped (a background check's stop, or the deadline): what is not looked at yet says
            // so, never left out.
            // A stop may precede the watcher's first poll or arrive between two small files.
            let stopped = cut.load(Ordering::Relaxed) || cancel.load(Ordering::Relaxed);
            let r = match target {
                Target::Folder(c) if stopped => TargetR::Folder(FolderR { folder: shown(c), verdict: VerdictR::new(2, "stopped"), detail: None }),
                Target::File(c) if stopped => TargetR::File(Box::new(FileR::not_read(c, "stopped", None))),
                Target::Folder(c) => folder_report(c, a, &t, &mut budget, svc, &reach, &cut, progress, &mut done),
                Target::File(c) => file_or_list(c, a, &t, &mut budget, svc, &reach, &cut, progress, &mut done),
            };
            reports.push((r, said_name(given)));
        }
        over.store(true, Ordering::Relaxed);
    });
    let cancelled = timed.load(Ordering::Relaxed) && reports.iter().any(|(r, _)| r.verdict().reason == "stopped" || matches!(r, TargetR::List(l) if l.stopped));
    let rows_capped = reach.capped.load(Ordering::Relaxed);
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
        cancelled,
        rows_capped,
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
fn folder_report(c: &Checked, a: &CheckArgs, t: &Trusted, budget: &mut usize, svc: &Services, reach: &Guarded, cancel: &AtomicBool, progress: &mut dyn FnMut(Progress), done: &mut Progress) -> TargetR {
    match crate::sums::folder_sums_with(c.as_path(), &|p, hint| probe_at(p, hint, svc)) {
        Ok((Some((list, s)), _)) => list_report(c, &list, &s, a, t, budget, svc, reach, cancel, progress, done),
        Ok((None, why)) => TargetR::Folder(FolderR { folder: shown(c), verdict: VerdictR::new(2, "no_list"), detail: why.map(|w| clean(&w, DETAIL_CAP)) }),
        Err(why) => TargetR::Folder(FolderR { folder: shown(c), verdict: VerdictR::new(2, "list_unreadable"), detail: Some(clean(&why, DETAIL_CAP)) }),
    }
}

/// A file: a checksum list (no `--expect`): the file it is for, or every file it names; else the
/// file itself, as `VibeVerify.exe --check` decides it.
#[allow(clippy::too_many_arguments)]
fn file_or_list(c: &Checked, a: &CheckArgs, t: &Trusted, budget: &mut usize, svc: &Services, reach: &Guarded, cancel: &AtomicBool, progress: &mut dyn FnMut(Progress), done: &mut Progress) -> TargetR {
    let p = c.as_path();
    let name = p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    if a.expect.is_none()
        && let Some(kind) = crate::sums::sums_kind(&name)
        && let Ok(s) = read_sums_at(p, kind, svc)
    {
        if let Some((file, e)) = companion_of(c, &s, svc) {
            return file_report(&file, Some((Expected { algo: e.algo, hex: e.hex }, Source::File(p.to_path_buf()))), a, t, svc, reach, cancel, progress, done);
        }
        if s.entries.iter().any(|e| !e.name.is_empty())
            && let Some(dir) = c.parent()
        {
            return list_report(&dir, p, &s, a, t, budget, svc, reach, cancel, progress, done);
        }
    }
    file_report(c, a.expect.clone().map(|e| (e, Source::Argument)), a, t, svc, reach, cancel, progress, done)
}

/// The one file a checksum list is for, as `sums::companion` finds it, but every path built from
/// the list goes through the path rule (and must stay in the list's folder) before it is looked
/// at: `x.iso.sha256` holding a bare hash is for `x.iso`; a list of one line for the file it
/// names, when that file is there and every line of the list could be read.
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
        [e] if s.skipped_count == 0 => (dir.as_path().join(crate::sums::safe_rel(&e.name).ok()?), e),
        _ => return None,
    };
    let c = guard::check_path(&file, &svc.cwd, svc).ok()?;
    // Inside the list's folder, and a plain file there as the guard judges it (a link named so,
    // a junction on the way that leads elsewhere, an odd name, an error: never read; the list is
    // then checked as a list, and its row says so).
    if !guard::inside_by_text(c.as_path(), &[dir.as_path().to_path_buf()]) || !matches!(judge(c.as_path(), svc), Judged::File(_)) {
        return None;
    }
    Some((c, e.clone()))
}

/// One file's checks (`cli::file_facts`), as a target.
#[allow(clippy::too_many_arguments)]
fn file_report(c: &Checked, expected: Option<(Expected, Source)>, a: &CheckArgs, t: &Trusted, svc: &Services, reach: &Guarded, cancel: &AtomicBool, progress: &mut dyn FnMut(Progress), done: &mut Progress) -> TargetR {
    // The file and every file the engine reads beside it, judged first (a target was
    // judged already, the one file a checksum list is for is judged here); then
    // every read goes through the guard (`Guarded`).
    let (size, barred) = match judge(c.as_path(), svc) {
        Judged::File(s) => (s.entry.size, None),
        Judged::Absent => (0, Some("not_found")),
        Judged::Refused(w) => (0, Some(w)),
    };
    done.files_total = done.files_total.map(|n| n + 1);
    done.bytes_total = done.bytes_total.map(|n| n + size);
    progress(*done);
    let barred = barred.or_else(|| {
        beside_file(c.as_path()).iter().find_map(|p| match judge(p, svc) {
            Judged::Refused(w) => Some(w),
            Judged::Absent | Judged::File(_) => None,
        })
    });
    let r = match barred {
        Some("not_found") => FileR::not_read(c, "unreadable", Some("not_found")),
        Some("changed") => FileR::not_read(c, "changed", None),
        Some(w) => FileR::not_read(c, "refused", Some(w)),
        None => match crate::cli::file_facts_by(reach, c.as_path(), expected, &t.keys, &a.algos, cancel) {
            Ok(f) => file_r(c, &f, a.private),
            Err(why) if why == "changed" => FileR::not_read(c, "changed", None),
            Err(why) => FileR::not_read(c, "unreadable", Some(&why)),
        },
    };
    done.files_done += 1;
    done.bytes_done += r.size;
    progress(*done);
    TargetR::File(Box::new(r))
}

/// A checksum list's check (`cli::list_facts`), as a target, every file reached through the guard
/// (`Guarded`): the folder listed folder by folder (`tree`), each file the list names judged
/// (`judge`) and read in parts through its folder's handle, or a refused row with the guard's word
/// and never opened.
#[allow(clippy::too_many_arguments)]
fn list_report(dir: &Checked, list: &Path, s: &expected::Sums, _a: &CheckArgs, t: &Trusted, budget: &mut usize, _svc: &Services, reach: &Guarded, cancel: &AtomicBool, progress: &mut dyn FnMut(Progress), done: &mut Progress) -> TargetR {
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
    match crate::cli::list_facts(reach, dir.as_path(), list, s, &t.keys, false, cancel, &mut step) {
        Err(_) if cancel.load(Ordering::Relaxed) => TargetR::List(Box::new(ListR::stopped(list_shown, shown(dir), s, budget))),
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

    /// Its reason is one a target of this kind gives with this code: what the writer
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
    /// The check stopped at its time limit (--max): what was not looked at by then says so.
    #[serde(default)]
    cancelled: bool,
    /// The row cap (`ROWS_MAX`) was reached: the rows past it were not checked.
    #[serde(default)]
    rows_capped: bool,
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
            // The engine's "changed since it was read; check it again" (a list read twice): a code.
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
    // an `@` is dropped.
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
        // The engine's words that tell a person what to do become code words.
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
    /// Listed files never looked at (stopped, the deadline, the row cap); an older run file has none.
    #[serde(default)]
    not_checked: u64,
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
    /// A stop while listing the folder leaves every parsed entry unchecked.
    fn stopped(list: String, folder: String, s: &expected::Sums, budget: &mut usize) -> ListR {
        let (bad_lines, bad_lines_total) = bad_lines(s);
        let items_total = s.entries.len() as u64;
        let items: Vec<_> = s.entries.iter().take(*budget).map(|e| ItemR { path: clean(&e.name, PATH_CAP), state: "not_checked".into(), detail: None }).collect();
        *budget -= items.len();
        ListR {
            list: capped_path(&list),
            folder,
            counts: Counts { matched: 0, mismatch: 0, missing: 0, not_listed: 0, unreadable: 0, refused: 0, bad_lines: bad_lines_total, not_checked: items_total },
            bad_lines,
            bad_lines_total,
            items,
            items_total,
            signature: None,
            stopped: true,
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
            "counts" => obj! { "matched" => c.matched, "mismatch" => c.mismatch, "missing" => c.missing, "not_listed" => c.not_listed, "unreadable" => c.unreadable, "refused" => c.refused, "bad_lines" => c.bad_lines, "not_checked" => c.not_checked },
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
                ItemState::NotChecked => ("not_checked", None),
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
        counts: Counts { matched: f.matched as u64, mismatch: f.mismatch as u64, missing: f.missing as u64, not_listed: f.not_listed as u64, unreadable: f.unreadable as u64, refused: f.refused as u64, bad_lines: bad_total, not_checked: f.not_checked as u64 },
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
    /// Cut off by its own limits (`--max`, the row cap): what it found is kept, and this error said
    /// beside it, by a background check too. A check stopped by `stop` is no error.
    fn partial(&self) -> Option<Failure> {
        (self.cancelled || self.rows_capped).then(|| Failure::new("partial", "The check stopped at its time limit or row cap; the result holds what it found by then."))
    }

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
                ("cancelled", J::from(self.cancelled)),
                ("rows_capped", J::from(self.rows_capped)),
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
                    if c.not_checked > 0 {
                        s.push_str(&format!(" {} not checked.", c.not_checked));
                    }
                }
                s
            }
            all => {
                let n = |code: u8| all.iter().filter(|t| t.verdict().code == code).count();
                format!("{} targets checked: {} verified, {} failed, {} intact but not verified, {} with nothing to check against.", all.len(), n(0), n(1), n(3), n(2))
            }
        };
        if self.cancelled {
            s.push_str(" It stopped at its time limit (--max): what was not looked at by then is not checked.");
        }
        if self.rows_capped {
            s.push_str(" It reached its row cap: the rows past it are not checked.");
        }
        if self.keys_unreadable {
            s.push_str(" prefs.json could not be read, so keys added in the window are not known.");
        }
        s
    }
}

// ---------- cert ----------

/// What `cert` was asked beyond its file: `--password-stdin`, `--online`.
#[derive(Clone, Copy, Debug)]
struct CertAsk {
    password: bool,
    online: bool,
}

/// The most of a PFX password read from standard input, in bytes.
const PASSWORD_CAP: usize = 4096;

fn cert(file: &OsStr, key: Option<&OsStr>, ask: CertAsk, call: &Call, svc: &Services) -> Outcome<J> {
    match cert_read(file, key, ask, call, svc) {
        Ok(o) => o,
        Err(f) => Outcome::fail(f),
    }
}

/// A PFX password from standard input (`--password-stdin`): one line, its line end dropped, at
/// most 1024 characters; wiped from memory when dropped. Never an argument, never shown.
fn password_from_stdin(svc: &Services) -> Result<zeroize::Zeroizing<String>, Failure> {
    let b = (svc.stdin)(PASSWORD_CAP).map_err(|e| Failure::new("io", "No password could be read from standard input.").with_detail(clean(&e, DETAIL_CAP)))?;
    let text = std::str::from_utf8(&b).map_err(|_| Failure::new("usage", "--password-stdin read something that is not text."))?;
    let line = text.split(['\r', '\n']).next().unwrap_or("");
    if line.is_empty() {
        return Err(Failure::new("usage", "--password-stdin read an empty line; the password goes on standard input."));
    }
    if b.len() > PASSWORD_CAP || line.chars().count() > 1024 {
        return Err(Failure::new("usage", "--password-stdin takes a password of at most 1024 characters."));
    }
    Ok(zeroize::Zeroizing::new(line.to_string()))
}

/// A certificate or key file through the path rule, looked at and read (at most 4 MB; the bytes
/// are wiped once used, as in the window).
fn cert_bytes(given: &OsStr, what: &str, svc: &Services) -> Result<(Checked, zeroize::Zeroizing<Vec<u8>>), Failure> {
    let c = rule(given, what, svc)?;
    if look(&c, given, what, svc)? == guard::Probe::Folder {
        return Err(Failure::refused(format!("The {what} path is a folder, not a file."), "is_folder").with_path(Path::new(given)));
    }
    // Judged by the guard (its folder walked, the file looked at as itself: never a link, a
    // device, an odd name or an online-only file, whose reading would download it), then read
    // through its folder's handle, never by its name.
    let p = Path::new(given);
    let too_big = || Failure::refused(format!("The {what} is larger than a certificate file can be (4 MB), so it was not read."), "too_big").with_path(p);
    let s = match judge(c.as_path(), svc) {
        Judged::File(s) => s,
        Judged::Absent => return Err(Failure::new("not_found", format!("There is nothing at the {what} path.")).with_path(p)),
        Judged::Refused(w @ "online_only") => return Err(Failure::refused(format!("The {what} is not on this PC (online only), so it was not read."), w).with_path(p)),
        Judged::Refused(w) => return Err(guard_failure(w, &format!("The {what} path is a link, a device or not a regular file, so it was not read."), &format!("The {what} could not be read."), p)),
    };
    if s.entry.size > crate::cert::MAX_BYTES {
        return Err(too_big());
    }
    let b = read_seen(&s, crate::cert::MAX_BYTES as usize + 1).map_err(|w| guard_failure(w, &format!("The {what} path is a link, a device or not a regular file, so it was not read."), &format!("The {what} could not be read."), p))?;
    if b.len() as u64 > crate::cert::MAX_BYTES {
        return Err(too_big());
    }
    Ok((c, zeroize::Zeroizing::new(b)))
}

fn cert_read(file: &OsStr, key: Option<&OsStr>, ask: CertAsk, call: &Call, svc: &Services) -> Result<Outcome<J>, Failure> {
    use crate::cert::{self, Kind, Pfx};
    // The password first, from standard input only (never argv: other processes,
    // logs and shell history see that), then the file.
    let password = if ask.password { Some(password_from_stdin(svc)?) } else { None };
    let (_, bytes) = cert_bytes(file, "file", svc)?;
    // As the window: the empty password first; the one given only when that leaves the PFX locked
    // (a PFX with no password opens either way).
    let mut ins = cert::inspect(&bytes, None);
    if ins.pfx == Pfx::Locked
        && let Some(pw) = password.as_deref()
    {
        ins = cert::inspect(&bytes, Some(pw.as_str()));
    }
    drop(bytes);
    drop(password);
    let name = said_name(file);
    if ins.pfx == Pfx::Locked || ins.pfx == Pfx::WrongPassword {
        let r = J::result(format!("{name}: a PFX file protected by a password; it was not opened."), vec![("format", J::from("PFX")), ("pfx", J::from("locked"))]);
        let f = if ins.pfx == Pfx::WrongPassword {
            Failure::refused("The password given did not open this PFX file (one without an integrity check cannot tell a wrong password from damage).", "wrong_password")
        } else {
            Failure::refused("This PFX file is protected by a password, and none was given.", "needs_password")
        };
        return Ok(Outcome { result: Some(r), error: Some(f.with_path(Path::new(file))) });
    }
    // A key file to compare with (Match a key… in the window).
    let mut key_notes: Vec<String> = Vec::new();
    if let Some(k) = key {
        let (_, kb) = cert_bytes(k, "--key", svc)?;
        let ki = cert::inspect(&kb, None);
        drop(kb);
        if ki.pfx != Pfx::No {
            return Err(Failure::refused("The --key file is a PFX, which holds its own key, so it was not compared.", "key_file_pfx").with_path(Path::new(k)));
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
        // Offline, unless --online: then as the window's Look online (`cert_online`: Windows may
        // fetch from the addresses the certificate names).
        e.chain = Some(match &chainer {
            Some(ch) => (svc.chain)(ch, &e.der, ask.online),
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
            "online" => c.online,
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
    /// digits `.tmp`: what a killed writer can leave behind).
    temp_skipped: u64,
    /// An existing SHA256SUMS was replaced (`--replace`). Absent in a run file from before it.
    #[serde(default)]
    replaced: bool,
}

impl SumsReport {
    fn valid(&self) -> bool {
        text_ok(&self.file, PATH_CAP) && text_ok(&self.folder, PATH_CAP)
    }

    fn json(&self) -> J {
        let size = crate::time::size(self.bytes);
        J::result(
            format!("SHA256SUMS {}: {} file{} ({size}).", if self.replaced { "replaced" } else { "written" }, self.files, if self.files == 1 { "" } else { "s" }),
            vec![("file", J::from(self.file.as_str())), ("folder", J::from(self.folder.as_str())), ("files", J::from(self.files)), ("bytes", J::from(self.bytes)), ("temp_skipped", J::from(self.temp_skipped)), ("replaced", J::from(self.replaced))],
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
fn sums(a: &SumsArgs, svc: &Services, cancel: &AtomicBool, progress: &mut dyn FnMut(Progress)) -> Result<SumsReport, Failure> {
    let folder = a.folder.as_os_str();
    let given = Path::new(folder);
    let (dir, target, old) = sums_precheck(folder, a.replace, svc)?;
    let online = svc.online.load(Ordering::SeqCst);
    let leave = crate::sums::own_files("SHA256SUMS");
    let Tree { listing, entries } = match tree(dir.as_path(), &leave, cancel, svc) {
        Ok(l) => l,
        Err(_) if cancel.load(Ordering::Relaxed) => return Err(Failure::new("stopped", "The run was stopped before every file was hashed, so no SHA256SUMS was written.")),
        Err(why) if why.starts_with("More than") => return Err(Failure::refused("The folder holds more than 200 000 files, so no SHA256SUMS was written.", "too_many").with_path(given)),
        Err(why) => return Err(Failure::new("io", "The folder could not be listed, so no SHA256SUMS was written.").with_path(given).with_detail(clean(&why, DETAIL_CAP))),
    };
    if !listing.skipped.is_empty() {
        let paths = listing.skipped.iter().map(|(rel, _)| capped_path(rel)).collect();
        return Err(with_paths(Failure::refused("Some items could not be listed (links, unreadable folders, names a list cannot spell), so no SHA256SUMS was written.", "skipped").with_path(given), paths));
    }
    // The guard's own temporary files never go into a list; every other file must be
    // a plain file on this PC before it is read: a file link or an online-only placeholder in the
    // folder (as its listing says, or the tests' stand-in) is refused, never followed or
    // downloaded; each file is judged by the guard again as it is read.
    let all = listing.files.len();
    let files: Vec<&crate::sums::Listed> = listing.files.iter().filter(|f| !guard_temp(&f.rel)).collect();
    let temp_skipped = (all - files.len()) as u64;
    // An online-only file is read only when the caller asked (--download-online, as the window
    // reads it); a link never is.
    let link_or_cloud = |f: &crate::sums::Listed| {
        entries.get(&f.rel).is_some_and(|e| e.is_link() || (e.is_placeholder() && !online)) || guard::check_path(&f.path, &svc.cwd, svc).map_or(true, |c| (svc.plain)(&c).is_some())
    };
    let skipped = |barred: Vec<String>| with_paths(Failure::refused("Some files are links or not on this PC (online only), so no SHA256SUMS was written.", "skipped").with_path(given), barred);
    let barred: Vec<String> = files.iter().filter(|f| link_or_cloud(f)).map(|f| capped_path(&f.rel)).collect();
    if !barred.is_empty() {
        return Err(skipped(barred));
    }
    let total_bytes: u64 = files.iter().map(|f| f.size).sum();
    let mut at = Progress { files_done: 0, files_total: Some(files.len() as u64), bytes_done: 0, bytes_total: Some(total_bytes) };
    progress(at);
    let mut lines: Vec<(String, String)> = Vec::new();
    let mut hashed: Vec<(String, guard::Stamp)> = Vec::new();
    let (mut failed, mut moved, mut barred): (Vec<String>, Vec<String>, Vec<String>) = Default::default();
    for f in &files {
        // Judged by the guard and read in parts through its folder's handle; the
        // stamp of what was read is what the folder is compared with before writing.
        let r = match judge(&f.path, svc) {
            Judged::File(s) => hash_seen(&s, &[Algo::Sha256], None, cancel),
            Judged::Absent => Err(HashError::Changed),
            Judged::Refused(_) => {
                barred.push(capped_path(&f.rel));
                continue;
            }
        };
        match r {
            Err(HashError::Cancelled) => return Err(Failure::new("stopped", "The run was stopped before every file was hashed, so no SHA256SUMS was written.")),
            Ok((h, st)) => {
                lines.push((h.get(Algo::Sha256).unwrap_or_default().to_string(), f.rel.clone()));
                hashed.push((f.rel.clone(), st));
            }
            Err(HashError::Changed) => moved.push(capped_path(&f.rel)),
            Err(_) => failed.push(capped_path(&f.rel)),
        }
        at.files_done += 1;
        at.bytes_done += f.size;
        progress(at);
    }
    if !barred.is_empty() {
        return Err(skipped(barred));
    }
    if !moved.is_empty() {
        return Err(with_paths(Failure::new("changed", "Some files changed while they were hashed, so no SHA256SUMS was written.").with_state("changed_while_reading").with_path(given), moved));
    }
    if !failed.is_empty() {
        return Err(with_paths(Failure::new("io", "Some files could not be read, so no SHA256SUMS was written.").with_state("unreadable").with_path(given), failed));
    }
    // What was hashed is a plan, not a fact: the folder is looked at again right before writing.
    match changed_since(dir.as_path(), &hashed, svc) {
        Ok(0) => {}
        Ok(_) => return Err(Failure::new("changed", "Files changed after they were hashed, so no SHA256SUMS was written.").with_state("changed_since").with_path(given)),
        Err(why) => return Err(Failure::new("io", "The folder could not be looked at again, so no SHA256SUMS was written.").with_path(given).with_detail(clean(&why, DETAIL_CAP))),
    }
    let body = crate::sums::render(&lines);
    // --replace (the window's confirmed Replace): only the SHA256SUMS seen when sums
    // began, the same file by identity, is replaced; one gone since is simply not there to replace;
    // one changed or swapped is left alone.
    let replace = match old {
        None => false,
        Some(id) => match judge(target.as_path(), svc) {
            Judged::File(s) if s.entry.id == id => true,
            Judged::Absent => false,
            _ => return Err(Failure::new("changed", "SHA256SUMS changed since sums began, so it was not replaced.").with_state("changed_since").with_path(&target.shown())),
        },
    };
    guard::write_output(&target, body.as_bytes(), replace, &protected(svc)).map_err(|e| core::write_failure(&APP, "SHA256SUMS", &target.shown(), e))?;
    Ok(SumsReport { file: shown(&target), folder: shown(&dir), files: lines.len() as u64, bytes: total_bytes, temp_skipped, replaced: replace })
}

/// What `sums` judges before any work, also before a background sums starts: the
/// folder through the path rule and there, not online only, no checksum list at its top (one
/// mechanism: check it instead), and the output rule on its SHA256SUMS (not protected, nothing of
/// that name there: sums never replaces a file, unless `replace`). The folder, its SHA256SUMS path
/// and, with `replace`, the identity of the SHA256SUMS there now (None: none there).
fn sums_precheck(folder: &OsStr, replace: bool, svc: &Services) -> Result<(Checked, Checked, Option<[u8; 16]>), Failure> {
    let given = Path::new(folder);
    let dir = rule(folder, "folder", svc)?;
    // SHA256SUMS goes INTO this folder: one of VibeVerify's own folders off this PC (a profile on
    // a server, reached through a letter mapped to its share) is refused by its text alone, before
    // anything opens it. Core judges only output FILES (`off_pc_refusal`); this is a folder.
    if guard::inside_by_share_with(dir.as_path(), &off_pc(svc), &svc.drive_table) {
        return Err(Failure::refused("The folder path is inside VibeVerify's own folders, so no SHA256SUMS was written.", guard::Refusal::OwnFolder.word()).with_path(given));
    }
    if look(&dir, folder, "folder", svc)? != guard::Probe::Folder {
        return Err(Failure::refused("The folder path is a file, not a folder.", "not_a_folder").with_path(given));
    }
    folder_gate(&dir, given, "folder", svc)?;
    for p in beside_folder(dir.as_path()) {
        if let Judged::Refused(w) = judge(&p, svc) {
            return Err(guard_failure(w, "A checksum list's name at the folder's top is a link or not on this PC, so no SHA256SUMS was written.", "A checksum list's name at the folder's top could not be looked at, so no SHA256SUMS was written.", Path::new(&shown_engine(&p))));
        }
    }
    let target = guard::check_path(&dir.as_path().join("SHA256SUMS"), &svc.cwd, svc).map_err(|r| core::path_refusal(&APP, "folder", given, r))?;
    // With --replace, the SHA256SUMS there is the one being replaced: by identity, a plain file
    // (`beside_folder` above refused a link, a device or an online-only one).
    let old = match judge(target.as_path(), svc) {
        Judged::File(s) if replace && s.entry.id != [0; 16] => Some(s.entry.id),
        Judged::File(_) if replace => return Err(Failure::new("io", "Windows could not say which file SHA256SUMS is, so it was not replaced.").with_path(&target.shown())),
        _ => None,
    };
    // The probe of the lists at the top leaves out the SHA256SUMS being replaced.
    let probe = |p: &Path, hint: Option<Algo>| if old.is_some() && p.file_name().is_some_and(|n| n.eq_ignore_ascii_case("SHA256SUMS")) { crate::sums::Probe::Absent } else { probe_at(p, hint, svc) };
    match crate::sums::folder_sums_with(dir.as_path(), &probe) {
        Ok((Some(_), _)) => return Err(Failure::refused("The folder already has a checksum list at its top, so no SHA256SUMS was written.", "has_list").with_path(given)),
        Err(why) => return Err(Failure::refused("A checksum list at the folder's top could not be read, so no SHA256SUMS was written.", "list_unreadable").with_path(given).with_detail(clean(&why, DETAIL_CAP))),
        Ok((None, _)) => {}
    }
    guard::check_output(&target, &["SHA256SUMS"], old.is_some(), &protected(svc), &*svc.probe).map_err(|r| match r {
        guard::Refusal::Exists => Failure::refused("The folder already holds a file named SHA256SUMS, so no SHA256SUMS was written.", "exists").with_path(&target.shown()),
        r => core::file_refusal(&APP, "SHA256SUMS", &["SHA256SUMS"], &target.shown(), r),
    })?;
    Ok((dir, target, old))
}

/// A name like the guard's own temporary file: `~`, 12 hex digits, `.tmp` (its last part).
fn guard_temp(rel: &str) -> bool {
    let name = rel.rsplit('/').next().unwrap_or(rel);
    let b = name.as_bytes();
    b.len() == 17 && b[0] == b'~' && name[1..13].bytes().all(|c| c.is_ascii_hexdigit()) && name[13..].eq_ignore_ascii_case(".tmp")
}

/// How many of the hashed files (relative path, and the stamp of what was read: identity, size,
/// time) the folder no longer holds as they were: changed, gone, another file under the name, or
/// new beside them. The window's own rule (`changed_since`, private to the window's code), but no
/// file is opened again by its path: the folder is listed once more through the guard
/// (`tree`) and each file's entry in that listing compared with the stamp; a file whose identity
/// Windows cannot give counts as changed.
fn changed_since(root: &Path, hashed: &[(String, guard::Stamp)], svc: &Services) -> Result<usize, String> {
    let now = tree(root, &crate::sums::own_files("SHA256SUMS"), &AtomicBool::new(false), svc)?;
    if !now.listing.skipped.is_empty() {
        return Err(format!("{} item(s) could not be listed", now.listing.skipped.len()));
    }
    let mut was: std::collections::HashMap<&str, &guard::Stamp> = hashed.iter().map(|(r, at)| (r.as_str(), at)).collect();
    let mut changed = 0;
    for f in now.listing.files.iter().filter(|f| !guard_temp(&f.rel)) {
        // Its entry in the listing; on a mapped drive (listed by name, no entries) the file judged
        // as it is now (`mapped`: the guard's `open_input`).
        let now_entry = now.entries.get(&f.rel).cloned().or_else(|| match judge(&f.path, svc) {
            Judged::File(s) => Some(s.entry),
            _ => None,
        });
        let same = match (was.remove(f.rel.as_str()), now_entry) {
            (Some(at), Some(e)) => at.id != [0; 16] && at.id == e.id && at.size == e.size && at.modified == e.modified,
            _ => false,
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
        Job::Sums(a) => sums_precheck(&a.folder, a.replace, svc).map(|_| ()),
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
    svc.online.store(job.online(), Ordering::SeqCst);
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
            // file stopped nothing (the window's rule).
            let cut = matches!(a, Answer::Check(r) if r.targets.iter().any(|t| t.verdict().reason == "stopped" || matches!(t, TargetR::List(l) if l.stopped)));
            let partial = if let Answer::Check(r) = a { r.partial() } else { None };
            (if cut { RunState::Stopped } else { RunState::Done }, partial)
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
    // to what the writer writes: a path, Windows' or the engine's words, at most 50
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
/// (`cli_runs::settle`: only once no copy holds the run's lock): its file rewritten from its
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

fn runs(limit: usize, svc: &Services) -> Result<J, Failure> {
    let cfg = svc.runs_config();
    let mut going = 0;
    let host = RunHost { svc };
    // A runs folder that cannot be held as itself (a link) is refused, never listed as empty; one
    // that is not there is no runs.
    let listing = cli_runs::list_checked(&cfg, &host, limit, |id, file, run, held| {
        // A going run whose copy is gone is settled as it is listed (`settle_dead`: failed).
        let rewritten = run.stale(held) && run.pid.is_some() && matches!(settle_dead(&cfg, &host, id), Some(cli_runs::Settle::Rewritten(_)));
        let run = if rewritten { cli_runs::read_run(&cfg, &host, file).ok()? } else { run };
        let stale = run.stale(cli_runs::held(&cfg, id));
        let d = run_doc_of(&run.doc, &cfg).filter(|d| d.run.id == id)?;
        going += usize::from(run.going && !stale);
        Some(obj! { "id" => id, "file" => core::lossy_os(shown_place(file, svc).as_os_str()).0, "state" => d.state.word(), "stale" => stale, "command" => d.run.command, "summary" => d.summary() })
    })?;
    Ok(runs_result(listing, going))
}

/// `runs`' result from the listing. A listing that was `cut` (the runs folder held more entries
/// than one listing reads) saw only some of the runs: its total is at least that many, and the
/// runs it did not read may be newer, so the summary claims neither "no runs" nor "the newest".
fn runs_result(listing: cli_runs::Listing<J>, going: usize) -> J {
    let (rows, total, skipped, more, cut) = (listing.rows, listing.total, listing.skipped, listing.more, listing.cut);
    let s = if total == 1 { "" } else { "s" };
    let summary = match (total, rows.len(), cut) {
        (0, _, false) => "There are no runs.".to_string(),
        (0, _, true) => "The runs folder holds more entries than one listing reads, and none of those read is a run.".to_string(),
        (t, n, false) => format!("{t} run{s}; the newest {n} listed, {going} of them going on."),
        (t, n, true) => format!("At least {t} run{s}; the runs folder holds more entries than one listing reads, so the {n} listed may not be the newest, {going} of them going on."),
    };
    J::result(summary, vec![("runs", J::Arr(rows)), ("runs_total", J::from(total)), ("cut", J::from(cut)), ("more", J::from(more)), ("skipped", J::from(skipped))])
}
