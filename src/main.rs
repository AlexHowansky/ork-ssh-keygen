use base64ct::{Base64, Encoding};
use ed25519_dalek::SigningKey;
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::elliptic_curve::{BatchNormalize, Generate};
use p256::{ProjectivePoint, Scalar};
use rand::Rng;
use regex::Regex;
use ssh_key::private::{EcdsaKeypair, Ed25519Keypair};
use ssh_key::{Algorithm, EcdsaCurve, LineEnding, PrivateKey};
use std::env;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;

/// Fixed header of an `ssh-ed25519` public key blob: `u32(11) "ssh-ed25519" u32(32)`.
/// The 32-byte key follows, for 51 bytes total (a clean multiple of 3, so the base64
/// is exactly 68 chars with no padding).
const ED_PREFIX: &[u8] = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20";
const ED_BLOB: usize = 51;
const ED_B64: usize = 68;
/// Last 3-byte-aligned offset at or below `ED_PREFIX.len()` (19). Everything before it
/// is constant, so each candidate only re-encodes `blob[18..]` into `b64[24..]`.
const ED_FROM: usize = 18;

/// Fixed header of an `ecdsa-sha2-nistp256` blob: `u32(19) "ecdsa-sha2-nistp256"
/// u32(8) "nistp256" u32(65)`. The 65-byte SEC1 point follows, for 104 bytes total.
const EC_PREFIX: &[u8] =
    b"\x00\x00\x00\x13ecdsa-sha2-nistp256\x00\x00\x00\x08nistp256\x00\x00\x00\x41";
const EC_BLOB: usize = 104;
const EC_B64: usize = 140;
/// 39 is already 3-byte aligned, so the point starts exactly at base64 char 52.
const EC_FROM: usize = 39;

/// Ed25519 keys between progress reports, per thread.
const REPORT_EVERY: u64 = 100_000;

/// ECDSA keys between progress reports, per thread. The batched walk is ~15x
/// faster than Ed25519, so it reports 10x less often to keep stderr readable.
const EC_REPORT_EVERY: u64 = REPORT_EVERY * 10;

/// Steps before the ECDSA walk picks a fresh random starting scalar.
/// A multiple of `EC_BATCH`, so re-seeding always falls on a batch boundary.
const EC_RESEED_EVERY: u64 = 4_000_000;

/// Points converted to affine together by the ECDSA walk. One field inversion
/// (~250 field multiplications) is shared across the whole batch, at a cost of
/// about 3 extra multiplications per point. The point buffers live on the
/// worker's stack (~40 KiB at 256).
const EC_BATCH: usize = 256;
const _: () = assert!(EC_RESEED_EVERY.is_multiple_of(EC_BATCH as u64));

const USAGE: &str =
    "Usage: ork-ssh-keygen [-t ed25519|ecdsa] [-j N] [--overwrite] [--no-progress] <regex>";

fn usage() -> ! {
    eprintln!("{}", USAGE);
    std::process::exit(1);
}

fn help() -> ! {
    println!(
        "ork-ssh-keygen \u{2014} vanity SSH key generator

{}

Brute-forces SSH key pairs until the base64 body of the public key
matches <regex>.

Options:
  -t, --type <TYPE>   Key type: ed25519 (default) or ecdsa (NIST P-256)
  -j, --threads <N>   Worker threads (default: 75% of available cores)
      --overwrite     Replace existing output files instead of refusing
      --no-progress   Don't print running key counts to stderr
  -h, --help          Show this help

Output is written to id_ed25519 / id_ed25519.pub, or id_ecdsa /
id_ecdsa.pub for -t ecdsa, in the current directory. Existing files are left alone
and the run is refused unless --overwrite is given.

Examples:
  ork-ssh-keygen 'cafe'
  ork-ssh-keygen -t ecdsa -j 8 'AAAA.*d00d$'",
        USAGE
    );
    std::process::exit(0);
}

/// Maps a `-t` value to its algorithm and the base filename used for output.
fn key_type(name: &str) -> Option<(Algorithm, &'static str)> {
    match name.to_ascii_lowercase().as_str() {
        "ed25519" | "ssh-ed25519" => Some((Algorithm::Ed25519, "id_ed25519")),
        "ecdsa" | "nistp256" | "ecdsa-sha2-nistp256" => Some((
            Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP256,
            },
            "id_ecdsa",
        )),
        _ => None,
    }
}

/// Writes `data` to `path`. Without `overwrite` the file must not already exist;
/// `create_new` makes that check atomic with the open, so a file that appears
/// mid-search is still never clobbered. On Unix the file gets `mode`; it is
/// ignored elsewhere.
#[cfg_attr(not(unix), allow(unused_variables))]
fn write_key(path: &str, data: &[u8], mode: u32, overwrite: bool) -> std::io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true);
    if overwrite {
        options.create(true).truncate(true);
    } else {
        options.create_new(true);
    }
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, mode);
    let mut file = options.open(path)?;
    // `mode` only applies on creation; an overwritten file keeps its old
    // permissions, so set them before any key material is written.
    #[cfg(unix)]
    file.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(mode))?;
    file.write_all(data)
}

/// Progress bookkeeping shared with the other worker threads.
struct Progress<'a> {
    found: &'a AtomicBool,
    total: &'a AtomicU64,
    count: u64,
    reported: u64,
    /// Local keys between flushes to `total`.
    every: u64,
    /// Whether each flush prints the running total to stderr.
    print: bool,
}

impl<'a> Progress<'a> {
    fn new(found: &'a AtomicBool, total: &'a AtomicU64, every: u64, print: bool) -> Self {
        Progress {
            found,
            total,
            count: 0,
            reported: 0,
            every,
            print,
        }
    }

    /// Records `n` more candidates, flushing to the shared counter every
    /// `every` keys. A threshold rather than an exact multiple, since the ECDSA
    /// walk advances the count a whole batch at a time. The flush happens even
    /// when printing is off, so the final "Found after" total stays accurate.
    fn tick(&mut self, n: u64) {
        self.count += n;
        let delta = self.count - self.reported;
        if delta >= self.every {
            self.reported = self.count;
            let total = self.total.fetch_add(delta, Ordering::Relaxed) + delta;
            if self.print {
                eprintln!("{}", total);
            }
        }
    }

    /// Flushes the not-yet-reported remainder and returns the global total.
    fn finish(&self) -> u64 {
        let delta = self.count - self.reported;
        self.total.fetch_add(delta, Ordering::Relaxed) + delta
    }
}

/// Base64 is ASCII by construction, so this never fails.
fn as_str(bytes: &[u8]) -> &str {
    std::str::from_utf8(bytes).expect("base64 output is valid ASCII")
}

/// Ed25519 search. Every candidate costs a full SHA-512 plus a fixed-base scalar
/// multiplication: the OpenSSH format stores the 32-byte *seed* and derives the
/// signing scalar as SHA-512(seed), so there is no way to walk the scalar
/// incrementally and still have a seed to write out.
fn search_ed25519(re: &Regex, progress: &mut Progress) -> Option<PrivateKey> {
    let mut rng = rand::rng();
    let mut seed = [0u8; 32];

    let mut blob = [0u8; ED_BLOB];
    blob[..ED_PREFIX.len()].copy_from_slice(ED_PREFIX);
    let mut b64 = [0u8; ED_B64];
    Base64::encode(&blob, &mut b64).expect("base64 buffer sized for blob");

    loop {
        if progress.found.load(Ordering::Relaxed) {
            return None;
        }

        rng.fill_bytes(&mut seed);
        let verifying = SigningKey::from_bytes(&seed).verifying_key();
        blob[ED_PREFIX.len()..].copy_from_slice(verifying.as_bytes());
        // Only the tail changed; chars before ED_FROM * 4 / 3 are fixed by the prefix.
        Base64::encode(&blob[ED_FROM..], &mut b64[ED_FROM * 4 / 3..])
            .expect("base64 buffer sized for tail");

        progress.tick(1);
        if re.is_match(as_str(&b64)) {
            return Some(Ed25519Keypair::from_seed(&seed).into());
        }
    }
}

/// ECDSA P-256 search. Unlike Ed25519 the OpenSSH format stores the private scalar
/// directly, so consecutive candidates can be walked as d+1 / P+G — one point
/// addition each instead of a full scalar multiplication. The walk runs in
/// batches of `EC_BATCH` projective points, which `BatchNormalize` converts to
/// affine with a single shared field inversion (Montgomery's trick).
fn search_ecdsa(re: &Regex, progress: &mut Progress) -> Option<PrivateKey> {
    let mut rng = rand::rng();

    let mut blob = [0u8; EC_BLOB];
    blob[..EC_PREFIX.len()].copy_from_slice(EC_PREFIX);
    let mut b64 = [0u8; EC_B64];
    Base64::encode(&blob, &mut b64).expect("base64 buffer sized for blob");

    // Mixed (projective + affine) addition is cheaper than projective + projective.
    let generator = p256::AffinePoint::GENERATOR;
    let batch_step = Scalar::from(EC_BATCH as u64);

    // `scalar` is always the private key of `point`, the next point to be batched.
    let mut scalar = Scalar::ZERO;
    let mut point = ProjectivePoint::IDENTITY;
    let mut since_reseed = EC_RESEED_EVERY; // forces a seed on the first pass
    let mut batch = [ProjectivePoint::IDENTITY; EC_BATCH];

    loop {
        if progress.found.load(Ordering::Relaxed) {
            return None;
        }

        // Restart from a fresh random scalar periodically, so a run of related keys
        // stays short and the walk can never approach the group order.
        if since_reseed >= EC_RESEED_EVERY {
            scalar = *p256::NonZeroScalar::generate_from_rng(&mut rng).as_ref();
            point = ProjectivePoint::GENERATOR * scalar;
            since_reseed = 0;
        }

        // batch[i] is the public key of scalar + i.
        for slot in batch.iter_mut() {
            *slot = point;
            point += generator;
        }
        let affine = ProjectivePoint::batch_normalize(&batch);

        for (i, affine) in affine.iter().enumerate() {
            let encoded = affine.to_sec1_point(false);
            let bytes = encoded.as_bytes();
            if bytes.len() != EC_BLOB - EC_PREFIX.len() {
                continue; // identity; unreachable in practice
            }

            blob[EC_PREFIX.len()..].copy_from_slice(bytes);
            // Only the tail changed; chars before EC_FROM * 4 / 3 are fixed by the prefix.
            Base64::encode(&blob[EC_FROM..], &mut b64[EC_FROM * 4 / 3..])
                .expect("base64 buffer sized for tail");

            if re.is_match(as_str(&b64)) {
                progress.tick(i as u64 + 1);
                // from_bytes rejects zero and anything >= the group order, which is
                // the range check skipped by building the key from a raw scalar.
                let found = scalar + Scalar::from(i as u64);
                let secret = p256::SecretKey::from_bytes(&found.to_bytes())
                    .expect("walked scalar is a valid P-256 private key");
                return Some(
                    EcdsaKeypair::NistP256 {
                        public: encoded,
                        private: secret.into(),
                    }
                    .into(),
                );
            }
        }

        progress.tick(EC_BATCH as u64);
        scalar += batch_step;
        since_reseed += EC_BATCH as u64;
    }
}

fn main() {
    let mut type_arg: Option<String> = None;
    let mut threads_arg: Option<String> = None;
    let mut overwrite = false;
    let mut show_progress = true;
    let mut positional: Vec<String> = Vec::new();
    let mut args = env::args().skip(1);

    while let Some(arg) = args.next() {
        if let Some(value) = arg.strip_prefix("--type=") {
            type_arg = Some(value.to_string());
        } else if arg == "-t" || arg == "--type" {
            match args.next() {
                Some(value) => type_arg = Some(value),
                None => {
                    eprintln!("Missing value for {}", arg);
                    usage();
                }
            }
        } else if let Some(value) = arg.strip_prefix("--threads=") {
            threads_arg = Some(value.to_string());
        } else if arg == "-j" || arg == "--threads" {
            match args.next() {
                Some(value) => threads_arg = Some(value),
                None => {
                    eprintln!("Missing value for {}", arg);
                    usage();
                }
            }
        } else if arg == "--overwrite" {
            overwrite = true;
        } else if arg == "--no-progress" {
            show_progress = false;
        } else if arg == "-h" || arg == "--help" {
            help();
        } else if arg.starts_with('-') && arg != "-" {
            eprintln!("Unknown option: {}", arg);
            usage();
        } else {
            positional.push(arg);
        }
    }

    let (algorithm, key_name) = match type_arg {
        Some(name) => key_type(&name).unwrap_or_else(|| {
            eprintln!("Unknown key type: {}", name);
            usage();
        }),
        None => (Algorithm::Ed25519, "id_ed25519"),
    };

    let mut positional = positional.into_iter();
    let pattern = match positional.next() {
        Some(pattern) => pattern,
        None => usage(),
    };
    if positional.next().is_some() {
        eprintln!("Too many arguments");
        usage();
    }

    let default_threads = (thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(8)
        * 3)
        / 4;
    let num_threads: usize = match threads_arg {
        Some(value) => match value.parse() {
            Ok(n) if n > 0 => n,
            _ => {
                eprintln!("thread count must be a positive number, got: {}", value);
                usage();
            }
        },
        None => default_threads.max(1),
    };

    let pub_name = format!("{}.pub", key_name);

    // Refuse up front rather than after a search that may take hours.
    if !overwrite {
        for path in [key_name, pub_name.as_str()] {
            if Path::new(path).exists() {
                eprintln!("{} already exists; use --overwrite to replace it", path);
                std::process::exit(1);
            }
        }
    }

    eprintln!("Using {} threads", num_threads);

    // Validate regex before spawning threads
    Regex::new(&pattern).unwrap_or_else(|e| {
        eprintln!("Invalid regex: {}", e);
        std::process::exit(1);
    });

    let found = Arc::new(AtomicBool::new(false));
    let total_count = Arc::new(AtomicU64::new(0));

    let handles: Vec<_> = (0..num_threads)
        .map(|_| {
            let pattern = pattern.clone();
            let algorithm = algorithm.clone();
            let found = Arc::clone(&found);
            let total_count = Arc::clone(&total_count);

            thread::spawn(move || {
                let re = Regex::new(&pattern).unwrap();
                let ecdsa = matches!(
                    algorithm,
                    Algorithm::Ecdsa {
                        curve: EcdsaCurve::NistP256
                    }
                );
                let every = if ecdsa { EC_REPORT_EVERY } else { REPORT_EVERY };
                let mut progress = Progress::new(&found, &total_count, every, show_progress);

                let key = if ecdsa {
                    search_ecdsa(&re, &mut progress)
                } else {
                    search_ed25519(&re, &mut progress)
                }?;

                found.store(true, Ordering::Relaxed);
                Some((key, progress.finish()))
            })
        })
        .collect();

    for handle in handles {
        if let Some((private_key, total)) = handle.join().expect("thread panicked") {
            let private_openssh = private_key
                .to_openssh(LineEnding::LF)
                .expect("failed to serialize private key");
            let public_openssh = private_key
                .public_key()
                .to_openssh()
                .expect("failed to serialize public key");

            println!("Found after {} keys", total);
            println!("{}", public_openssh);

            for (path, data, mode) in [
                (key_name, private_openssh.as_bytes(), 0o600),
                (pub_name.as_str(), public_openssh.as_bytes(), 0o644),
            ] {
                if let Err(e) = write_key(path, data, mode, overwrite) {
                    eprintln!("failed to write {}: {}", path, e);
                    std::process::exit(1);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ssh_key::private::KeypairData;

    fn run_ecdsa(pattern: &str) -> (PrivateKey, u64) {
        let re = Regex::new(pattern).unwrap();
        let found = AtomicBool::new(false);
        let total = AtomicU64::new(0);
        let mut progress = Progress::new(&found, &total, REPORT_EVERY, false);
        let key = search_ecdsa(&re, &mut progress).expect("search returns a key");
        (key, progress.count)
    }

    /// Re-derives the public point from the stored private scalar and checks it
    /// against the stored public key, so a batch index off by one would fail.
    fn assert_consistent(key: &PrivateKey, pattern: &str) {
        let KeypairData::Ecdsa(EcdsaKeypair::NistP256 { public, private }) = key.key_data() else {
            panic!("expected a P-256 key");
        };
        let secret = p256::SecretKey::from_slice(private.as_ref()).unwrap();
        assert_eq!(
            secret.public_key().to_sec1_point(false).as_bytes(),
            public.as_bytes(),
            "public key does not match private scalar"
        );
        let openssh = key.public_key().to_openssh().unwrap();
        let b64 = openssh.split_whitespace().nth(1).unwrap();
        assert!(
            Regex::new(pattern).unwrap().is_match(b64),
            "{b64} !~ {pattern}"
        );
    }

    #[test]
    fn ecdsa_first_candidate() {
        let (key, count) = run_ecdsa("");
        assert_eq!(count, 1);
        assert_consistent(&key, "");
    }

    #[test]
    fn ecdsa_matches_inside_and_across_batches() {
        // ~1/64 and ~1/4096 per candidate: hits land at varying batch indices,
        // and the rarer pattern usually needs several batches.
        let mut saw_mid_batch = false;
        for pattern in ["^.{60}x", "^.{60}Zq", "^.{80}[ab]", "^.{70}Q.Q"] {
            for _ in 0..4 {
                let (key, count) = run_ecdsa(pattern);
                saw_mid_batch |= count % EC_BATCH as u64 != 1;
                assert_consistent(&key, pattern);
            }
        }
        assert!(saw_mid_batch);
    }

    #[test]
    fn ed25519_still_consistent() {
        let re = Regex::new("^.{40}x").unwrap();
        let found = AtomicBool::new(false);
        let total = AtomicU64::new(0);
        let mut progress = Progress::new(&found, &total, REPORT_EVERY, false);
        let key = search_ed25519(&re, &mut progress).unwrap();
        let openssh = key.public_key().to_openssh().unwrap();
        assert!(re.is_match(openssh.split_whitespace().nth(1).unwrap()));
    }

    #[test]
    fn progress_flushes_without_printing() {
        let found = AtomicBool::new(false);
        let total = AtomicU64::new(0);
        let mut progress = Progress::new(&found, &total, 1_000, false);
        for _ in 0..10 {
            progress.tick(256);
        }
        // 2560 keys: flushed at 1024 and 2048, remainder 512 still local.
        assert_eq!(total.load(Ordering::Relaxed), 2048);
        assert_eq!(progress.finish(), 2560);
    }
}
