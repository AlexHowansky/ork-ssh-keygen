# ork-ssh-keygen

Vanity SSH key generator. Brute-force generates SSH key pairs until the base64 portion of the public key matches a user-supplied regex pattern. Supports Ed25519 (default) and ECDSA (NIST P-256) keys.

## Usage

```
make
./target/release/ork-ssh-keygen [-t ed25519|ecdsa] [-j N] [--overwrite] [--no-progress] '<regex>'
```

### Arguments

| Argument | Required | Description |
|----------|----------|-------------|
| `regex` | Yes | Regex pattern to match against the base64 portion of the public key |
| `-t`, `--type <TYPE>` | No | Key type: `ed25519` (default) or `ecdsa` (NIST P-256). `ssh-ed25519`, `nistp256` and `ecdsa-sha2-nistp256` are accepted as aliases |
| `-j`, `--threads <N>` | No | Number of worker threads (defaults to 75% of available CPU cores) |
| `--overwrite` | No | Replace existing output files instead of refusing to run |
| `--no-progress` | No | Don't print the running key count to stderr |
| `-h`, `--help` | No | Show a help screen and exit |

Options that take a value also accept the `--option=value` form, e.g. `--type=ecdsa` or `--threads=4`.

> **Note:** the thread count used to be an optional second positional argument
> (`ork-ssh-keygen '<regex>' 4`). It is now given with `-j`/`--threads`, and
> extra positional arguments are rejected.

### Examples

Find a key containing "foo" anywhere in the base64:

```
% ./target/release/ork-ssh-keygen foo
Using 9 threads
Found after 142 keys
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIH6ty/f+9+Hu2ffooaZ81v0gdGBFdSLnmyfeNIqPoZ0/
```

Find a key ending with a specific case-insensitive suffix:

```
% ./target/release/ork-ssh-keygen '(?i)alex$'
Using 9 threads
Found after 73474 keys
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPgeFRunn8oK/wDkHcbPM7uMoxvfaNvRsyl6cwdValEX
```

Use 4 threads:

```
% ./target/release/ork-ssh-keygen -j 4 'bar$'
Using 4 threads
Found after 95981 keys
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMVmZ9wHfz60iILK+Ul0EE/yHed9qwuIuppvlby72bar
```

Generate an ECDSA key instead, replacing any existing `id_ecdsa` / `id_ecdsa.pub`:

```
% ./target/release/ork-ssh-keygen -t ecdsa --overwrite 'cafe'
```

### Anchored patterns differ per key type

The regex is matched against the whole base64 blob, which begins with a fixed prefix that depends on the key type:

- Ed25519: `AAAAC3NzaC1lZDI1NTE5AAAAI...`
- ECDSA: `AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABB...`

So a pattern anchored with `^` is not portable between types. For ECDSA keys, the character just before the trailing `=` can only take 16 of the 64 base64 values, so some `$`-anchored patterns can never match.

## Output

When a match is found, the key pair is written to the working directory. The file names depend on the key type:

| Type | Private key | Public key |
|------|-------------|------------|
| `ed25519` | `id_ed25519` | `id_ed25519.pub` |
| `ecdsa` | `id_ecdsa` | `id_ecdsa.pub` |

Both files are in OpenSSH format. On Unix the private key is written with mode `0600` and the public key with `0644`. The permissions are also applied when `--overwrite` replaces an existing file, so an old file's looser permissions are not inherited.

Existing keys are never clobbered by accident. Without `--overwrite`:

- the program checks for both output files before it starts and exits with an error if either exists, so you don't wait through a long search for nothing;
- the files are created exclusively when written, so a file that appears while the search is running is still not replaced (the write fails with an error instead).

The matching public key and total number of keys tested are printed to stdout. Progress updates (total keys tested) are printed to stderr roughly every 100k keys per thread for Ed25519, and every 1M keys per thread for ECDSA (which searches about 15x faster). Pass `--no-progress` to turn them off; the final count is still printed.

## Building

Requires [Rust](https://www.rust-lang.org/tools/install).

```
make build
```

This builds a native binary at `target/release/ork-ssh-keygen` and, if the MinGW
toolchain is available, cross-compiles a Windows binary at
`target/x86_64-pc-windows-gnu/release/ork-ssh-keygen.exe`. If MinGW is missing, the
Windows build is skipped with a warning and the native build still succeeds.

To enable the Windows build on Debian/Ubuntu:

```
sudo apt install gcc-mingw-w64-x86-64
rustup target add x86_64-pc-windows-gnu
```

Use `make linux` or `make windows` to build just one.

## How it works

Each thread independently searches for a matching key. When one is found, an `AtomicBool` flag signals all other threads to stop. Thread-local counters are periodically flushed to a shared atomic to minimize contention while still reporting progress.

The hot loops avoid per-candidate heap allocation. The public key blob's fixed header is written once into a stack buffer, and only the changing tail is base64-encoded for each candidate; the regex runs directly against that buffer.

- **Ed25519:** each candidate is a fresh random 32-byte seed. OpenSSH stores the seed and derives the signing scalar from it with SHA-512, so every candidate costs a SHA-512 plus a full scalar multiplication.
- **ECDSA:** OpenSSH stores the private scalar directly, so the search can walk keys incrementally: private key `d+1` has public key `P+G`. Each candidate costs a single point addition instead of a full scalar multiplication. Points are converted to their final (affine) form in batches of 256 using Montgomery's batch-inversion trick, so the expensive field inversion is paid once per batch rather than once per key. Each thread starts from its own random scalar and re-seeds every 4 million steps, so runs of related keys stay short.

## Performance considerations

The search is pure brute force. Short or common patterns will be found quickly, but the expected number of attempts grows exponentially with the length and specificity of the pattern. Case-insensitive patterns (e.g., `(?i)foo`) will match faster than case-sensitive ones since base64 output contains both upper and lowercase characters.

Thanks to the incremental, batched walk, ECDSA searches run roughly 15x faster than Ed25519 searches (about 970k vs 64k keys/s per thread on the development machine). If you don't specifically need an Ed25519 key, `-t ecdsa` will find long patterns sooner.
