# Provenance of the bundled data

The plugin ships one data file and the license notices of its two sources:

| File | Contents |
|---|---|
| `constants.json.gz` | the bundled constant families (names and integer values only, no code or text) |
| `LICENSE-win32metadata.txt` | the MIT notice of win32metadata, the source of the Windows families |
| `LICENSE-musl.txt` | the MIT notice of musl, the source of the Linux families |

## Sources

- Windows: `Windows.Win32.winmd` of win32metadata 63.0.31
  (<https://github.com/microsoft/win32metadata>), SHA-256
  `97d24cf1a9dc3e50782bbf1dba0952bf6a025fa583d8b3ae6c5ef713b463c869`, taken from
  the `windows-bindgen` 0.66.0 crate published by Microsoft on crates.io
  (<https://crates.io/crates/windows-bindgen>, member `default/Windows.Win32.winmd`,
  crate SHA-256 `81b7ec123a4eadd44d1f44f76804316b477b2537abed9a2ab950b3c54afa1fcf`,
  identical to the registry's checksum). The crate's `default/readme.md` states
  that the `.winmd` files in that folder "are licensed via MIT or Apache-2.0";
  this project uses the data under the MIT license (`LICENSE-win32metadata.txt`).
  The same file and crate are the source of the data of the suite's COM GUID
  Resolver plugin.
- Linux: the headers of musl 1.2.5 (<https://musl.libc.org/releases/musl-1.2.5.tar.gz>,
  SHA-256 `a9a118bbe84d8764da0ea0d28b3ab3fae8477fc7e4085d90102b8596fc7c75e4`),
  MIT license (`LICENSE-musl.txt`). Only `include/`, `arch/<arch>/bits/`,
  `arch/generic/bits/` and the internal `src/internal/futex.h` were read.

Both sources were checked on 2026-12-16.

## How the file was produced

Generated on 2026-12-16 with Python 3.14.6 by this repository's
`tools/gen_constants.py` (it reads local files only; no network, no other
program):

```
python tools/gen_constants.py --winmd Windows.Win32.winmd --musl musl-1.2.5 \
    --out symbolic_constants/data/constants.json.gz
```

Running it twice on the same input produced byte-identical files.

- Windows: the tool reads the ECMA-335 `Constant`, `Field` and `TypeDef`
  tables. Of the 78028 integer constants that belong to
  no enumeration (win32metadata's enumerations are already in Binary
  Ninja's type libraries), it keeps those whose names match the families
  below. The `SO` and `SOL` families keep only names declared in the
  `Windows.Win32.Networking.WinSock` and `Windows.Win32.Devices.Bluetooth`
  namespaces, so the GDI text flags of `Windows.Win32.Devices.Display` that
  share the `SO_` prefix (`SO_VERTICAL`, `SO_DXDY`...) are not listed as
  socket options. There is no `CALG` family: the algorithm identifiers
  (`CALG_MD5`...) are members of win32metadata's `ALG_ID` enumeration, which
  Binary Ninja's type libraries hold. No `SupportedArchitectureAttribute`
  applies to the kept constants, so they carry no architecture tags. Three
  codes are left out because their win32metadata values differ from
  `ntstatus.h` of the Windows SDK (10.0.26100 and 10.0.28000):
  `STATUS_VOLUME_UPGRADE_NOT_NEEDED`, `STATUS_VOLUME_UPGRADE_PENDING` and
  `STATUS_INVALID_CONFIG_VALUE`.
- Linux: for each of x86_64, i386, aarch64, arm, mips, mips64, powerpc,
  powerpc64, riscv64, s390x and loongarch64, the entry headers are
  preprocessed as a compiler would for that architecture (includes,
  `#if`/`#ifdef` with the architecture's `alltypes.h.in` definitions and a
  `_GNU_SOURCE` build) and the macros are evaluated by the plugin's own
  `core/defines.py` under the architecture's data model. A name with the
  same value on every architecture is stored once; the others carry
  architecture tags. The `STAT` family takes the permission bits
  (`S_IRUSR`...) from `fcntl.h`, which defines them before `sys/stat.h` does.
  `SIGRTMIN` and `SIGRTMAX` are function calls in musl and are not included.
- Budget: at most 64 KiB compressed; families are dropped by priority when
  it is exceeded. Dropped for this file: none.

## The file

- `constants.json.gz`: 58030 bytes, SHA-256
  `da5c6477b4e002c86483567d4bbd5d1294aa03642284c12d5d50a660c65bfe16`.
- Decompressed JSON document: 259738 bytes, SHA-256
  `eb3795de391de22edf8935065e0a20f72855db6a115c34ffa6eac630076907b8`.
- 6304 constants in 48 families:

| OS | Family | Title | Names | Entries | With architecture tags | Flags |
|---|---|---|---|---|---|---|
| linux | `AF` | Address families (AF_*) | 48 | 48 | 0 | no |
| linux | `AT` | *at() flags (AT_*) | 12 | 12 | 0 | yes |
| linux | `CLONE` | clone flags (CLONE_*) | 25 | 25 | 0 | yes |
| linux | `EPOLL` | epoll events and flags (EPOLL*) | 18 | 19 | 2 | yes |
| linux | `EPOLL_CTL` | epoll_ctl operations (EPOLL_CTL_*) | 3 | 3 | 0 | no |
| linux | `ERRNO` | errno values (E*) | 134 | 220 | 171 | no |
| linux | `F` | fcntl commands (F_*) | 51 | 67 | 24 | no |
| linux | `FUTEX` | futex operations (FUTEX_*) | 12 | 12 | 0 | no |
| linux | `IN` | inotify events (IN_*) | 27 | 28 | 2 | yes |
| linux | `IP` | IP options (IP_*) | 50 | 50 | 0 | no |
| linux | `IPPROTO` | IP protocols (IPPROTO_*) | 35 | 35 | 0 | no |
| linux | `MADV` | madvise advice (MADV_*) | 21 | 21 | 1 | no |
| linux | `MAP` | mmap flags (MAP_*) | 36 | 50 | 28 | yes |
| linux | `MS` | mount flags (MS_*) | 33 | 33 | 0 | yes |
| linux | `MSG` | send/recv flags (MSG_*) | 21 | 21 | 0 | yes |
| linux | `O` | open flags (O_*) | 26 | 45 | 34 | yes |
| linux | `POLL` | poll events (POLL*) | 12 | 14 | 4 | yes |
| linux | `PR` | prctl options (PR_*) | 132 | 133 | 2 | no |
| linux | `PROT` | Memory protection (PROT_*) | 9 | 9 | 3 | yes |
| linux | `PTRACE` | ptrace requests and options (PTRACE_*) | 101 | 106 | 47 | no |
| linux | `RLIMIT` | Resource limits (RLIMIT_*) | 17 | 22 | 10 | no |
| linux | `RTLD` | dlopen flags and handles (RTLD_*) | 9 | 10 | 2 | yes |
| linux | `SA` | sigaction flags (SA_*) | 12 | 14 | 5 | yes |
| linux | `SEEK` | lseek whence (SEEK_*) | 5 | 5 | 0 | no |
| linux | `SHUT` | shutdown how (SHUT_*) | 3 | 3 | 0 | no |
| linux | `SIG` | Signal numbers (SIG*) | 35 | 55 | 42 | no |
| linux | `SO` | Socket options (SO_*) | 65 | 98 | 58 | no |
| linux | `SOCK` | Socket types (SOCK_*) | 9 | 12 | 6 | no |
| linux | `SOL` | Socket option levels (SOL_*) | 28 | 29 | 2 | no |
| linux | `STAT` | File mode bits (S_I*) | 26 | 26 | 0 | yes |
| linux | `TCP` | TCP options (TCP_*) | 56 | 56 | 0 | no |
| linux | `WAIT` | waitpid options (W*) | 6 | 6 | 0 | yes |
| windows | `CRYPT` | CryptoAPI flags (CRYPT_*) | 319 | 319 | 0 | yes |
| windows | `CSIDL` | Shell folder ids (CSIDL_*) | 64 | 64 | 0 | no |
| windows | `DLL` | DllMain reasons (DLL_PROCESS_*, DLL_THREAD_*) | 4 | 4 | 0 | no |
| windows | `EXCEPTION` | Exception codes and flags (EXCEPTION_*) | 39 | 39 | 0 | no |
| windows | `HKEY` | Predefined registry keys (HKEY_*) | 10 | 10 | 0 | no |
| windows | `HTTP` | HTTP query and status constants (HTTP_*) | 301 | 301 | 0 | no |
| windows | `INTERNET` | WinINet constants (INTERNET_*) | 409 | 409 | 0 | no |
| windows | `PROV` | Cryptographic provider types (PROV_*) | 23 | 23 | 0 | no |
| windows | `SC_MANAGER` | Service control manager access rights (SC_MANAGER_*) | 7 | 7 | 0 | yes |
| windows | `SERVICE` | Service constants (SERVICE_*) | 224 | 224 | 0 | no |
| windows | `SO` | Windows socket options (SO_*) | 57 | 57 | 0 | no |
| windows | `SOL` | Windows socket levels (SOL_*) | 7 | 7 | 0 | no |
| windows | `STATUS` | NTSTATUS codes (STATUS_*) | 2723 | 2723 | 0 | no |
| windows | `WAIT` | Wait timeout INFINITE | 1 | 1 | 0 | no |
| windows | `WINHTTP` | WinHTTP constants (WINHTTP_*) | 431 | 431 | 0 | no |
| windows | `WM` | Window messages (WM_*) | 398 | 398 | 0 | no |

## Notes on the values

- The Linux values are musl's. Where C libraries differ, the bundled value
  is musl's: on 32-bit architectures musl uses a 64-bit `time_t`, so
  `SO_RCVTIMEO`, `SO_SNDTIMEO` and `SO_TIMESTAMP*` are the kernel's 64-bit
  time variants there; `O_LARGEFILE` is the kernel's flag value on 64-bit
  architectures, where glibc defines it as 0; and musl's `O_ACCMODE`
  includes `O_SEARCH`.
- Windows `HKEY_*` and `STATUS_*` values are stored as win32metadata stores
  them (signed 32-bit); the plugin also matches their sign-extended form in
  64-bit operands.
