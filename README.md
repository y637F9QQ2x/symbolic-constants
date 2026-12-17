# Symbolic Constants

A Binary Ninja plugin that shows integer constants as the names they stand for. Put the cursor on an
instruction with a constant, run **Name Constant...**, and choose from every known name with that value:
`0x80000002` becomes `HKEY_LOCAL_MACHINE`, `0xc0000022` becomes `STATUS_ACCESS_DENIED`, and `2` as the second
argument of `socket` becomes `SOCK_DGRAM`. It is the workflow of Ghidra's Set Equate and IDA Pro's "Use standard
symbolic constant", built on Binary Ninja's own per-operand enumeration display.

Binary Ninja's Select Enum dialog shows a constant as a member of an enumeration that is in the view. The
names Symbolic Constants adds are the `#define` constants, which no enumeration holds, and it searches them in
one list together with the other sources of names:

- **#define constants.** A bundled, offline set of integer constants of Windows (the win32metadata constants
  that are in no enumeration: `HKEY_*`, `INFINITE`, `DLL_PROCESS_*`, `SC_MANAGER_*`, `SERVICE_*`, `STATUS_*`,
  `EXCEPTION_*`, `WM_*`, `CRYPT_*`, `PROV_*`, `CSIDL_*`, `INTERNET_*`, `HTTP_*`, `WINHTTP_*`, socket `SO_*` and
  `SOL_*`) and Linux (musl's headers, with values per architecture: `PROT_*`, `MAP_*`, `MADV_*`, `O_*`, `AT_*`,
  `F_*`, `SEEK_*`, errno, signals, `SA_*`, `AF_*`, `SOCK_*`, `IPPROTO_*`, `SOL_*`, `SO_*`, `MSG_*`, `SHUT_*`,
  `TCP_*`, `IP_*`, `CLONE_*`, `PR_*`, `PTRACE_*`, `MS_*`, `S_I*`, `W*` options, `RLIMIT_*`, `FUTEX_*`,
  `EPOLL*`, `EPOLL_CTL_*`, `IN_*`, `RTLD_*` and `POLL*`).
- **Your own headers.** Import #define Constants from Header... turns the integer `#define` lines of a C header
  into enumerations.
- **Enumerations** already in the view, and those of the view's type libraries (a chosen one is imported).

A name is applied to one operand, to every matching operand of the function, of a selection or of the program.
An Equates table lists the names in use, and Remove Equate puts the previous displays back.

The list of names is ranked, because one value can have thousands of names: first the families the surrounding
call expects (argument 0 of `RegOpenKeyExW` takes `HKEY_*`, `socket` takes `AF_*`, `SOCK_*` and `IPPROTO_*`,
`mmap` takes `PROT_*` and `MAP_*`, `epoll_ctl` takes `EPOLL_CTL_*`; on Windows the type-library enumerations
such as `ALG_ID` for `CryptCreateHash` count too), then the families you used recently in this view, then the
view's enumerations, the type libraries, the bundled set of the view's operating system and architecture, and
imported headers. The list is filterable as you type.

## Installation

Install it from the Extension Manager (**Plugins > Manage Extensions**), or clone this repository into your
Binary Ninja user plugins folder. It needs Binary Ninja 6.0 or later and no other packages.

## Usage

Every command is in **Plugins > Symbolic Constants**. All of them run in the background with Cancel, one at a
time per view, and the changes of one command are one undo step.

- **Plugins > Symbolic Constants > Name Constant...** (on an instruction): lists the integer operands at the
  cursor (several on one line, memory displacements such as `[rbp-0x8]`, and the constants of the High Level IL
  statement there, which can come from an earlier instruction such as the `mov` that loaded a call argument).
  Then it lists every known name of the chosen value; the entry at the top, **Type a name...**, takes any C
  identifier (an unknown one becomes a name of the family `USER`). Last, choose where to apply it: **This
  operand**, **Every matching operand in this function** or **Every matching operand in the program**, and
  whether to **Replace existing constant displays**.
- **Plugins > Symbolic Constants > Name Constant in Selection...** (on a selection): lists the values of the
  selected code, most frequent first (a value is counted at its operand's width, so a 4-byte `-1` is one value
  whichever way the instruction encodes it), then works like Name Constant... for **Every matching operand in
  the selection** or in the program.
- **Plugins > Symbolic Constants > Look Up Value...**: asks for a value (decimal, `0x` hexadecimal, negative,
  C suffixes such as `UL` are fine) and shows every name it has in a report. It changes nothing.
- **Plugins > Symbolic Constants > Show Equates Table**: every name applied in this view with its value,
  family, enumeration, the number of operands it was applied to, how many of them still show it (an Undo can
  remove a display while the record stays) and links to up to five of them.
- **Plugins > Symbolic Constants > Remove Equate...**: choose a name; every operand that still shows it gets its
  previous display back. When the stored record cannot be read (for example after a newer version wrote it),
  the other commands change nothing, and this command offers (in the user interface) to discard it and keeps a
  copy under `symbolic_constants.state.corrupt`.
- **Plugins > Symbolic Constants > Import #define Constants from Header...**: choose a header and, optionally,
  name prefixes to keep (comma-separated). Every integer `#define` becomes a member of an enumeration named
  `<FAMILY>_DEFINES_<bits>`, where the family is the part of the name up to its first `_` (`HKEY` for
  `HKEY_LOCAL_MACHINE`; names without one go to `HEADER_<file name>`). The report lists the enumerations and
  every reason a definition was skipped.

### How a name is shown

Binary Ninja shows an operand as a name through an enumeration display, so every name lives in a small
enumeration per family and operand width, such as `HKEY_DEFINES_64` (8-byte operands, so its member is
`0xffffffff80000002`) or `WM_DEFINES_32`. When that name is taken by another type, by an enumeration of another
width, or by one that holds the name with another value or the value under another name, the next free name
`..._2` to `..._16` is used, so your own types are never changed and every value of an enumeration shows one
name. Names chosen from an enumeration already in the view use that enumeration when its width fits. The
enumerations are ordinary types: Select Enum and the type views list them too.

The applied names, the operands they were applied to (with the display each operand had before) and the
recently used families are stored in the view under `symbolic_constants.state`, so they are saved with the
database and follow a rebase of the view.

## Settings

All settings are under **Settings > Symbolic Constants**.

| Key | Title | Default | Meaning |
|---|---|---|---|
| `symbolic_constants.bundledSets` | Bundled constant sets | `auto` | Which bundled constants are searched: `auto` (the view's operating system, Windows or Linux), `all` (every set; other operating systems are listed last), `windows`, `linux` or `none`. |
| `symbolic_constants.typeLibraries` | Search type library enumerations | on | Also search the enumerations of the view's type libraries that are not imported yet. |
| `symbolic_constants.maxCandidates` | Names listed | 300 | The most names the list of a value shows (20 to 5000). |
| `symbolic_constants.overwrite` | Replace existing constant displays | off | The default of the checkbox that lets a command replace a display set before (hexadecimal, character, another enumeration). Displays this plugin set are always replaced. |
| `symbolic_constants.showReport` | Show report | on | Show a Markdown report after a command (headless runs write it to the log). |

## Limitations

- The bundled sets cover Windows and Linux. On macOS, FreeBSD and unknown platforms no bundled set is searched
  unless **Bundled constant sets** is `all`, `windows` or `linux`; the view's and the type libraries'
  enumerations and imported headers work everywhere.
- The Windows set holds the families listed above and only constants that are in no win32metadata
  enumeration; enumeration members (for example `SW_SHOW` or `MEM_COMMIT`) come from Binary Ninja's type
  libraries. Three `STATUS_*` codes whose win32metadata values differ from the Windows SDK's `ntstatus.h` are
  left out (listed in `symbolic_constants/data/PROVENANCE.md`).
- The Linux values are musl's, for x86_64, i386, aarch64, arm, mips, mips64, powerpc, powerpc64, riscv64, s390x
  and loongarch64; other architectures get only the values that are the same everywhere. Where C libraries
  differ, the musl value is listed: `O_LARGEFILE` (glibc uses 0 on 64-bit targets), `O_ACCMODE`, and on
  32-bit targets `SO_RCVTIMEO`, `SO_SNDTIMEO` and `SO_TIMESTAMP*` (musl uses 64-bit time there). `SIGRTMIN` and
  `SIGRTMAX` are not included.
- Names made of several flags (`PROT_READ|PROT_WRITE`) are not offered: an enumeration display shows one member
  per operand, and whether Binary Ninja renders an OR of members has not been confirmed yet.
- A constant that analysis folded into an expression, and that is no operand of any instruction, cannot be
  shown as a name; the command says so and changes nothing.
- The High Level IL constants of a call are offered through the address and operand index their tokens carry,
  as the Binary Ninja API documents for integer displays; this has not been tried in a licensed Binary Ninja's
  user interface yet. The constants of the instruction itself are always offered too, and when exactly one
  operand of that instruction holds the value, **This operand** sets the display for both, so the name shows
  in the disassembly and in the IL views. The function and program scopes find the operands in the
  disassembly.
- Header import reads `#define` and `#undef` and ignores `#if`: the earliest definition of a name wins and later
  different ones are counted as conflicts. Macros that use `#` or `##`, variadic macros, `sizeof`, floating
  point and names reserved for the implementation (`_Name`, `__name`) are skipped with a reason. Casts use a
  built-in table of type widths per data model (the view's platform decides between ILP32, LP64 and LLP64); a
  cast to an unknown type keeps the value, except that `(NAME) + 1` and `(NAME) - 1` with an unknown `NAME` are
  read as a cast only when `NAME` is spelled like a type (`..._t`, `..._T`, `..._type`), and are otherwise
  skipped as an unknown identifier (`NAME` may be a macro of another header). Headers larger than 16 MiB,
  definition bodies longer than 8 KiB and expansions of more than 4096 tokens are refused or skipped with a
  reason, and one header may use a fixed budget of expansion work; the import can be cancelled at any time.
- The program scope stops at 100,000 matching operands and changes nothing then ("narrow the scope"). A
  selection lists at most 500 values; when it holds more than 100,000 operands, the chosen value is looked up
  again in the selection, and if that also passes the limit, nothing is changed.
- The function, selection and program scopes read the text of every instruction of the functions they cover
  through the Python API, which takes a while on large programs; the scan shows its progress and can be
  cancelled.
- Type libraries are read once per session and set of libraries; the view's own types are read at every
  command. A type library or an enumeration that cannot be read (for example headless, without a license that
  allows it, or an enumeration of an unusual width) is skipped with one log line, and the others are still
  searched. When the type libraries hold more than 32,768 enumerations or 500,000 members, the rest is not
  searched (logged once).

## Prior art

Symbolic Constants brings a familiar workflow to Binary Ninja, and its design comes from these projects. With thanks to:

- Binary Ninja's own **Select Enum** dialog (Vector 35) shows a constant as a member of an enumeration that is already in the view and can create a new one. Related requests are discussed in Vector35/binaryninja-api [#3923](https://github.com/Vector35/binaryninja-api/issues/3923), [#5069](https://github.com/Vector35/binaryninja-api/issues/5069), [#6066](https://github.com/Vector35/binaryninja-api/issues/6066), [#6420](https://github.com/Vector35/binaryninja-api/issues/6420) and [#7949](https://github.com/Vector35/binaryninja-api/issues/7949). The enumerations Symbolic Constants defines are ordinary view types, so Select Enum lists them as well.
- [Auto Enum](https://github.com/junron/auto-enum) by Lam Jun Rong (junron), MIT license, applies enumerations automatically to the arguments of standard Linux and Windows functions in IDA Pro and Binary Ninja. Symbolic Constants is interactive: you choose a name for any constant you point at. The two can be used together.
- [idamagnum](https://github.com/lucasg/idamagnum) by lucasg, MIT license, looks up an unknown constant from IDA Pro in the online [MagnumDB](https://www.magnumdb.com) service by Simon Mourier. [r2magnum](https://github.com/securisec/r2magnum) by securisec, GNU GPL v3, does the same for radare2. Symbolic Constants works offline, from bundled data and your own headers.
- [FLARE IDA](https://github.com/mandiant/flare-ida) by Mandiant, Apache-2.0, names constants passed to Windows API functions in IDA Pro (MSDN annotations).
- IDA Pro's "Use standard symbolic constant" (Hex-Rays) and [Ghidra](https://github.com/NationalSecurityAgency/ghidra)'s Set Equate and Equates Table (National Security Agency, Apache-2.0) define the experience this plugin follows: one list of names for a value, the location, selection and program scopes, and a table of the names in use.
- [header-query](https://github.com/interruptlabs/header_query_bn) by Interrupt Labs (no license file published) imports types and function prototypes from C headers into Binary Ninja. Import #define Constants from Header... adds the object-like macros of a header as enumerations.
- [Annotate Functions](https://github.com/bkerler/annotate) by bkerler, MIT license, adds comments with the names of API arguments in Binary Ninja. Symbolic Constants names the constant values themselves.

No code from these projects is used; this implementation follows the public Binary Ninja Python API documentation and the C preprocessor rules of the ISO C standard. The bundled values were generated by this repository's own tool from Microsoft's win32metadata (MIT) and from musl libc (MIT), see [License](#license). Symbolic Constants is not affiliated with or endorsed by Vector 35, Hex-Rays, the National Security Agency, Microsoft, Mandiant, Interrupt Labs, MagnumDB or the authors named above.

## Development

The plugin's logic lives in `symbolic_constants/core/` (standard library only); `bn_adapter.py` and
`plugin.py` are the modules that use Binary Ninja. The tests run without Binary Ninja against a stand-in
of its API in `tests/fake_binaryninja/`:

```
python -m pip install pytest "coverage[toml]"
python -m coverage run -m pytest tests/ -v
python -m coverage report
```

`tools/gen_constants.py` regenerates the bundled data from a local `Windows.Win32.winmd` and an unpacked musl
release (it is never imported by the plugin); `symbolic_constants/data/PROVENANCE.md` records the sources,
their checksums and the command.

Optional environment variables of the tests:

| Variable | Effect |
|---|---|
| `BN_PYTHON_API` | Directory containing a Binary Ninja installation's `binaryninja/` Python package; `tests/test_api_conformance.py` compares the stand-in and the plugin's calls with it (it also looks in the usual install folders and is skipped when none is found). |
| `SYMBOLIC_CONSTANTS_HEADERS` | Directory of real C headers (a Windows SDK `Include/<version>` folder or `/usr/include`); `tests/test_real_headers.py` parses them and compares the names they share with the bundled values. |
| `SYMBOLIC_CONSTANTS_FUZZ` | Number of mutations per parser in `tests/test_core_fuzz.py` (default and minimum 2000). |
| `SYMBOLIC_CONSTANTS_PERF` | Set to `1` to also assert the CPU-time bound in `tests/test_core_fuzz.py` (off by default, since it depends on the machine; the per-input work caps are always checked). |

## License

Third-party notices:

- The bundled Windows values come from Microsoft's win32metadata (MIT): `symbolic_constants/data/LICENSE-win32metadata.txt`.
- The bundled Linux values come from musl libc (MIT, Copyright Rich Felker, et al.): `symbolic_constants/data/LICENSE-musl.txt`.
- Their sources and checksums: `symbolic_constants/data/PROVENANCE.md`.
- The release workflow is a copy of Vector 35's sample plugin workflow (MIT): `.github/PROVENANCE.md`.
- The test stand-in repeats names of the Binary Ninja Python API (MIT, Copyright (c) 2015-2026 Vector 35 Inc): `tests/fake_binaryninja/PROVENANCE.md`.

MIT, see [LICENSE](LICENSE).
