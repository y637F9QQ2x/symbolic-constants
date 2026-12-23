# Symbolic Constants

A Binary Ninja plugin that shows integer constants as the names they stand for. Put the cursor on an
instruction with a constant, run **Name Constant...**, and choose from the known names with that value:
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

A name is applied to one operand, or to the matching operands of the function, of a selection or of the program
(found in the disassembly, see Limitations). An Equates table lists the names in use, and Remove Equate puts the
previous displays back.

The list of names is ranked, because one value can have thousands of names: first the families the surrounding
call expects (argument 0 of `RegOpenKeyExW` takes `HKEY_*`, `socket` takes `AF_*`, `SOCK_*` and `IPPROTO_*`,
`mmap` takes `PROT_*` and `MAP_*`, `epoll_ctl` takes `EPOLL_CTL_*`; on Windows the type-library enumerations
such as `ALG_ID` for `CryptCreateHash`, `PAGE_PROTECTION_FLAGS` for `VirtualAlloc` and `VirtualProtect`, or
`FILE_SHARE_MODE` for `CreateFile` count too; these hints use the win32metadata enumeration names, and one that
the view's type libraries do not carry under that name simply ranks nothing), then the families you used
recently in this view, then the view's enumerations, the type libraries, the bundled set of the view's operating system and architecture, and
imported headers. The list is filterable as you type.

## Installation

Install it from the Extension Manager (**Plugins > Manage Extensions**), or clone this repository into your
Binary Ninja user plugins folder. It needs Binary Ninja 6.0 or later and no other packages.

## Usage

Every command is in **Plugins > Symbolic Constants**:

| Command | What it does |
|---|---|
| Name Constant... | On an instruction: choose an integer operand at the cursor, a name for its value and where to apply it (this operand, the function or the program). |
| Name Constant in Selection... | The same for one of the values of the selected code (the selection or the program). |
| Look Up Value... | A report of the known names of a value you type and, for information, flag decompositions of it. It changes nothing. |
| Show Equates Table | The names applied in this view, how many operands each was applied to and how many still show it. |
| Remove Equate... | Choose a name; puts back the previous display of every operand that still shows it, and takes it out of the record. |
| Import #define Constants from Header... | Turns the integer `#define` lines of a C header into enumerations. |

What every command guarantees about cancelling, undo, reads that fail, read-back and the stored equates is in
[Safety, undo and read-back](#safety-undo-and-read-back). The details of each command follow.

- **Plugins > Symbolic Constants > Name Constant...** (on an instruction): lists the integer operands at the
  cursor (several on one line, memory displacements such as `[rbp-0x8]`, and the constants of the High Level IL
  statement there, which can come from an earlier instruction such as the `mov` that loaded a call argument).
  Then it lists the known names of the chosen value in rank order (at most **Names listed** of them); the entry
  at the top, **Type a name...**, takes any C identifier of at most 128 characters (one that is not in the list
  becomes a name of the family `USER`). Last, choose where to apply it: **This operand**, **Every matching
  operand in this function** or **Every matching operand in the program**, and whether to **Replace existing
  constant displays**. The two wider scopes leave memory displacements out, except the operand you chose. Binary
  Ninja keeps a display per function, so an operand that two functions hold is named, and counted, in each. It keys a
  display on the raw value of a token, and the disassembly and the High Level IL of one operand can carry two (a
  4-byte immediate and its sign-extended IL constant): the name is set for both, and the operand is counted once in its
  function, as applied when one of its displays was set and as already showing the name only when each of them shows
  it. An operand is found only from the tokens of its line before one that Binary Ninja cannot give: an operand's index
  is the number of separators before it, and whether it is a memory operand the brackets before it, so no operand at or
  after such a token is offered, changed or counted, and the line counts under Problems.
- **Plugins > Symbolic Constants > Name Constant in Selection...** (on a selection): lists the values of the
  selected code, most frequent first (a value is counted at its operand's width, so a 4-byte `-1` is one value
  whichever way the instruction encodes it; memory displacements are left out), then works like Name
  Constant... for **Every matching operand in the selection** or in the program. It reads the disassembly only,
  so its report has no count of the High Level IL constants that are not displayable.
- **Plugins > Symbolic Constants > Look Up Value...**: asks for a value (decimal, `0x` hexadecimal, negative,
  C suffixes such as `UL` are fine) and shows its names in a report, at most **Names listed** of them
  and how many more there are. It changes nothing. When a source of names was not searched in full (the bundled
  constants could not be loaded or are not searched for the view's platform, the view's platform or architecture,
  its enumerations or its type libraries could not be read, or a limit was reached), the report says so in a note,
  never says that no name has the value, and the number of names not listed reads "at least". For information, the
  report also lists a decomposition of the value into flags for each bundled flag family of the view's operating
  system that the greedy cover of this plugin decomposes exactly (`3` on Linux: `PROT_READ|PROT_WRITE`, among
  others), at most 8 of them, and says how many more there are (the log names their families). Each is one
  decomposition, and others may exist (flags whose masks overlap can allow several); a family whose members overlap
  may cover the value without being listed. A family with more than 4,096 members is not decomposed, and a note
  names it. Nor is the Windows `CRYPT_*` family, whose members are several unrelated flag sets under one prefix (an
  OR of an encoding type and a key flag has no meaning): when its members cover the value, a note says it was not
  decomposed. A decomposition leaves out the members that are no flag bit (masks such as `O_ACCMODE`, `dlinfo`
  requests such as `RTLD_DI_LINKMAP`, shift counts), takes one value of a multi-bit field (the access mode of
  `O_*`, the file type of `S_IF*`) and prefers the usual name to a legacy alias (`O_NONBLOCK`, not `O_NDELAY`). None
  is offered as a name (see Limitations).
- **Plugins > Symbolic Constants > Show Equates Table**: every name applied in this view with its value, family,
  enumeration (as it is named now, and as it was recorded when it was renamed since), the number of operands it was
  applied to (an operand two functions hold counts once in each, and an operand whose disassembly and IL displays the
  record holds counts once), how many of them still show it and links to the addresses of up to five of them. Every
  count over the stored equates, here and in Remove Equate..., is a count of operands, each one function's operand at
  one address: a site of a record written by an earlier version names no function, so it stands for the operand of
  every function of its architecture at its address and counts once for each, from a list of the functions there that
  the basic blocks confirm (when they do not, it counts once and the count reads "at least"). A name is tied to its
  enumeration by the type id the displays point to, which a rename keeps; a record written by an earlier version names
  the enumeration only: its type id is the one of the enumeration its operands' displays show holding the name alone
  for their value, also after a rename (the type that has the recorded name now is never taken for it). When every
  display that decides its operands was read and none is an enumeration display (the default display, hexadecimal and
  so on, or an enumeration that is no longer in the view), it shows nowhere: it counts 0, Remove Equate... takes it out
  of the record, and Name Constant... applies the name through the enumeration it chooses, which the record then ties
  the name to. When a display could not be read,
  or one shows an enumeration that does not hold the name alone for its value (it may be the name's own, edited since,
  or another one the user chose), or two enumerations show it, its type id is not known. An operand still shows the
  name when one of its displays shows the enumeration and the enumeration, as it is now, holds the name with the value
  of that display and no other member with that value (an Undo can remove a display while the record stays, and an
  edit of the enumeration can change what it shows). The count reads "at least" when Binary Ninja could not give the
  display of some of them (or which functions hold them, or the architecture of such a function), or when their
  enumeration cannot be read, now holds the value under another name too (the display shows one member per value, so
  it may show the other name) or holds the name at another width now. An answer that no function holds an operand
  counts only when the basic blocks there agree (each block's function read and known not to hold it). An enumeration
  that is no longer in the view (no type has its type id) shows nowhere (0); one whose type id is not known (see
  above) is never taken for a missing one, so its count reads "at least 0". When Binary Ninja cannot give the stored
  equates, the table says so instead of listing none; when it cannot give the image base, where the recorded operands
  are now is not known, so every count reads "at least 0" and a note says why. The table lists at most 2,000 equates
  and says how many more there are.
- **Plugins > Symbolic Constants > Remove Equate...**: choose a name; every operand whose display is still the name's
  enumeration gets its previous display back, in each function that holds it (the display that function had there
  before). Every operand is read before any display is restored, so restoring one never makes another read as no
  longer showing the name, and a display is restored once (one that two sites of the name stand for, a site of an
  earlier version beside one of the function, gets the display the function's own site kept). Where Binary Ninja
  cannot give which functions hold an operand, its display there, or the architecture of a function whose display there
  is the name's enumeration, the operand is left as it is there and stays recorded (also when its display was
  restored in another function), so running the command again retries it; an operand leaves the record only when its
  display was read, on a list of the functions there that the basic blocks confirm, or when no function holds it and
  the basic blocks there confirm that. When the type id of the name's enumeration is not known (a record of an earlier
  version whose operands' displays do not tell it, see Show Equates Table), nothing is changed and the name stays
  recorded with every operand. The report counts operands (an operand with two displays counts once) and counts these
  apart, and while some operands could not be told, the number of operands that no longer showed the name reads "at
  least". Its title says whether the name was removed or stays recorded, and it advises running the command again only
  when a read failed (what the view holds, such as two enumerations that show the name, a retry does not change). When
  the stored record cannot be read (for example after a newer version wrote it), the other commands
  change nothing, and this command offers (in the user interface) to discard it and keeps a copy under
  `symbolic_constants.state.corrupt`; it discards the record only while it is still the one it offered. A record that
  Binary Ninja cannot give at all is never offered for discarding: the command changes nothing and says so.
- **Plugins > Symbolic Constants > Import #define Constants from Header...**: choose a header and, optionally, name
  prefixes to keep (comma-separated). Each integer `#define` it can evaluate becomes a member of an enumeration named
  `<FAMILY>_DEFINES_<bits>`, where the family is the part of the name up to its first `_` after any leading ones
  (`HKEY` for `HKEY_LOCAL_MACHINE`; a name with no `_` between two other characters goes to `HEADER_<file name>`). An
  enumeration of that name and width that is already in the view (from an earlier import or Name Constant..., for
  example) is extended, by appending the names it lacks to it as the view holds it (its members keep exactly the
  values they store), only when it is unsigned, it has at least one member, every member of it has a name, it has no
  auto-numbered member, every member value of it fits its width as an unsigned number, it stays within 4,096 members,
  none of its members has one of the names with another value, and none of the names it does not hold yet has a value
  one of its members already holds; otherwise the next free name `..._2` to `..._16` is used (also when Binary Ninja
  cannot look the name up, and the type there is left unchanged). So an import never changes the name an operand
  shows: when the view's `WM_DEFINES_32` shows `WM_KEYDOWN` for `0x100`, a header that defines `WM_KEYFIRST` as
  `0x100` too goes to `WM_DEFINES_32_2`. Names of the header that share a value with each other stay together in one
  enumeration, and names the enumeration already holds with the same value are a re-import that changes nothing. Each
  enumeration is checked again on a fresh read right before it is changed: when it no longer qualifies or can no
  longer take the names, nothing is imported and the command says so; a member the user added since stays, and a name
  it holds by then with its value is not added again. The report says which enumerations were created or extended, and
  how many members each gained, from what was read back once the change was made, never from the plan. The report
  lists the enumerations (at most 200 of them, and how many more there are), the enumeration names passed over and
  why, and how many were skipped for each reason, each in the unit of its reason: a line whose code is too long to be
  read, or that holds bytes that could not be decoded, is a line, an unterminated comment a comment, and every other
  reason counts definitions, each `#define` directive once, as the header's number of macro definitions does (see
  Limitations). When no integer `#define` can be imported, the report says that none was found only when nothing that
  may be one was skipped for a limit of this plugin; otherwise the number of the header's integer constants reads "at
  least 0". What of the header could not be read or evaluated is recorded once, and every count of its content (its
  macro definitions, integer constants and families, and the names defined again with another value) reads "at least"
  for those reasons alone. The stored equates keep the names of up to 4,096 enumerations made by imports (they rank as
  header sources); an import that passes that number drops the oldest of them, which rank as the view's from then on,
  and the log warns and the report says so. An enumeration imported again counts as the newest. A definition whose
  value depends on what the view does not decide (the data model, from its address size and platform, or the signedness of plain `char`, from its platform and
  architecture; a raw view has neither, and Binary Ninja may not give them) is evaluated for every possibility and
  skipped with the reason when the values differ, so no value is written from a guess; the other definitions are
  imported.

### Safety, undo and read-back

Commands run in the background with Cancel, one at a time per
view, and the changes a command makes to the view's types and displays are one undo step. The stored equates are no
part of that step, since Binary Ninja's undo does not revert a view's metadata (see The stored equates and Undo). When
Binary Ninja cannot give a value of the view that a change depends on (the image base where the stored equates are
placed, the stored equates themselves, or a way to undo the change), the command changes nothing and says so. Every
change is read back once it is made: an operand's display, an enumeration (its type id, and its members, which must be
exactly the members it held before the change, unchanged and in order, followed by the new ones), an imported type and
the stored equates; and once every display is set, each enumeration the report counts an operand as showing the name
through is read back too and must be as the command read it when it decided on it. When a change does not read back as
made, or the stored equates changed while the command ran (another command or a script wrote them), every change of
the command is undone and it says why. The stored equates it wrote are written back first, as they were before the
command (the last one written first, each read back), and only then does Binary Ninja revert the command's changes of
types and displays; the revert is read back too: each display the command set is read, and one the revert did not take
back (Binary Ninja could not undo the step, or did nothing) is set again as the stored equates describe it, and each
type it defined, extended or imported is read back. When a stored document cannot be written back, it and the ones
written before it stay as the command wrote them (one of them may hold the one copy left of what failed), and the command's
changes of the view stay too, as one undo step, so that the view and the stored equates agree. The message then says
which changes stay and where to see what the stored equates hold, and it says that nothing was changed only when the
revert was read back. Every read of the view that Binary Ninja cannot give is listed in the log with how
often it failed in the command (a line logged before the command showed its report or a message says how often so far,
and is logged again at the end only when it failed again) and is never taken for a missing type, record or display: a
count it could change reads "at least", and no change of the view is made on it. Each fact a command decides on is
read once and carried from there: a function's start and architecture (whichever object Binary Ninja hands out for it,
while Binary Ninja can hash the function, which it does from its start, architecture and platform), the functions at
an address (kept for up to 4,096 addresses per command), the view's platform, architecture and address size, how the
chosen enumeration of a name stands to it, and the stored equates (read again only to make sure they did not change
before they are replaced). So no decision rests on two answers to one question. An answer that there is nothing (no
type of a name, no function at an address, no stored equates) frees a name, lets a recorded operand go or lets the
stored equates be written over only when a second, independent read agrees. The functions at an address count as all
the functions there only when the basic blocks there belong to exactly those functions (each block's function read and
told apart); otherwise an operand there may be missing, counts over it read "at least", and no recorded operand there
is taken out of the record on that listing. Binary Ninja keeps one function per platform at a start: two functions of
one command with the same start and architecture cannot be told apart, so their operands are treated like those of a
function whose start or architecture cannot be read (see How a name is shown).

### How a name is shown

Binary Ninja shows an operand as a name through an enumeration display, so every name lives in a small enumeration per
family and operand width, such as `HKEY_DEFINES_64` (8-byte operands, so its member is `0xffffffff80000002`) or
`WM_DEFINES_32`. An enumeration of that name is extended with the new member only when it has the operand's width, it
is unsigned, it has at least one member, every member of it has a name, it has no auto-numbered member, every member
value of it fits its width as an unsigned number, it stays within 4,096 members, none of its members has one of the
names with another value, and none of the names it does not hold yet has a value one of its members already holds
(with the one name of Name Constant...: no member of another name holds its value; every member counts, also one whose
name is never offered), so its other members stay exactly as they are and the value shows the chosen name. The new
member is appended to the enumeration as the view holds it when the change is made, after the enumeration is checked
again on that read and on the copy the member is appended to (every fact this rule decides on, its width, its
signedness and its members, is read from both, and when the two disagree the enumeration is left as it is): the values
its members store stay exactly as they are (Binary Ninja gives member values back
converted to the enumeration's width, so an enumeration is never defined again from what was read of it), and a member
the user added while the command ran stays; when the enumeration no longer qualifies then, nothing is applied at that
width and the report says so. The extended enumeration is read back and must hold exactly the members it held on that
read, unchanged and in order, followed by the new one, and show the name alone; otherwise every change of the command
is undone (see Usage). When that name is taken by another type or by an enumeration that does not qualify, or Binary
Ninja cannot look the name up (the type there, if any, is left unchanged), the next free name `..._2` to `..._16` is
used; when all of them are taken, nothing is applied for that operand width and the report says so. An enumeration
without members (C++ debug information holds such enumerations) does not qualify either and is left as it is, and
neither does one that Binary Ninja gives with a member that has no name, which is no answer it gives. A name is taken
for a free one only when Binary Ninja's two ways of looking a type up (by name and by type id) agree that no type has
it, the view's list of its types (read in full) does not hold it, and no recorded equate names it. Neither Name
Constant... nor Import #define Constants from Header... ever adds a member to an enumeration of the view under a new
name with a value one of its members already holds, so every name an operand shows now, including those of recorded
equates, keeps showing. Extending an enumeration can give a name to an operand that is displayed through it with a
value no member held before; no operand's shown name changes from one name to another.

Names chosen from an enumeration already in the view or in a type library use that enumeration when its width fits and
no other member of it has the same value; otherwise the family enumeration is used. Every member counts here, also one
whose name is not a C identifier of at most 128 characters and so is never offered. The enumeration is checked on the
type itself, by its type id (a type-library one once it is imported): when it is no longer there or cannot be read,
when it does not hold the name at the operand's width, or when another member of it has that value too, nothing is
applied for it and the report says so. A type-library enumeration that the view already holds (imported before, and
perhaps edited since) is used as the view holds it and not imported again, so an import never redefines a type of the
view; when Binary Ninja cannot tell whether the view holds it, nothing is imported and the report says so. Nor is a
type-library enumeration whose name the record holds names of imported again, also after the user renamed it: the
enumeration the record ties those names to (by its type id) is used as the view holds it; when it is no longer in the
view, nothing is applied for the name, and the report names the recorded names it is tied to and says to remove them
first with Remove Equate.... An operand counts as already
showing the name when its display is the chosen enumeration and that enumeration shows the name for the value, as it
is before the command or once the command has added the name to it, or when its display is another enumeration that
holds the name with that value at the operand's width and no other member with that value (its display is then left as
it is, and it is not counted as kept, whether or not Replace existing constant displays is ticked). The command adds
the name to that enumeration when another operand is to change at that width, or for such an operand alone when
Replace existing constant displays is ticked or the enumeration is the one of a recorded equate; otherwise nothing
changes at that width and the operand is kept as it is. How the chosen enumeration stands to the name is read once,
after the operands of its width (or before them, when an operand of another width read earlier shows it), and that one
read decides every operand and whether the enumeration is used. A name the record holds keeps the value, width and
enumeration (by its type id) it was recorded with: when the enumeration it was recorded with was renamed since, it is
used again as the view holds it, by its type id, and nothing is created or imported for it. When Binary Ninja cannot
give the type id of the chosen enumeration before the change, or the record holds the name for another enumeration of
that name, or with another value or width (an edit of the enumeration can give the name another value), nothing is
applied at that operand width and the report says so; every operand there is still counted by what its own display
shows, as already showing the name or kept. A change that does not read back as made undoes the whole command (see
Usage). The enumerations are ordinary types: Select Enum and the type views list them too. An enumeration whose name
or type id is longer than 256 characters cannot be recorded, so a name is not applied through it (the report says so).

A display is one this plugin set when the record holds the operand, in that function, under a name whose
enumeration is the one the display shows (by its type id); a display of such an enumeration that the user set on
another operand is not, and is kept unless Replace existing constant displays is ticked, like any other display.
When a name is applied to an operand the record holds under another name, the display that name kept for it to put
back carries over only while the operand shows that name's enumeration; otherwise the display the operand has is the
one kept. An operand that already shows an enumeration whose type id is longer than 256 characters (Binary Ninja
builds the type ids of PDB, DWARF and demangled types from their full names) keeps that display even when Replace
existing constant displays is ticked, because the record could not hold it to restore it later (an operand this
plugin named before, whose earlier display the record already holds, is replaced as usual); so does an operand whose
current display Binary Ninja cannot give, of which it cannot be told whether its display is one this plugin set (the
record holds it under a name of an earlier version whose operands' displays do not tell its enumeration's type id), or
whose display is an enumeration of which it cannot be told whether it shows the name (the enumeration cannot be read,
holds the value under another name too, or holds the name at another width). The report lists these operands as kept
and counts them under Problems, each once and only while it is kept: an operand one of whose displays was set to
show the name counts as applied, under no problem. An operand kept because something about it could not be read may show the name, so
the already showing count then reads "at least". An operand that was to change but was not, for a problem the report
lists, is counted as kept too, so the applied, already showing and kept counts add up to every matching operand found
(an operand two functions hold counts once in each); when a part of the scope could not be read, operands there were
not found, so the already showing and kept counts read "at least" (an operand at the cursor whose code there could be
read only in part may have a display that was not found, so it is counted as kept, not as already showing the name).
An operand whose function's start or architecture Binary Ninja cannot give is left unchanged too, but it could not be
told apart from other operands nor recorded, so it is in none of the three counts: a problem line counts these operands
(at least, when one of them may be an operand that was also found through another read of its function), and the
already showing and kept counts then read "at least". So is an operand of a function whose start and architecture
another function of the command has too.

The applied names (each with the type id of its enumeration), the operands they were applied to (each in the
function that holds its display, with the display it had there before) and the recently used families are stored in
the view under `symbolic_constants.state`, so they are saved with the database and follow a rebase of the view. Each
display is held by at most one site of a name. A record written by an earlier version of the plugin is still read (the
type id of its enumeration is the one its operands' displays show holding the name, see Show Equates Table). Such
a record names no function for an operand, so it stands for the display of every function at that address: before a
command records the operand under that same name in one of them, the old site is written as one site per function it
stands for, each with its earlier display, from a list of the functions there that the basic blocks confirm (when
that list cannot be had, the operand is left unchanged and the report says so). A command replaces the record only
while it is the one the command read.

### The stored equates and Undo

Binary Ninja's undo reverts the types and the displays a command changed, never a view's metadata, so the stored
equates are no part of a command's undo step. A command whose changes are undone because one of them failed or did not
read back as made writes the stored equates back as they were before it, before Binary Ninja reverts the rest, and
when it cannot, it keeps its changes and the stored equates as it wrote them, so that they agree, and its message
says so (see Usage). A command never takes an operand out of the stored equates
because of a change it makes: an operand named anew keeps its site under the name it had, so an Undo of the command,
which brings that name's display back, finds the operand still recorded under it (Show Equates Table counts such a site
as not shown while the new name's display is there, and Remove Equate... of the earlier name takes it out once it reads
that it no longer shows it). Remove Equate... takes the name out of the stored equates: an Undo of it brings the
displays back, but not the record, so the operands show the name again without it being recorded (name them again to
record them).

## Settings

All settings are under **Settings > Symbolic Constants**.

| Key | Title | Default | Meaning |
|---|---|---|---|
| `symbolic_constants.bundledSets` | Bundled constant sets | `auto` | Which bundled constants are searched: `auto` (the view's operating system, Windows or Linux), `all` (every set; other operating systems are listed last), `windows`, `linux` or `none`. |
| `symbolic_constants.typeLibraries` | Search type library enumerations | on | Also search the enumerations of the view's type libraries that are not imported yet. |
| `symbolic_constants.maxCandidates` | Names listed | 300 | The most names the list of a value shows (20 to 5000). |
| `symbolic_constants.overwrite` | Replace existing constant displays | off | The default of the checkbox that lets a command replace a display set before (hexadecimal, character, another enumeration). Displays this plugin set (those the record holds for that operand under the enumeration they show) are replaced without it (How a name is shown lists the displays that are always kept). |
| `symbolic_constants.showReport` | Show report | on | Show a Markdown report after a command (headless runs write it to the log). |

A setting that Binary Ninja cannot give, or that holds a value it may not hold, is used at its default (a number
out of range at the nearest limit), and the log says so at every command.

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
  per operand, and whether Binary Ninja renders an OR of members has not been confirmed yet. The Look Up Value...
  report lists such decompositions as information only.
- A constant that analysis folded into an expression, and that is no operand of any instruction, cannot be shown as
  a name; the command says so and changes nothing. The Name Constant... report counts the High Level IL constants
  of the chosen value at the cursor's line that are not displayable: every integer or possible address token there
  that carries no operand index or no instruction address, so that no display can reach it (every other one is
  offered as an operand). One of another width counts when it is the zero or the sign extension of the chosen
  value. It reads the High Level IL of at most 16 Low Level IL instructions there, at most 16 statements in all, 64
  lines of each statement and 512 tokens of a line, and the count reads "at least" when a limit left something out
  or a part of the IL could not be read. A constant of an expression that lies inside another expression read
  there is counted once.
- The High Level IL constants of a call are offered through the address and operand index their tokens carry,
  as the Binary Ninja API documents for integer displays; this has not been tried in a licensed Binary Ninja's
  user interface yet. The constants of the instruction itself are always offered too, and when exactly one
  operand of that instruction holds the value, **This operand** sets the display for both, so the name shows
  in the disassembly and in the IL views. An operand of another width holds the value only when it is its
  zero or sign extension and the chosen name names it at that width too. The function and program scopes find
  the operands in the disassembly.
- Header import reads `#define` and `#undef` and ignores `#if`: the earliest definition of a name wins, and a name
  defined again with another value is counted once as a conflict (the same value written another way, such as `1` and
  `0x1`, is none). A line whose code (comments removed) is longer than 64 KiB is skipped as too long, but its comments,
  quotes and continuations are followed through it in one bounded pass, so what comes after it is read in its true
  context (a definition inside a comment that such a line opens is none, and a line continued over it belongs to it);
  a comment of any length is read. A name defined in a line that could not be read is never taken from a later
  definition, and whether a later definition there gives a name another value is not known, so the number of names
  defined again reads "at least". Macros that use `#` or `##`, variadic macros, `sizeof`, floating point, names reserved for the
  implementation (`_Name`, `__name`) and names longer than 128 characters are skipped with a reason (a name longer
  than 128 characters is a limit of this plugin: the log warns, and the numbers of the header's constants and
  families read "at least"). A plain one-character constant such as `'\xff'` is a `char` converted to `int`: -1 where
  `char` is signed and 255 where it is unsigned. A plain character constant holds bytes: an `\x` or octal escape
  above `0xff` is skipped as out of range, and one holding a character outside ASCII, written as such or as a `\u` or
  `\U` escape, is skipped because its value depends on the compiler's character sets (`'\u00ff'` is the two bytes `c3
  bf` in UTF-8, which GCC makes the constant `0xc3bf`, and the one byte `ff` in Latin-1). `L`, `u` and `U` constants
  hold the character's code (a `U` one is an unsigned 32-bit value); a multi-character one of them, an `L` code above
  `0xffff` (`wchar_t` has 16 bits on Windows) and a `u` character above `0xffff` are skipped the same way, and an
  `\x` or octal escape above `0xffff` in a `u` constant is out of range. Plain `char` is taken as unsigned for the
  ARM, AArch64, PowerPC, RISC-V and s390 architecture families (every variant, such as `thumb2`, `rv32gc`, `ppc_spe`,
  `ppcvle` and `s390x`) on every platform other than Windows, macOS and iOS (Linux, Android, FreeBSD and unknown
  platforms), and as signed everywhere else (every Windows, macOS and iOS target, and x86, x86_64, MIPS, LoongArch
  and any other architecture). A cast to plain `char`, such as `(char)0xff`, follows the same rule, while `signed
  char`, `unsigned char`, `__int8` and the Windows `CHAR`, `CCHAR` and `UCHAR` types keep their own signedness on
  every target. Casts use a built-in table of type widths per data model (the view's platform decides between ILP32,
  LP64 and LLP64); a cast to an unknown type keeps the value, except that `(NAME) + 1` and `(NAME) - 1` with an
  unknown `NAME` are read as a cast only when `NAME` is spelled like a type (`..._t`, `..._T`, `..._type`), and are
  otherwise skipped as an unknown identifier (`NAME` may be a macro of another header). Headers larger than 16 MiB,
  definition bodies longer than 8 KiB and expansions of more than 4096 tokens are refused or skipped with a reason,
  and one header may use a fixed budget of expansion work; the import can be cancelled at any time. A header in UTF-8,
  Windows-1252, UTF-16 or UTF-32 is read (a UTF-16 or UTF-32 one with its byte order mark, or without one when its
  first characters, plain ASCII, tell its encoding). A line that holds bytes the header's encoding cannot decode, in its
  code or in a comment (a UTF-16 header cut in the middle of a character, an unpaired surrogate, a byte no Windows-1252
  character has, a NUL byte, which no C source text holds), is skipped with that reason, so no value is read from what
  is left of it, and the numbers of the header's constants read "at least".
- The function, selection and program scopes stop at 100,000 matching operands and change nothing then ("narrow the
  scope"); the report then does not count the matching operands. A selection lists at most 500 values, the most
  frequent first; when it holds more than 100,000 operands, the operand counts of that list read "at least", the
  chosen value is looked up again in the selection, and if that also passes the limit, nothing is changed.
- The function, selection and program scopes read the text of every instruction of the functions they cover through
  the Python API, which takes a while on large programs; the scan shows its progress and can be cancelled. A function
  whose instructions Binary Ninja cannot give (or gives none of), one whose address ranges it cannot give (so whether
  a selection holds it is unknown), a list of the view's functions it cannot give in full, and an instruction line it
  gives only in part (more than 512 tokens, a token that cannot be read, a line with no token, or an operand whose
  width depends on an address size it cannot give) are counted under Problems in the report, since matching operands
  there are not found and not changed; the operand counts of a selection and the counts of operands already showing
  the name and kept then read "at least". A number of functions or lines that could not be read reads "at least"
  itself when the list of functions broke off or the scan stopped at its limit (the functions after it were not read),
  or when a function left out whole holds lines that were not counted. On a line read only in part, the operands
  before the earliest token Binary Ninja cannot give are found, and none at or after it. When Binary Ninja cannot give
  the functions at the cursor, their disassembly or their IL there, or a line or token of them, Name Constant... says
  so in the log (and in its message when it finds no operand), since an operand there may be missing from its list; so
  it does when the High Level IL there was read only up to its limits.
- Type libraries are read once per session and set of libraries (when one of them or one of their enumerations could
  not be read, nothing is kept, so the next command reads them again); the view's own types are read at every
  command. A type library or an enumeration that cannot be read (for example headless, without a license that allows
  it, or an enumeration of an unusual width) is skipped with one log line, and the others are still searched; a count
  of the enumerations that could not be read reads "at least" when the listing of the view's types broke off or a
  type library could not be read. An enumeration without members holds no name and is no failure. When the type
  libraries hold more than 32,768 enumerations or 500,000 members, the rest is not searched (logged once); the view's
  own enumerations have the same limits. In both cases the names listed are not all there are: the Look Up Value...
  report and the log say so in a note, and the counts of what could not be read there read "at least", since the
  rest was not read. The bundled constants are read once; when they cannot be loaded, their names are not listed,
  the notes say so, and the next command tries again.
- Only names that are C identifiers of at most 128 characters are offered, accepted as typed names and listed in
  the Look Up Value... report. An enumeration member with another name (such as `B$TWO`, a non-ASCII name or a
  longer one, as PDB, DWARF and type-library enumerations can hold) is never listed, but it still counts as a
  member that has its value (see How a name is shown). A member whose name is a C identifier longer than 128
  characters is a limit of this plugin: the Look Up Value... report says in a note that such names are not listed
  (so it never says that no name has the value, and the number of names not listed reads "at least"), and the log
  warns. Each such note is said once per source of names, with how many of them the whole source holds (the view's own
  enumerations and the enumerations of imported headers are one source); it reads "at least" while an enumeration of
  the source was not read (one passed over because another one has its name there, one that could not be read, or the
  rest past a limit).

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
