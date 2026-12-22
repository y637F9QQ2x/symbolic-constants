"""The searchable set of named constants: families, constants and their value index.

A :class:`Corpus` is immutable.  The bundled corpus comes from
:func:`load_bundled` (gzip JSON written by ``tools/gen_constants.py``); the
enumerations of the view, of its type libraries and of imported headers
become corpora through :func:`from_records`; :func:`merge` joins them.

Bundled document (``format`` ``symbolic-constants``, ``version`` 1)::

    {"format": "symbolic-constants", "version": 1, "families": [
        {"id": "HKEY", "title": "...", "os": "windows", "flags": false,
         "members": [["HKEY_LOCAL_MACHINE", -2147483646], ["O_CREAT", 64, ["x86_64", "i386"]], ...]}, ...]}

A member is ``[name, value]`` (every architecture) or ``[name, value,
[arch tags]]`` (only those architectures).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Dict, Iterable, List, Mapping, Optional, Set, Tuple, Union

from .bytereader import CORPUS_LIMIT, gunzip_bounded
from .errors import LimitError, ParseError
from .jsonio import loads_bounded
from .values import fits, in_range, lookup_keys, matches, to_unsigned

__all__ = [
    "ARCH_TAGS",
    "ArchSpec",
    "Dropped",
    "FORMAT",
    "MAX_CONSTANTS",
    "MAX_FAMILIES",
    "MAX_NAME",
    "MAX_SOURCE_FAMILIES",
    "OSES",
    "SOURCES",
    "VERSION",
    "Constant",
    "Corpus",
    "Family",
    "arch_for",
    "build",
    "empty",
    "flag_members",
    "from_records",
    "is_identifier",
    "load_bundled",
    "merge",
    "summary",
]

FORMAT = "symbolic-constants"
VERSION = 1
MAX_NAME = 128
MAX_TITLE = 256
MAX_FAMILY_ID = 256
#: Caps of the bundled document.
MAX_FAMILIES = 4096
MAX_CONSTANTS = 200_000
#: Caps of a corpus built from the view, its type libraries or headers (type libraries hold thousands of enums).
MAX_SOURCE_FAMILIES = 32_768
MAX_SOURCE_CONSTANTS = 500_000
MAX_ARCHES = 32
#: The smallest possible member in the bundled JSON: ``["A",0],``.
_MIN_MEMBER_CHARS = 8

OSES = ("windows", "linux", "mac", "any")
SOURCES = ("bundled", "view", "typelib", "header", "user")
#: Architecture tags of per-architecture values (see :func:`.context.arch_tag`).
ARCH_TAGS = ("x86_64", "i386", "aarch64", "arm", "mips", "mips64", "powerpc", "powerpc64", "riscv64", "s390x",
             "loongarch64", "x64", "x86", "arm64")

_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_FAMILY_KEYS = frozenset({"id", "title", "os", "flags", "members"})
_DOCUMENT_KEYS = frozenset({"format", "version", "families", "source"})


def is_identifier(name: object, limit: int = MAX_NAME) -> bool:
    """Whether ``name`` is a C identifier of at most ``limit`` characters."""
    return isinstance(name, str) and 0 < len(name) <= limit and _IDENTIFIER.fullmatch(name) is not None


@dataclass(frozen=True)
class Family:
    """A group of related constants.

    ``id`` is unique within a corpus (``bundled:windows:HKEY``,
    ``view:SOCKET_TYPE``...); ``name`` is the identifier enumerations
    created for the family are named after (``HKEY`` -> ``HKEY_DEFINES_64``).
    ``flags`` marks bit-flag families; ``source`` is one of :data:`SOURCES`.
    """

    id: str
    name: str
    title: str
    os: str
    flags: bool
    source: str


@dataclass(frozen=True)
class Constant:
    """A name for a value; ``arches`` lists the architecture tags it holds for (empty: all)."""

    name: str
    value: int
    family: str
    arches: Tuple[str, ...] = ()

    def for_arch(self, arch: Optional[str]) -> bool:
        """Whether the value holds on architecture ``arch`` (an unknown arch has only arch-free values)."""
        return not self.arches or (arch is not None and arch in self.arches)


#: An architecture tag, or a mapping from a family's operating system to the tag for that system (the bundled
#: Linux data uses ``x86_64`` where Windows metadata says ``x64``, so a view searching both needs both).
ArchSpec = Union[None, str, Mapping[str, Optional[str]]]


def arch_for(arch: ArchSpec, os: str) -> Optional[str]:
    """The architecture tag ``arch`` gives for a family of operating system ``os``."""
    if isinstance(arch, Mapping):
        tag = arch.get(os)
        return tag if isinstance(tag, str) else None
    return arch


class Corpus:
    """Immutable families and constants with indexes by value key and by name."""

    __slots__ = ("families", "constants", "by_key", "by_name")

    def __init__(self, families: Mapping[str, Family], constants: Tuple[Constant, ...],
                 by_key: Mapping[int, Tuple[Constant, ...]], by_name: Mapping[str, Tuple[Constant, ...]]) -> None:
        self.families = families
        self.constants = constants
        self.by_key = by_key
        self.by_name = by_name

    def __len__(self) -> int:
        return len(self.constants)

    def family(self, family_id: str) -> Family:
        return self.families[family_id]

    def lookup(self, value: int, width: int, os: Optional[str] = None, arch: ArchSpec = None,
               include_other_os: bool = True) -> Tuple[Constant, ...]:
        """Every constant that names the ``width``-byte ``value``.

        Constants of families for another operating system are left out
        unless ``include_other_os``; constants tied to other architectures
        are always left out (``arch`` is a tag, or a mapping from a family's
        operating system to its tag).  The order is deterministic (family, name).
        """
        found: List[Constant] = []
        seen: Set[Constant] = set()
        for key in lookup_keys(value, width):
            for constant in self.by_key.get(key, ()):
                if constant in seen or not matches(constant.value, value, width):
                    continue
                family = self.families[constant.family]
                if not constant.for_arch(arch_for(arch, family.os)):
                    continue
                if os is not None and not include_other_os and family.os not in ("any", os):
                    continue
                seen.add(constant)
                found.append(constant)
        found.sort(key=lambda c: (c.family, c.name, c.value, c.arches))
        return tuple(found)

    def named(self, name: str) -> Tuple[Constant, ...]:
        """Every constant called ``name``."""
        return self.by_name.get(name, ())


def empty() -> Corpus:
    return Corpus(MappingProxyType({}), (), MappingProxyType({}), MappingProxyType({}))


def _check_family(family: object) -> Family:
    if not isinstance(family, Family):
        raise ParseError(f"expected a Family, not {type(family).__name__}")
    if not isinstance(family.id, str) or not 0 < len(family.id) <= MAX_FAMILY_ID:
        raise ParseError("invalid family id")
    if not is_identifier(family.name, 64):
        raise ParseError(f"family name {str(family.name)[:64]!r} is not a C identifier of at most 64 characters")
    if not isinstance(family.title, str) or len(family.title) > MAX_TITLE:
        raise ParseError(f"invalid title of family {family.id[:64]!r}")
    if family.os not in OSES or family.source not in SOURCES or not isinstance(family.flags, bool):
        raise ParseError(f"invalid os, source or flags of family {family.id[:64]!r}")
    return family


def _check_constant(constant: object, families: Mapping[str, Family]) -> Constant:
    if not isinstance(constant, Constant):
        raise ParseError(f"expected a Constant, not {type(constant).__name__}")
    if not is_identifier(constant.name):
        raise ParseError(f"constant name {str(constant.name)[:64]!r} is not a C identifier")
    if not in_range(constant.value):
        raise ParseError(f"value of {constant.name} does not fit in 64 bits")
    if constant.family not in families:
        raise ParseError(f"{constant.name} names the unknown family {str(constant.family)[:64]!r}")
    if not isinstance(constant.arches, tuple) or len(constant.arches) > MAX_ARCHES or \
            any(arch not in ARCH_TAGS for arch in constant.arches):
        raise ParseError(f"invalid architectures of {constant.name}")
    return constant


def build(families: Iterable[Family], constants: Iterable[Constant], max_families: int = MAX_SOURCE_FAMILIES,
          max_constants: int = MAX_SOURCE_CONSTANTS) -> Corpus:
    """Validate, deduplicate and index ``families`` and ``constants``."""
    family_map: Dict[str, Family] = {}
    for family in families:
        family = _check_family(family)
        if family.id in family_map and family_map[family.id] != family:
            raise ParseError(f"two different families have the id {family.id[:64]!r}")
        family_map[family.id] = family
        if len(family_map) > max_families:
            raise LimitError(f"more than {max_families} families")
    unique: Dict[Constant, None] = {}
    for constant in constants:
        unique[_check_constant(constant, family_map)] = None
        if len(unique) > max_constants:
            raise LimitError(f"more than {max_constants} constants")
    ordered = tuple(sorted(unique, key=lambda c: (c.family, c.name, to_unsigned(c.value, 8), c.arches)))
    by_key: Dict[int, List[Constant]] = {}
    by_name: Dict[str, List[Constant]] = {}
    for constant in ordered:
        by_key.setdefault(to_unsigned(constant.value, 8), []).append(constant)
        by_name.setdefault(constant.name, []).append(constant)
    return Corpus(MappingProxyType(dict(sorted(family_map.items()))), ordered,
                  MappingProxyType({k: tuple(v) for k, v in by_key.items()}),
                  MappingProxyType({k: tuple(v) for k, v in by_name.items()}))


def merge(*corpora: Corpus) -> Corpus:
    """One corpus with the families and constants of all of ``corpora`` (duplicates once).

    Every input is a corpus its producer already validated and capped (the
    bundled one by :data:`MAX_FAMILIES`, the view's and the type libraries'
    by :data:`MAX_SOURCE_FAMILIES` each), so the caps of the result are the
    sums of the inputs: sources within their own caps always merge.
    """
    families: List[Family] = []
    constants: List[Constant] = []
    for corpus in corpora:
        if not isinstance(corpus, Corpus):
            raise TypeError(f"merge needs Corpus objects, not {type(corpus).__name__}")
        families.extend(corpus.families.values())
        constants.extend(corpus.constants)
    return build(families, constants, max_families=len(families), max_constants=len(constants))


@dataclass
class Dropped:
    """What :func:`from_records` left out of the names a source holds, for the caller to say so.

    ``families`` holds a text for every family left out with its members (an invalid one, or another family under
    an id already used); ``long_names`` counts the members whose name is a C identifier longer than
    :data:`MAX_NAME` characters (a limit of this plugin: those names are real, so a list of the source's names is
    not all there are).  A member whose name is no C identifier at all is no name this plugin offers, so it is
    neither.
    """

    families: List[str] = field(default_factory=list)
    long_names: int = 0

    def __bool__(self) -> bool:
        return bool(self.families or self.long_names)


def _member_name(name: object) -> str:
    """Why a member's name is not offered: ``""`` (it is), ``"long"`` (a C identifier longer than :data:`MAX_NAME`
    characters) or ``"invalid"`` (no C identifier)."""
    if not isinstance(name, str) or not name or _IDENTIFIER.fullmatch(name) is None:
        return "invalid"
    return "long" if len(name) > MAX_NAME else ""


def from_records(source: str, records: Iterable[Tuple[Family, Iterable[Tuple[Any, Any]]]],
                 max_families: int = MAX_SOURCE_FAMILIES, max_constants: int = MAX_SOURCE_CONSTANTS,
                 dropped: Optional[Dropped] = None) -> Tuple[Corpus, int]:
    """A corpus from ``(family, [(name, value), ...])`` records of one ``source``.

    The records come from the view or a type library, which may hold
    anything, so one bad record never discards the others: a family that is
    not valid (its name is no C identifier, for example) is left out with
    all its members, and so are members whose name is not a C identifier of
    at most :data:`MAX_NAME` characters or whose value is not a 64-bit int.
    A family of another source is a caller's mistake and raises
    :class:`ParseError`.  Returns the corpus and the number of records left
    out (each member left out, and each invalid family together with its
    members).  ``dropped`` (when given, see :class:`Dropped`) is told every
    family left out with its members and every member name the length limit
    left out, so a caller can say that the names of its source were not all
    searched (a limit that drops data is never silent).

    The corpus therefore holds the names that can be offered, not every
    member: a decision that needs the whole member list of an enumeration
    (whether another member holds a value, so the display could show that
    one instead) must be taken on the records themselves, as
    :func:`.enumplan.aliased_values` is.
    """
    if source not in SOURCES:
        raise ValueError(f"unknown source {source!r}")
    families: List[Family] = []
    seen: Dict[str, Family] = {}
    constants: List[Constant] = []
    skipped = 0
    for record in records:
        try:
            family, members = record
            members = list(members)
        except (TypeError, ValueError):
            skipped += 1
            if dropped is not None:
                dropped.families.append("a record that is no (family, members) pair")
            continue
        if isinstance(family, Family) and family.source != source:
            raise ParseError(f"family {str(family.id)[:64]!r} is not from source {source}")
        try:
            family = _check_family(family)
        except ParseError as exc:
            skipped += 1 + len(members)
            if dropped is not None:
                dropped.families.append(f"an invalid family ({exc.message})")
            continue
        known = seen.get(family.id)
        if known is not None and known != family:  # another family under the same id: keep the first
            skipped += 1 + len(members)
            if dropped is not None:
                dropped.families.append(f"another family with the id {family.id[:64]}")
            continue
        if known is None:
            seen[family.id] = family
            families.append(family)
        if len(families) > max_families:
            raise LimitError(f"more than {max_families} families")
        for member in members:
            try:
                name, value = member
            except (TypeError, ValueError):
                skipped += 1
                continue
            unusable = _member_name(name)
            if unusable or not in_range(value):
                skipped += 1
                if unusable == "long" and in_range(value) and dropped is not None:
                    dropped.long_names += 1
                continue
            constants.append(Constant(name, value, family.id))
            if len(constants) > max_constants:
                raise LimitError(f"more than {max_constants} constants")
    return build(families, constants, max_families, max_constants), skipped


def _expect(condition: bool, message: str) -> None:
    if not condition:
        raise ParseError(message)


def _member(raw: object, family_id: str) -> Constant:
    _expect(isinstance(raw, list) and len(raw) in (2, 3), f"a member of {family_id} is not [name, value(, arches)]")
    name, value = raw[0], raw[1]
    _expect(is_identifier(name), f"member name {str(name)[:64]!r} of {family_id} is not a C identifier")
    _expect(in_range(value), f"value of {name} is not an int within 64 bits")
    arches: Tuple[str, ...] = ()
    if len(raw) == 3:
        tags = raw[2]
        _expect(isinstance(tags, list) and 0 < len(tags) <= MAX_ARCHES and
                all(isinstance(tag, str) and tag in ARCH_TAGS for tag in tags), f"invalid architectures of {name}")
        _expect(len(set(tags)) == len(tags), f"duplicate architectures of {name}")
        arches = tuple(sorted(tags))
    return Constant(name, value, family_id, arches)


def load_bundled(raw: bytes, limit: int = CORPUS_LIMIT) -> Corpus:
    """Decode and validate the bundled gzip JSON document (see the module documentation)."""
    text_bytes = gunzip_bounded(raw, limit)
    try:
        text = text_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raise ParseError("the bundled document is not UTF-8") from None
    document = loads_bounded(text, limit)
    _expect(isinstance(document, dict), "the bundled document is not a JSON object")
    _expect(set(document) <= _DOCUMENT_KEYS, "the bundled document has unknown keys")
    _expect(document.get("format") == FORMAT, "not a symbolic-constants document")
    source = document.get("source", "")
    _expect(isinstance(source, str) and len(source) <= 512, "invalid source of the bundled document")
    version = document.get("version")
    _expect(isinstance(version, int) and not isinstance(version, bool), "the document has no version")
    _expect(version == VERSION, f"unsupported document version {version!r}")
    raw_families = document.get("families")
    _expect(isinstance(raw_families, list), "the document has no family list")
    if len(raw_families) > MAX_FAMILIES:
        raise LimitError(f"more than {MAX_FAMILIES} families")
    families: List[Family] = []
    constants: List[Constant] = []
    remaining = len(text)
    for raw_family in raw_families:
        _expect(isinstance(raw_family, dict) and set(raw_family) == _FAMILY_KEYS, "a family has the wrong keys")
        identifier, title, os, flags, members = (raw_family["id"], raw_family["title"], raw_family["os"],
                                                 raw_family["flags"], raw_family["members"])
        _expect(is_identifier(identifier, 64), f"family id {str(identifier)[:64]!r} is not a C identifier")
        _expect(isinstance(title, str) and len(title) <= MAX_TITLE, f"invalid title of family {identifier}")
        _expect(os in OSES and os != "any", f"invalid os of family {identifier}")
        _expect(isinstance(flags, bool), f"invalid flags of family {identifier}")
        _expect(isinstance(members, list) and members, f"family {identifier} has no members")
        if len(members) * _MIN_MEMBER_CHARS > remaining or len(constants) + len(members) > MAX_CONSTANTS:
            raise LimitError(f"family {identifier} claims more members than the document can hold")
        family = Family(f"bundled:{os}:{identifier}", identifier, title, os, flags, "bundled")
        families.append(family)
        constants.extend(_member(item, family.id) for item in members)
    return build(families, constants, MAX_FAMILIES, MAX_CONSTANTS)


def flag_members(corpus: Corpus, family_id: str, width: int, arch: ArchSpec = None) -> Tuple[Tuple[str, int], ...]:
    """``(name, value)`` of the members of a flag family that fit in ``width`` bytes (for :func:`.rank.decompose_flags`)."""
    family = corpus.families.get(family_id)
    if family is None or not family.flags:
        return ()
    tag = arch_for(arch, family.os)
    return tuple((c.name, to_unsigned(c.value, width)) for c in corpus.constants
                 if c.family == family_id and c.for_arch(tag) and fits(c.value, width))


def summary(corpus: Corpus) -> Mapping[str, int]:
    """Constant counts per family id (for reports and tests)."""
    counts: Dict[str, int] = {}
    for constant in corpus.constants:
        counts[constant.family] = counts.get(constant.family, 0) + 1
    return MappingProxyType(dict(sorted(counts.items())))
