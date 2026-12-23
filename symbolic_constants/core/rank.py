"""Ranking of the names a value can have, flag decomposition and the labels of the chooser.

One value can carry thousands of names (1 has several thousand in the
Windows metadata alone), so the order matters more than the count.  Names
are ordered by tier, then by family and name, deterministically:

0. families the call around the constant expects (``RegOpenKeyExW`` argument 0: ``HKEY``),
1. families used recently in this view (most recent first),
2. enumerations already in the view,
3. enumerations of the view's type libraries,
4. bundled ``#define`` families for the view's operating system and architecture,
5. families imported from headers,
6. bundled families of other operating systems (only when asked for).
"""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from .corpus import ArchSpec, Corpus, Family, arch_for
from .values import extended_low32, fits, format_value, mask, to_unsigned

__all__ = [
    "LABEL_LIMIT",
    "MAX_FLAG_MEMBERS",
    "MAX_FLAG_PARTS",
    "NOT_DECOMPOSED",
    "OFFER_COMPOSITES",
    "TIER_BUNDLED",
    "TIER_HEADER",
    "TIER_HINT",
    "TIER_OTHER_OS",
    "TIER_RECENT",
    "TIER_TYPELIB",
    "TIER_VIEW",
    "Candidate",
    "candidates",
    "composite_candidates",
    "decompose_flags",
    "display_name",
    "filter_candidates",
    "label",
    "safe_label",
]

TIER_HINT = 0
TIER_RECENT = 1
TIER_VIEW = 2
TIER_TYPELIB = 3
TIER_BUNDLED = 4
TIER_HEADER = 5
TIER_OTHER_OS = 6
_SOURCE_TIERS: Mapping[str, int] = MappingProxyType({"view": TIER_VIEW, "user": TIER_VIEW, "typelib": TIER_TYPELIB,
                                                    "bundled": TIER_BUNDLED, "header": TIER_HEADER})

#: Composite names (``PROT_READ|PROT_WRITE``) are offered only once a real Binary Ninja has been seen to
#: render an OR of enumeration members for an operand; until then they stay off.
OFFER_COMPOSITES = False
MAX_FLAG_PARTS = 16
#: Most members of one flag family a decomposition is searched in (the greedy cover is O(n log n) in them): far
#: above the largest bundled flag family (Windows ``CRYPT``, 319 members).  A family over it is named to the caller
#: (see :func:`composite_candidates`), never dropped silently.
MAX_FLAG_MEMBERS = 4096
#: Bundled flag families that are no one flag set but several unrelated ones under one prefix, with the reason: an
#: OR of their members mixes the sets (``CRYPT_ASN_ENCODING|CRYPT_ARCHIVE`` is an encoding type and a key flag), so
#: they are not decomposed, and :func:`composite_candidates` names each one whose members would have covered the value.
NOT_DECOMPOSED: Mapping[str, str] = MappingProxyType({
    "CRYPT": "its members are several unrelated flag sets (encoding types, key, OID, message and retrieval flags), "
             "so an OR of them has no meaning",
})
LABEL_LIMIT = 120

#: Members of bundled flag families that are no flag bit (masks, shift counts, request codes, handles and magic
#: values): never part of a decomposition.  Names that start with one of :data:`_NOT_FLAG_PREFIXES` are none either.
_NOT_FLAGS = frozenset({
    "AT_FDCWD", "AT_STATX_SYNC_TYPE", "MAP_FAILED", "MAP_HUGE_MASK", "MAP_HUGE_SHIFT", "MAP_TYPE", "MS_MGC_MSK",
    "MS_RMT_MASK", "O_ACCMODE", "RTLD_DEFAULT", "RTLD_NEXT", "S_IFMT",
})
_NOT_FLAG_PREFIXES = ("RTLD_DI_",)  # dlinfo() requests, not dlopen() flags
#: Multi-bit fields of bundled flag families: ``(family name, field mask, member names, member name prefixes)``.
#: A value holds one value of a field, so a decomposition uses a member of the field only when the member's bits
#: are the value's bits under the mask (``0x3`` has no ``O_*`` decomposition: ``O_WRONLY|O_RDWR`` is no open mode).
_FIELDS: Tuple[Tuple[str, int, frozenset, Tuple[str, ...]], ...] = (
    ("O", 0x3, frozenset({"O_RDONLY", "O_WRONLY", "O_RDWR"}), ()),  # the access mode
    ("RTLD", 0x3, frozenset({"RTLD_LAZY", "RTLD_NOW"}), ()),  # the binding mode
    ("MAP", 0xF, frozenset({"MAP_SHARED", "MAP_PRIVATE", "MAP_SHARED_VALIDATE"}), ()),  # MAP_TYPE
    ("MAP", 0x3F << 26, frozenset(), ("MAP_HUGE_",)),  # MAP_HUGE_MASK << MAP_HUGE_SHIFT: the huge page size
    ("STAT", 0xF000, frozenset(), ("S_IF",)),  # S_IFMT: the file type
    ("AT", 0x6000, frozenset({"AT_STATX_SYNC_AS_STAT", "AT_STATX_FORCE_SYNC", "AT_STATX_DONT_SYNC"}), ()),
)
#: Legacy or secondary names of a flag that another member of its family has with the same bits: a decomposition
#: takes the canonical one (``O_NONBLOCK``, not ``O_NDELAY``).
_ALIASES = frozenset({
    "MAP_ANON", "O_EXEC", "O_NDELAY", "O_RSYNC", "O_SEARCH", "S_IEXEC", "S_IREAD", "S_IWRITE", "SA_NOMASK",
    "SA_ONESHOT", "WSTOPPED",
})


@dataclass(frozen=True)
class Candidate:
    """A name for a value: one constant, or (``parts``) an OR of flag constants."""

    name: str
    value: int
    family: Family
    source: str
    parts: Tuple[str, ...] = ()
    tier: int = TIER_BUNDLED
    order: int = 0

    @property
    def sort_key(self) -> Tuple:
        return (self.tier, self.order, self.family.name, self.name, self.family.id, self.parts)


def _tier(family: Family, os: Optional[str], recent: Sequence[str], hints: Sequence[str],
          include_other_os: bool) -> Optional[Tuple[int, int]]:
    other_os = family.os != "any" and family.os != os
    if other_os and not include_other_os:
        return None
    if not other_os and family.name in hints:
        return TIER_HINT, hints.index(family.name)
    if family.name in recent:
        return TIER_RECENT, recent.index(family.name)
    if other_os:
        return TIER_OTHER_OS, 0
    return _SOURCE_TIERS.get(family.source, TIER_BUNDLED), 0


def _dedupe_value(candidate: int, value: int, width: int) -> int:
    """The value two equal names are compared by: the operand's width, or the low half of an extended one."""
    if width == 8 and extended_low32(value) is not None:
        return to_unsigned(candidate, 4)  # every match has the operand's low 32 bits
    return to_unsigned(candidate, width)


def candidates(corpus: Corpus, value: int, width: int, os: Optional[str], arch: ArchSpec,
               recent: Sequence[str] = (), hint_families: Sequence[str] = (), include_other_os: bool = False,
               limit: int = 300) -> Tuple[Candidate, ...]:
    """The names of the ``width``-byte ``value`` in rank order, at most ``limit``.

    ``recent`` and ``hint_families`` are family names (most important
    first).  A name found in several sources is listed once, from its
    highest-ranked source.
    """
    recent = tuple(recent)
    hints = tuple(hint_families)
    best: Dict[Tuple[str, int], Candidate] = {}
    for constant in corpus.lookup(value, width, os, arch, include_other_os=True):
        family = corpus.families[constant.family]
        tier = _tier(family, os, recent, hints, include_other_os)
        if tier is None:
            continue
        candidate = Candidate(constant.name, constant.value, family, family.source, (), tier[0], tier[1])
        key = (constant.name, _dedupe_value(constant.value, value, width))
        known = best.get(key)
        if known is None or candidate.sort_key < known.sort_key:
            best[key] = candidate
    found: List[Candidate] = sorted(best.values(), key=lambda c: c.sort_key)
    if OFFER_COMPOSITES:  # pragma: no cover - enabled only after the real-API probe confirms the rendering
        found.extend(composite_candidates(corpus, value, width, os, arch, recent, hints))
        found.sort(key=lambda c: c.sort_key)
    return tuple(found[:max(0, limit)])


def composite_candidates(corpus: Corpus, value: int, width: int, os: Optional[str], arch: ArchSpec,
                         recent: Sequence[str] = (), hints: Sequence[str] = (),
                         oversized: Optional[List[Tuple[str, int]]] = None,
                         not_decomposed: Optional[List[Tuple[str, str]]] = None) -> Tuple[Candidate, ...]:
    """``A|B|...`` names of ``value`` from every flag family of ``os`` that the greedy search covers exactly (one per
    family).

    Each is *a* cover the greedy search of :func:`decompose_flags` found, not necessarily the only one (members
    whose masks overlap can allow several, and a family whose members overlap may cover the value without the greedy
    search finding it).  A family with more than :data:`MAX_FLAG_MEMBERS` members is not decomposed: ``oversized``
    (when given) is told ``(family name, member count)`` of each, so the caller can say so.  Nor is a bundled family
    of :data:`NOT_DECOMPOSED`: ``not_decomposed`` (when given) is told ``(family name, reason)`` of each one whose
    members cover the value.  The constants are read in one pass.
    """
    flag_families = {family.id: family for family in corpus.families.values()
                     if family.flags and family.os in ("any", os)}
    members_of: Dict[str, List[Tuple[str, int]]] = {family_id: [] for family_id in flag_families}
    for c in corpus.constants:
        family = flag_families.get(c.family)
        if family is not None and c.for_arch(arch_for(arch, family.os)) and fits(c.value, width):
            members_of[c.family].append((c.name, to_unsigned(c.value, width)))
    out: List[Candidate] = []
    for family_id, family in flag_families.items():
        if len(members_of[family_id]) > MAX_FLAG_MEMBERS:
            if oversized is not None:
                oversized.append((family.name, len(members_of[family_id])))
            continue
        parts = decompose_flags(value, members_of[family_id], width, family.name)
        if parts is None:
            continue
        if family.source == "bundled" and family.name in NOT_DECOMPOSED:
            if not_decomposed is not None:
                not_decomposed.append((family.name, NOT_DECOMPOSED[family.name]))
            continue
        tier = _tier(family, os, tuple(recent), tuple(hints), False) or (TIER_BUNDLED, 0)
        out.append(Candidate("|".join(parts), to_unsigned(value, width), family, family.source, parts, tier[0],
                             tier[1]))
    return tuple(sorted(out, key=lambda c: c.sort_key))


def _is_flag(name: str, bits: int, target: int, family: str) -> bool:
    """Whether the member ``name`` (``bits``) of the flag family ``family`` can be part of a cover of ``target``."""
    if name in _NOT_FLAGS or name.startswith(_NOT_FLAG_PREFIXES):
        return False
    for field_family, field_mask, names, prefixes in _FIELDS:
        if field_family == family and (name in names or name.startswith(prefixes)):
            return bits == target & field_mask
    return True


def decompose_flags(value: int, members: Sequence[Tuple[str, int]], width: int,
                    family: str = "") -> Optional[Tuple[str, ...]]:
    """An exact cover of ``value`` by OR-ing flag ``members``, or None.

    Never for 0 or all ones, never with more than :data:`MAX_FLAG_PARTS`
    parts or from more than :data:`MAX_FLAG_MEMBERS` members, and never a
    single member (that is the plain name).  Wider members are tried first,
    and of members with the same bits the canonical one (not one of
    :data:`_ALIASES`).  Members that are no flag bit (:data:`_NOT_FLAGS`)
    are left out, and with the name of the bundled flag ``family`` a
    multi-bit field gives at most its one value (see :data:`_FIELDS`).
    """
    target = to_unsigned(value, width)
    if target == 0 or target == mask(width) or len(members) > MAX_FLAG_MEMBERS:
        return None
    usable = sorted(((name, to_unsigned(member, width)) for name, member in members
                     if to_unsigned(member, width) and not to_unsigned(member, width) & ~target and
                     _is_flag(name, to_unsigned(member, width), target, family)),
                    key=lambda item: (-bin(item[1]).count("1"), item[1], item[0] in _ALIASES, item[0]))
    remaining = target
    parts: List[Tuple[int, str]] = []
    for name, bits in usable:
        if bits & remaining == bits:
            parts.append((bits, name))
            remaining &= ~bits
            if not remaining:
                break
    if remaining or not 2 <= len(parts) <= MAX_FLAG_PARTS:
        return None
    return tuple(name for _bits, name in sorted(parts))


def filter_candidates(items: Iterable[Candidate], text: str) -> Tuple[Candidate, ...]:
    """Candidates whose name starts with ``text``, then those containing it, then those of a family starting with it."""
    needle = str(text).strip().upper()
    items = tuple(items)
    if not needle:
        return items
    prefix = [c for c in items if c.name.upper().startswith(needle)]
    inside = [c for c in items if needle in c.name.upper() and not c.name.upper().startswith(needle)]
    family = [c for c in items if needle not in c.name.upper() and c.family.name.upper().startswith(needle)]
    return tuple(prefix + inside + family)


def display_name(candidate: Candidate) -> str:
    return "|".join(candidate.parts) if candidate.parts else candidate.name


def _latin1(text: str, limit: int) -> str:
    safe = text.encode("latin-1", "replace").decode("latin-1")
    safe = "".join(c if c.isprintable() else "?" for c in safe)
    return safe if len(safe) <= limit else safe[:limit - 3] + "..."


def label(candidate: Candidate, width: int, limit: int = LABEL_LIMIT) -> str:
    """``NAME = 0x... [FAMILY; source]`` in Latin-1 (the choice widgets encode with 'charmap'), at most ``limit``."""
    text = f"{display_name(candidate)} = {format_value(candidate.value, width)} " \
           f"[{candidate.family.name}; {candidate.source}]"
    return _latin1(text, limit)


def safe_label(text: str, limit: int = LABEL_LIMIT) -> str:
    """Any text as a Latin-1 choice label of at most ``limit`` characters."""
    return _latin1(str(text), limit)
