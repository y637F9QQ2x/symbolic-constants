"""The per-view record of applied names (the Equates table), stored as versioned JSON.

A :class:`State` is immutable; every change returns a new one.  Each
:class:`Equate` keeps the type id of the enumeration that shows it (Binary
Ninja keeps a type's id when the type is renamed, and a display points to its
enumeration by that id) and the operand sites it was applied to, each with the
function that holds the display (Binary Ninja keeps one display per function)
and the display it had before, so Remove Equate can put it back in that
function.  The image base is recorded with the sites, and :meth:`State.at_base`
moves them when the view was rebased.  :meth:`State.from_json` is strict: a
document of a newer version, with a wrong type or beyond the caps raises
:class:`~.errors.ParseError` and is never silently replaced.

Format 2 adds the type id of each equate and the function of each site.  A
format-1 document still reads: its equates have no type id yet (``""``, to be
looked up by the enumeration's name once) and its sites no function (``None``:
every function that contains the address decides such a site).  Every write is
format 2.

A state read from a stored document remembers that text (:attr:`State.origin`,
None when no record was stored), so a writer can make sure the record it
replaces is still the one the change was computed from (see
``bn_adapter.save_state``).

The writer keeps to the reader's rules, so a stored state always reads back:
:meth:`State.with_applied` and :meth:`State.with_sites` check every field
as :meth:`State.from_json` does (:class:`~.errors.ParseError`), and the
counts and the size of the text are refused with :class:`StateTooLarge`
before they would pass a cap (:meth:`State.stored_json`).

Two rules keep what the record says true, and :meth:`State.with_applied`
(the one writer of an equate's identity and sites) refuses a change that
breaks one of them with :class:`RecordConflict`:

- an equate's identity, its name, value, width and the type id of its
  enumeration, never changes once it is recorded: sites are merged only into
  an equate of the same identity;
- each display (one operand of one function) is held by at most one site of
  an equate: a site of a format-1 record stands for the display of every
  function at its address, so an equate never holds it beside a site of one
  function for the same operand (:meth:`State.with_split` writes it as one
  site per function first).

An operand is counted once however many displays of it the record holds
(:func:`operand_of`: Binary Ninja keys a display on the raw value of a token,
and the disassembly and the IL of one operand can carry two raw values).

Every capped field of the record follows one policy (:data:`CAP_POLICY`): a
change that would pass the cap of the equates, the sites or the stored text
is refused (:class:`StateTooLarge`), and the two lists of hints that only rank
names keep their newest entries: the recently used families are a list of the
most recent ones by definition, and the header enumerations hand back what
they drop (:attr:`State.headers_dropped`), so the command says so.  Nothing of
the record is ever dropped silently.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from types import MappingProxyType
from typing import Any, Collection, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from .corpus import SOURCES, is_identifier
from .errors import LimitError, ParseError
from .jsonio import dumps_compact, loads_bounded
from .values import VALID_WIDTHS, in_range

__all__ = [
    "CAP_POLICY",
    "FORMAT",
    "MAX_EQUATES",
    "MAX_HEADERS",
    "MAX_JSON",
    "MAX_RECENT",
    "MAX_SITES",
    "MAX_TEXT",
    "VERSION",
    "Equate",
    "OperandKey",
    "RecordConflict",
    "Site",
    "SiteKey",
    "State",
    "StateTooLarge",
    "operand_of",
]

FORMAT = "symbolic_constants.state"
VERSION = 2
MAX_EQUATES = 20_000
MAX_SITES = 500_000
MAX_JSON = 32 * 1024 * 1024
MAX_RECENT = 16
MAX_HEADERS = 4096
#: What each capped field of the record does at its cap: ``refused`` (the change raises :class:`StateTooLarge`, so
#: nothing is recorded), ``newest`` (a list of the most recent entries by definition: the recently used families) or
#: ``newest, said`` (the newest are kept and what is dropped is handed back, see :attr:`State.headers_dropped`).
CAP_POLICY = MappingProxyType({"equates": "refused", "sites": "refused", "text": "refused", "recent": "newest",
                               "headers": "newest, said"})
#: Longest family, enumeration, architecture and type id text a stored state holds.
MAX_TEXT = 256
_MAX_TEXT = MAX_TEXT  # the former private name
_MAX_ADDRESS = (1 << 64) - 1
_DOCUMENT_KEYS = frozenset({"format", "version", "base", "recent", "headers", "equates"})
_EQUATE_KEYS_1 = frozenset({"name", "value", "family", "enum", "width", "source", "sites"})
_EQUATE_KEYS = _EQUATE_KEYS_1 | {"type_id"}

#: ``(function start or None, address, operand, value, architecture)``: one display of one operand.
SiteKey = Tuple[Optional[int], int, int, int, str]
#: ``(function start or None, address, operand, architecture)``: one operand, whatever raw value its displays key on.
OperandKey = Tuple[Optional[int], int, int, str]


class StateTooLarge(LimitError):
    """A change would make the stored state pass one of its caps, so it cannot be recorded."""


class RecordConflict(ParseError):
    """A change would rewrite a recorded equate's identity (its value, width or type id) or make two sites of one
    equate hold one display; the record refuses it (see the module documentation)."""


def operand_of(site: "Site") -> OperandKey:
    """The operand a site is a display of: its function, address, operand index and architecture (one operand of
    one function, whatever raw value the display keys on)."""
    return (site.function, site.address, site.operand, site.arch)


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _expect(condition: bool, message: str) -> None:
    if not condition:
        raise ParseError(message)


def _text(value: object, what: str) -> str:
    _expect(isinstance(value, str) and len(value) <= MAX_TEXT, f"{what} must be a string of at most {MAX_TEXT} "
            "characters")
    return value  # type: ignore[return-value]


def _address(value: object, what: str = "address") -> int:
    _expect(_is_int(value) and 0 <= value <= _MAX_ADDRESS, f"invalid {what} {value!r}")  # type: ignore[operator]
    return value  # type: ignore[return-value]


def _check_site(address: object, operand: object, value: object, arch: object, display: object,
                typeid: object, function: object) -> None:
    """The checks of one stored site (shared by the reader and the writer)."""
    _address(address)
    _expect(_is_int(operand) and 0 <= operand <= 0xFFFFFFFF, f"invalid operand {operand!r}")  # type: ignore[operator]
    _expect(in_range(value), f"invalid site value {value!r}")
    _text(arch, "an architecture name")
    _expect(_is_int(display) and 0 <= display <= 255, f"invalid display type {display!r}")  # type: ignore[operator]
    _text(typeid, "a type id")
    if function is not None:
        _address(function, "function start")


def _check_equate(name: object, value: object, family: object, enum_type: object, width: object,
                  source: object, type_id: object) -> None:
    """The checks of one stored equate without its sites (shared by the reader and the writer)."""
    _expect(is_identifier(name), f"invalid equate name {str(name)[:64]!r}")
    _expect(in_range(value), "invalid equate value")
    _text(family, "a family name")
    _text(enum_type, "an enumeration name")
    _expect(bool(enum_type), "an equate names no enumeration")
    _expect(_is_int(width) and width in VALID_WIDTHS, "invalid equate width")
    _expect(source in SOURCES, "invalid equate source")
    _text(type_id, "a type id")


@dataclass(frozen=True)
class Site:
    """An operand an equate was applied to, the function whose display it is, and the display it had before.

    ``function`` is the start of the function that holds the display (None for a site of a format-1 record,
    which every function containing the address decides).
    """

    address: int
    operand: int
    value: int
    arch: str
    prev_display: int = 0
    prev_typeid: str = ""
    function: Optional[int] = None

    @property
    def key(self) -> SiteKey:
        return (self.function, self.address, self.operand, self.value, self.arch)

    @property
    def legacy_key(self) -> SiteKey:
        """The key of a format-1 site of the same operand (no function)."""
        return (None, self.address, self.operand, self.value, self.arch)

    def to_list(self) -> List[Any]:
        return [self.address, self.operand, self.value, self.arch, self.prev_display, self.prev_typeid,
                self.function]

    def validated(self) -> "Site":
        """This site, after the checks :meth:`from_list` makes (:class:`~.errors.ParseError` otherwise)."""
        _check_site(*self.to_list())
        return self

    @classmethod
    def from_list(cls, raw: object, version: int = VERSION) -> "Site":
        if version == 1:
            _expect(isinstance(raw, list) and len(raw) == 6, "a site is not [address, operand, value, arch, display, "
                    "type id]")
            address, operand, value, arch, display, typeid = raw  # type: ignore[misc]
            function = None
        else:
            _expect(isinstance(raw, list) and len(raw) == 7, "a site is not [address, operand, value, arch, display, "
                    "type id, function]")
            address, operand, value, arch, display, typeid, function = raw  # type: ignore[misc]
        _check_site(address, operand, value, arch, display, typeid, function)
        return cls(address, operand, value, arch, display, typeid, function)


@dataclass(frozen=True)
class Equate:
    """A name applied to operands: its value, family name, the enumeration showing it (its name when it was
    applied, and its type id; ``""`` when not known yet, for a format-1 record), width and source.

    ``nowhere`` is set (never stored, no part of comparisons) on an equate whose type id is not known when every
    display that decides its sites was read and none shows its name (``core.policy.equate_binding``): it shows
    nowhere, whatever its type id, so no decision takes it for unknown.  ``untold`` (never stored either) says why
    the type id of one that is neither bound nor shown nowhere could not be told."""

    name: str
    value: int
    family: str
    enum_type: str
    width: int
    source: str
    sites: Tuple[Site, ...] = ()
    type_id: str = ""
    nowhere: bool = field(default=False, compare=False)
    untold: str = field(default="", compare=False)

    @property
    def key(self) -> str:
        return f"{self.name}@{self.enum_type}"

    @property
    def operands(self) -> Tuple[OperandKey, ...]:
        """The operands the equate's sites are displays of, each once, in the order of their first site."""
        return tuple(dict.fromkeys(operand_of(site) for site in self.sites))

    def same_identity(self, other: "Equate") -> bool:
        """Whether ``other`` is this equate as recorded: the same name, enumeration name, width, value (at that width)
        and type id of its enumeration (``""``, a type id not known yet, is the same only as ``""``)."""
        mask = (1 << (8 * self.width)) - 1 if self.width in VALID_WIDTHS else -1
        return (self.name, self.enum_type, self.width, self.type_id) == \
            (other.name, other.enum_type, other.width, other.type_id) and \
            (self.value & mask) == (other.value & mask)

    def to_dict(self) -> Dict[str, Any]:
        return {"name": self.name, "value": self.value, "family": self.family, "enum": self.enum_type,
                "width": self.width, "source": self.source, "type_id": self.type_id,
                "sites": [site.to_list() for site in self.sites]}

    def check_fields(self) -> None:
        """The checks :meth:`from_dict` makes on the fields other than the sites (:class:`~.errors.ParseError`)."""
        _check_equate(self.name, self.value, self.family, self.enum_type, self.width, self.source, self.type_id)

    @classmethod
    def from_dict(cls, raw: object, budget: int, version: int = VERSION) -> "Equate":
        keys = _EQUATE_KEYS_1 if version == 1 else _EQUATE_KEYS
        _expect(isinstance(raw, dict) and set(raw) == keys, "an equate has the wrong keys")
        type_id = "" if version == 1 else raw["type_id"]  # type: ignore[index]
        _check_equate(raw["name"], raw["value"], raw["family"], raw["enum"], raw["width"], raw["source"],  # type: ignore[index]
                      type_id)
        sites = raw["sites"]  # type: ignore[index]
        _expect(isinstance(sites, list), "the sites of an equate are not a list")
        if len(sites) > budget:
            raise LimitError(f"more than {MAX_SITES} recorded sites")
        return cls(raw["name"], raw["value"], raw["family"], raw["enum"], raw["width"], raw["source"],  # type: ignore[index]
                   tuple(Site.from_list(item, version) for item in sites), type_id)


def _one_site_per_display(key: str, sites: Sequence[Site], added: Sequence[Site]) -> None:
    """:class:`RecordConflict` when one of the ``added`` sites holds a display another site of the equate ``key``
    holds too: a site of a format-1 record (no function) stands for the display of every function at its address,
    so it may not stand beside a site of one function for the same operand (and value), nor the other way round."""
    legacy = {site.legacy_key for site in sites if site.function is None}
    exact = {site.legacy_key for site in sites if site.function is not None}
    for site in added:
        if site.legacy_key in legacy and site.legacy_key in exact:
            raise RecordConflict(f"a site of {key[:160]} at {site.address:#x} would hold a display that another site "
                                 "of it holds (one of a format-1 record, which stands for every function there)")


@dataclass(frozen=True)
class State:
    """Every equate of a view, the image base its sites belong to and the recently used families.

    ``origin`` is the stored text this state was read from (None when no record was stored); it takes no part in
    comparisons and carries over to every state derived from this one.  ``headers_dropped`` holds the header
    enumeration names :meth:`with_headers` dropped at the cap since the state was read (the oldest first); it is never
    stored, takes no part in comparisons and carries over too, so the command that made the change says so.
    """

    base: Optional[int] = None
    equates: Tuple[Equate, ...] = ()
    recent: Tuple[str, ...] = ()
    headers: Tuple[str, ...] = ()
    version: int = VERSION
    origin: Optional[str] = field(default=None, compare=False)
    headers_dropped: Tuple[str, ...] = field(default=(), compare=False)

    def __bool__(self) -> bool:
        return bool(self.equates or self.recent or self.headers)

    @property
    def site_count(self) -> int:
        return sum(len(equate.sites) for equate in self.equates)

    def equate(self, key: str) -> Optional[Equate]:
        return next((equate for equate in self.equates if equate.key == key), None)

    def _checked(self, state: "State") -> "State":
        if len(state.equates) > MAX_EQUATES:
            raise StateTooLarge(f"more than {MAX_EQUATES} equates")
        if state.site_count > MAX_SITES:
            raise StateTooLarge(f"more than {MAX_SITES} recorded sites")
        return state

    def with_applied(self, equate: Equate, sites: Iterable[Site]) -> "State":
        """Record ``sites`` for ``equate``; a site recorded before for the same display (same key) is replaced by the
        new one, in its place: its previous display is the one the caller decided to keep for this application
        (see ``core.policy.previous_display``, which carries the earlier one over only while the operand showed the
        equate's enumeration).

        The equate and the new sites are checked as :meth:`from_json` checks
        them (:class:`~.errors.ParseError`), so the state stays readable.  An
        equate recorded before keeps its identity: ``equate`` must have the
        same name, value, width and type id (:meth:`Equate.same_identity`),
        and the recorded equate keeps its family and source too; and no site
        may hold a display that another site of the equate holds (a site of a
        format-1 record beside one of a function for the same operand).
        :class:`RecordConflict` otherwise: nothing of the record is rewritten.
        """
        equate.check_fields()
        existing = self.equate(equate.key)
        if existing is not None and not existing.same_identity(equate):
            raise RecordConflict(f"the record holds {equate.key[:160]} with the value {existing.value:#x}, "
                                 f"{8 * existing.width} bits and the type id {existing.type_id or 'not known'}, not "
                                 f"{equate.value:#x}, {8 * equate.width} bits and {equate.type_id or 'none'}")
        known = list(existing.sites) if existing is not None else []
        index = {site.key: position for position, site in enumerate(known)}
        added: List[Site] = []
        for site in sites:
            checked = site.validated()
            added.append(checked)
            if site.key in index:
                known[index[site.key]] = checked
            else:
                index[site.key] = len(known)
                known.append(checked)
        _one_site_per_display(equate.key, known, added)
        merged = replace(existing if existing is not None else equate, sites=tuple(known))
        if existing is None:
            equates = self.equates + (merged,)
        else:
            equates = tuple(merged if item.key == equate.key else item for item in self.equates)
        return self._checked(replace(self, equates=equates))

    def with_sites(self, key: str, sites: Sequence[Site]) -> "State":
        """``key``'s sites replaced by ``sites`` (an equate left without sites is removed; each site is checked)."""
        if not sites:
            return self.without(key)
        checked = tuple(site.validated() for site in sites)
        equates = tuple(replace(item, sites=checked) if item.key == key else item for item in self.equates)
        return self._checked(replace(self, equates=equates))

    def with_type_ids(self, type_ids: Mapping[str, str], nowhere: Collection[str] = (),
                      untold: Optional[Mapping[str, str]] = None) -> "State":
        """Equates (by key) that have no type id yet take the one ``type_ids`` gives them (each is checked); of those
        that have none, the ones of ``nowhere`` are marked as shown nowhere (:attr:`Equate.nowhere`) and the ones of
        ``untold`` keep why it could not be told (:attr:`Equate.untold`)."""
        untold = untold or {}
        equates = []
        for item in self.equates:
            given = type_ids.get(item.key, "")
            if given and not item.type_id:
                _text(given, "a type id")
                item = replace(item, type_id=given, nowhere=False, untold="")
            elif not item.type_id and item.key in nowhere:
                item = replace(item, nowhere=True, untold="")
            elif not item.type_id and item.key in untold:
                item = replace(item, nowhere=False, untold=untold[item.key])
            equates.append(item)
        return replace(self, equates=tuple(equates))

    def without(self, key: str) -> "State":
        return replace(self, equates=tuple(item for item in self.equates if item.key != key))

    def with_split(self, key: str, legacy_key: SiteKey, sites: Sequence[Site]) -> "State":
        """The site ``legacy_key`` of the equate ``key`` (a site of a format-1 record, which names no function)
        written again, in its place, as ``sites``: one per function it stands for (every function of its architecture
        at its address, see ``core.policy.legacy_split``), each with its previous display, so the record says the
        same as before in the form a site of one function can stand beside.

        A site the equate holds already under the key of one of ``sites`` keeps its place (it is the more recent),
        each new site is checked as :meth:`from_json` checks it, and an equate left without sites is removed.  A
        state without that equate or site is returned as it is.
        """
        equate = self.equate(key)
        if equate is None or all(site.key != legacy_key for site in equate.sites):
            return self
        held = {site.key for site in equate.sites if site.key != legacy_key}
        kept: List[Site] = []
        for site in equate.sites:
            if site.key != legacy_key:
                kept.append(site)
                continue
            for part in sites:
                checked = part.validated()
                if checked.key not in held:
                    held.add(checked.key)
                    kept.append(checked)
        return self.with_sites(key, kept)

    def without_sites(self, removals: Mapping[str, Collection[SiteKey]]) -> "State":
        """The site keys ``removals[equate key]`` taken out of their equates, in one pass over the state.

        An equate left without sites is removed.  Used when sites move to
        another equate (by their exact key: a site of a format-1 record is
        never taken out by a move, see :meth:`with_split`): one pass over the
        state however many sites move, instead of one rebuild per site (each
        collection of keys is made a set first, so every site is checked in
        constant time).
        """
        equates = []
        for item in self.equates:
            keys = removals.get(item.key)
            if not keys:
                equates.append(item)
                continue
            if not isinstance(keys, (set, frozenset)):
                keys = frozenset(keys)
            remaining = tuple(site for site in item.sites if site.key not in keys)
            if remaining:
                equates.append(replace(item, sites=remaining))
        return replace(self, equates=tuple(equates))

    def touch_family(self, name: str) -> "State":
        """``name`` moved to the front of the recently used families (at most :data:`MAX_RECENT`).

        A name the reader would refuse (empty, not text, longer than
        :data:`MAX_TEXT`) is not recorded.
        """
        if not isinstance(name, str) or not name or len(name) > MAX_TEXT:
            return self
        recent = (name,) + tuple(item for item in self.recent if item != name)
        return replace(self, recent=recent[:MAX_RECENT])

    def with_headers(self, names: Iterable[str]) -> "State":
        """Record enumerations created by the header importer (their names rank as header sources).

        Each name is checked as :meth:`from_json` checks it (:class:`~.errors.ParseError`).  At most
        :data:`MAX_HEADERS` names are kept, the newest; the names dropped are added to :attr:`headers_dropped`
        (see :data:`CAP_POLICY`).  A name imported again moves to the newest end, so the cap drops the enumeration
        imported longest ago, never one the user has just imported again.
        """
        merged = list(self.headers)
        for name in names:
            _text(name, "an enumeration name")
            if name in merged:
                merged.remove(name)
            merged.append(name)
        dropped = tuple(merged[:max(0, len(merged) - MAX_HEADERS)])
        kept = merged[len(dropped):]
        return replace(self, headers=tuple(kept), headers_dropped=self.headers_dropped + dropped)

    def at_base(self, base: Optional[int]) -> "State":
        """The state with its sites (and the functions that hold them) moved to image base ``base`` (recorded when
        none was)."""
        if base is None:
            return self
        _address(base, "image base")
        if self.base is None or self.base == base:
            return replace(self, base=base)
        delta = base - self.base

        def moved(address: int, what: str) -> int:
            target = address + delta
            if not 0 <= target <= _MAX_ADDRESS:
                raise ParseError(f"{what} {address:#x} moves outside the address space at base {base:#x}")
            return target

        equates = []
        for equate in self.equates:
            sites = tuple(replace(site, address=moved(site.address, "site"),
                                  function=None if site.function is None else moved(site.function, "function"))
                          for site in equate.sites)
            equates.append(replace(equate, sites=sites))
        return replace(self, base=base, equates=tuple(equates))

    def to_json(self) -> str:
        return dumps_compact({"format": FORMAT, "version": VERSION, "base": self.base,
                              "recent": list(self.recent), "headers": list(self.headers),
                              "equates": [equate.to_dict() for equate in self.equates]})

    def stored_json(self) -> str:
        """:meth:`to_json` for storing: :class:`StateTooLarge` when :meth:`from_json` would refuse its length."""
        text = self.to_json()
        if len(text) > MAX_JSON:
            raise StateTooLarge(f"the stored equates would take {len(text)} characters, more than {MAX_JSON}")
        return text

    @classmethod
    def from_json(cls, raw: object) -> "State":
        """Parse a stored document strictly (see the module documentation); the state remembers ``raw``."""
        _expect(isinstance(raw, str), f"the stored state is a {type(raw).__name__}, not JSON text")
        document = loads_bounded(raw, MAX_JSON)  # type: ignore[arg-type]
        _expect(isinstance(document, dict), "the stored state is not a JSON object")
        _expect(document.get("format") == FORMAT, "the stored state has an unknown format")
        version = document.get("version")
        _expect(_is_int(version) and version >= 1, f"the stored state has an invalid version {version!r}")
        if version > VERSION:
            raise ParseError(f"the stored state was written by a newer version of this plugin (format {version})")
        _expect(set(document) == _DOCUMENT_KEYS, "the stored state has missing or unknown keys")
        base = document["base"]
        if base is not None:
            _address(base, "image base")
        recent, headers, raw_equates = document["recent"], document["headers"], document["equates"]
        _expect(isinstance(recent, list) and len(recent) <= MAX_RECENT, "invalid recently used families")
        _expect(isinstance(headers, list) and len(headers) <= MAX_HEADERS, "invalid header enumerations")
        _expect(isinstance(raw_equates, list), "the equates are not a list")
        if len(raw_equates) > MAX_EQUATES:
            raise LimitError(f"more than {MAX_EQUATES} equates")
        equates: List[Equate] = []
        budget = MAX_SITES
        keys = set()
        for item in raw_equates:
            equate = Equate.from_dict(item, budget, version)
            budget -= len(equate.sites)
            _expect(equate.key not in keys, f"the equate {equate.key[:80]} is stored twice")
            keys.add(equate.key)
            equates.append(equate)
        return cls(base, tuple(equates), tuple(_text(name, "a family name") for name in recent),
                   tuple(_text(name, "an enumeration name") for name in headers), VERSION, raw)  # type: ignore[arg-type]
