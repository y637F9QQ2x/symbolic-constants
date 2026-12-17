"""The per-view record of applied names (the Equates table), stored as versioned JSON.

A :class:`State` is immutable; every change returns a new one.  Each
:class:`Equate` keeps the operand sites it was applied to with the display
each site had before, so Remove Equate can put it back.  The image base is
recorded with the sites, and :meth:`State.at_base` moves them when the view
was rebased.  :meth:`State.from_json` is strict: a document of a newer
version, with a wrong type or beyond the caps raises
:class:`~.errors.ParseError` and is never silently replaced.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Any, Collection, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from .corpus import SOURCES, is_identifier
from .errors import LimitError, ParseError
from .jsonio import dumps_compact, loads_bounded
from .values import VALID_WIDTHS, in_range

__all__ = [
    "FORMAT",
    "MAX_EQUATES",
    "MAX_HEADERS",
    "MAX_JSON",
    "MAX_RECENT",
    "MAX_SITES",
    "VERSION",
    "Equate",
    "Site",
    "State",
]

FORMAT = "symbolic_constants.state"
VERSION = 1
MAX_EQUATES = 20_000
MAX_SITES = 500_000
MAX_JSON = 32 * 1024 * 1024
MAX_RECENT = 16
MAX_HEADERS = 4096
_MAX_ADDRESS = (1 << 64) - 1
_MAX_TEXT = 256
_DOCUMENT_KEYS = frozenset({"format", "version", "base", "recent", "headers", "equates"})
_EQUATE_KEYS = frozenset({"name", "value", "family", "enum", "width", "source", "sites"})


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _expect(condition: bool, message: str) -> None:
    if not condition:
        raise ParseError(message)


def _text(value: object, what: str) -> str:
    _expect(isinstance(value, str) and len(value) <= _MAX_TEXT, f"{what} must be a string of at most {_MAX_TEXT} "
            "characters")
    return value  # type: ignore[return-value]


def _address(value: object, what: str = "address") -> int:
    _expect(_is_int(value) and 0 <= value <= _MAX_ADDRESS, f"invalid {what} {value!r}")  # type: ignore[operator]
    return value  # type: ignore[return-value]


@dataclass(frozen=True)
class Site:
    """An operand an equate was applied to, and the display it had before."""

    address: int
    operand: int
    value: int
    arch: str
    prev_display: int = 0
    prev_typeid: str = ""

    @property
    def key(self) -> Tuple[int, int, int, str]:
        return (self.address, self.operand, self.value, self.arch)

    def to_list(self) -> List[Any]:
        return [self.address, self.operand, self.value, self.arch, self.prev_display, self.prev_typeid]

    @classmethod
    def from_list(cls, raw: object) -> "Site":
        _expect(isinstance(raw, list) and len(raw) == 6, "a site is not [address, operand, value, arch, display, "
                "type id]")
        address, operand, value, arch, display, typeid = raw  # type: ignore[misc]
        _address(address)
        _expect(_is_int(operand) and 0 <= operand <= 0xFFFFFFFF, f"invalid operand {operand!r}")
        _expect(in_range(value), f"invalid site value {value!r}")
        _text(arch, "an architecture name")
        _expect(_is_int(display) and 0 <= display <= 255, f"invalid display type {display!r}")
        _text(typeid, "a type id")
        return cls(address, operand, value, arch, display, typeid)


@dataclass(frozen=True)
class Equate:
    """A name applied to operands: its value, family name, the enumeration showing it, width and source."""

    name: str
    value: int
    family: str
    enum_type: str
    width: int
    source: str
    sites: Tuple[Site, ...] = ()

    @property
    def key(self) -> str:
        return f"{self.name}@{self.enum_type}"

    def to_dict(self) -> Dict[str, Any]:
        return {"name": self.name, "value": self.value, "family": self.family, "enum": self.enum_type,
                "width": self.width, "source": self.source, "sites": [site.to_list() for site in self.sites]}

    @classmethod
    def from_dict(cls, raw: object, budget: int) -> "Equate":
        _expect(isinstance(raw, dict) and set(raw) == _EQUATE_KEYS, "an equate has the wrong keys")
        _expect(is_identifier(raw["name"]), f"invalid equate name {str(raw['name'])[:64]!r}")
        _expect(in_range(raw["value"]), "invalid equate value")
        family = _text(raw["family"], "a family name")
        enum_type = _text(raw["enum"], "an enumeration name")
        _expect(bool(enum_type), "an equate names no enumeration")
        _expect(_is_int(raw["width"]) and raw["width"] in VALID_WIDTHS, "invalid equate width")
        _expect(raw["source"] in SOURCES, "invalid equate source")
        sites = raw["sites"]
        _expect(isinstance(sites, list), "the sites of an equate are not a list")
        if len(sites) > budget:
            raise LimitError(f"more than {MAX_SITES} recorded sites")
        return cls(raw["name"], raw["value"], family, enum_type, raw["width"], raw["source"],
                   tuple(Site.from_list(item) for item in sites))


@dataclass(frozen=True)
class State:
    """Every equate of a view, the image base its sites belong to and the recently used families."""

    base: Optional[int] = None
    equates: Tuple[Equate, ...] = ()
    recent: Tuple[str, ...] = ()
    headers: Tuple[str, ...] = ()
    version: int = VERSION

    def __bool__(self) -> bool:
        return bool(self.equates or self.recent or self.headers)

    @property
    def site_count(self) -> int:
        return sum(len(equate.sites) for equate in self.equates)

    def equate(self, key: str) -> Optional[Equate]:
        return next((equate for equate in self.equates if equate.key == key), None)

    def _checked(self, state: "State") -> "State":
        if len(state.equates) > MAX_EQUATES:
            raise LimitError(f"more than {MAX_EQUATES} equates")
        if state.site_count > MAX_SITES:
            raise LimitError(f"more than {MAX_SITES} recorded sites")
        return state

    def with_applied(self, equate: Equate, sites: Iterable[Site]) -> "State":
        """Record ``sites`` for ``equate``; a site recorded before keeps its first previous display."""
        existing = self.equate(equate.key)
        known = list(existing.sites) if existing is not None else []
        keys = {site.key for site in known}
        for site in sites:
            if site.key not in keys:
                keys.add(site.key)
                known.append(site)
        merged = replace(equate, sites=tuple(known))
        if existing is None:
            equates = self.equates + (merged,)
        else:
            equates = tuple(merged if item.key == equate.key else item for item in self.equates)
        return self._checked(replace(self, equates=equates))

    def with_sites(self, key: str, sites: Sequence[Site]) -> "State":
        """``key``'s sites replaced by ``sites`` (an equate left without sites is removed)."""
        if not sites:
            return self.without(key)
        equates = tuple(replace(item, sites=tuple(sites)) if item.key == key else item for item in self.equates)
        return self._checked(replace(self, equates=equates))

    def without(self, key: str) -> "State":
        return replace(self, equates=tuple(item for item in self.equates if item.key != key))

    def without_sites(self, removals: Mapping[str, Collection[Tuple[int, int, int, str]]]) -> "State":
        """The site keys ``removals[equate key]`` taken out of their equates, in one pass over the state.

        An equate left without sites is removed.  Used when sites move to
        another equate (one pass however many sites move, instead of one
        rebuild per site).
        """
        equates = []
        for item in self.equates:
            keys = removals.get(item.key)
            if not keys:
                equates.append(item)
                continue
            remaining = tuple(site for site in item.sites if site.key not in keys)
            if remaining:
                equates.append(replace(item, sites=remaining))
        return replace(self, equates=tuple(equates))

    def touch_family(self, name: str) -> "State":
        """``name`` moved to the front of the recently used families (at most :data:`MAX_RECENT`)."""
        if not isinstance(name, str) or not name:
            return self
        recent = (name,) + tuple(item for item in self.recent if item != name)
        return replace(self, recent=recent[:MAX_RECENT])

    def with_headers(self, names: Iterable[str]) -> "State":
        """Record enumerations created by the header importer (their names rank as header sources)."""
        merged = list(self.headers)
        for name in names:
            if name not in merged:
                merged.append(name)
        if len(merged) > MAX_HEADERS:
            merged = merged[-MAX_HEADERS:]
        return replace(self, headers=tuple(merged))

    def at_base(self, base: Optional[int]) -> "State":
        """The state with its sites moved to image base ``base`` (recorded when none was)."""
        if base is None:
            return self
        _address(base, "image base")
        if self.base is None or self.base == base:
            return replace(self, base=base)
        delta = base - self.base
        equates = []
        for equate in self.equates:
            moved = []
            for site in equate.sites:
                address = site.address + delta
                if not 0 <= address <= _MAX_ADDRESS:
                    raise ParseError(f"site {site.address:#x} moves outside the address space at base {base:#x}")
                moved.append(replace(site, address=address))
            equates.append(replace(equate, sites=tuple(moved)))
        return replace(self, base=base, equates=tuple(equates))

    def to_json(self) -> str:
        return dumps_compact({"format": FORMAT, "version": self.version, "base": self.base,
                              "recent": list(self.recent), "headers": list(self.headers),
                              "equates": [equate.to_dict() for equate in self.equates]})

    @classmethod
    def from_json(cls, raw: object) -> "State":
        """Parse a stored document strictly (see the module documentation)."""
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
            equate = Equate.from_dict(item, budget)
            budget -= len(equate.sites)
            _expect(equate.key not in keys, f"the equate {equate.key[:80]} is stored twice")
            keys.add(equate.key)
            equates.append(equate)
        return cls(base, tuple(equates), tuple(_text(name, "a family name") for name in recent),
                   tuple(_text(name, "an enumeration name") for name in headers), VERSION)
