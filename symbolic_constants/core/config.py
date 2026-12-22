"""Settings schema and their validation into :class:`Options`.

Every key is ``symbolic_constants.<name>``; :data:`SETTINGS` lists
``(name, properties)`` in registration order.  :func:`options_from_values`
never fails on a bad stored value: it falls back to the default and
returns a warning.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Dict, List, Tuple

from .errors import ParseError

__all__ = [
    "BUNDLED_SETS",
    "SETTINGS",
    "SETTINGS_GROUP",
    "SETTINGS_TITLE",
    "Options",
    "key",
    "options_from_values",
]

SETTINGS_GROUP = "symbolic_constants"
SETTINGS_TITLE = "Symbolic Constants"
BUNDLED_SETS = ("auto", "all", "windows", "linux", "none")
MIN_CANDIDATES = 20
MAX_CANDIDATES = 5000
_IGNORE = ("SettingsProjectScope", "SettingsResourceScope")

#: ``(name, properties)`` of every setting, in registration order.
SETTINGS: Tuple[Tuple[str, Dict[str, Any]], ...] = (
    ("bundledSets", {
        "title": "Bundled constant sets",
        "type": "string",
        "default": "auto",
        "enum": list(BUNDLED_SETS),
        "enumDescriptions": [
            "The set of the view's operating system (Windows or Linux); none for other platforms.",
            "Every bundled set, also those of other operating systems (listed last).",
            "The Windows set (win32metadata) for every view.",
            "The Linux set (musl) for every view.",
            "No bundled set: only enumerations of the view, its type libraries and imported headers.",
        ],
        "description": "Which bundled #define constants are searched for names.",
        "ignore": list(_IGNORE),
    }),
    ("typeLibraries", {
        "title": "Search type library enumerations",
        "type": "boolean",
        "default": True,
        "description": "Also search the enumerations of the view's type libraries that are not imported into the "
                       "view yet; a chosen one is imported.",
        "ignore": list(_IGNORE),
    }),
    ("maxCandidates", {
        "title": "Names listed",
        "type": "number",
        "default": 300,
        "minValue": MIN_CANDIDATES,
        "maxValue": MAX_CANDIDATES,
        "description": "The most names the list of a value shows, in rank order.",
        "ignore": list(_IGNORE),
    }),
    ("overwrite", {
        "title": "Replace existing constant displays",
        "type": "boolean",
        "default": False,
        "description": "The default of the checkbox that lets a command replace a display another command or the "
                       "user already set on an operand (hexadecimal, character, another enumeration).",
        "ignore": list(_IGNORE),
    }),
    ("showReport", {
        "title": "Show report",
        "type": "boolean",
        "default": True,
        "description": "Show a Markdown report after a command (headless runs write it to the log).",
        "ignore": list(_IGNORE),
    }),
)


def key(name: str) -> str:
    """The full settings key of ``name``."""
    return f"{SETTINGS_GROUP}.{name}"


@dataclass(frozen=True, slots=True)
class Options:
    """A validated snapshot of the settings.

    ``problems`` names the settings whose stored values could not be used as they are (their defaults were
    taken instead, or for a number out of range the nearest limit), so each command can say so; it takes no
    part in comparisons.
    """

    bundled_sets: str = "auto"
    type_libraries: bool = True
    max_candidates: int = 300
    overwrite: bool = False
    show_report: bool = True
    problems: Tuple[str, ...] = field(default=(), compare=False)

    def __post_init__(self) -> None:
        if not isinstance(self.problems, tuple) or not all(isinstance(text, str) for text in self.problems):
            raise ParseError("problems must be a tuple of texts")
        if self.bundled_sets not in BUNDLED_SETS:
            raise ParseError(f"unknown bundled set {self.bundled_sets!r}")
        for name in ("type_libraries", "overwrite", "show_report"):
            if not isinstance(getattr(self, name), bool):
                raise ParseError(f"{name} must be true or false")
        if isinstance(self.max_candidates, bool) or not isinstance(self.max_candidates, int) or \
                not MIN_CANDIDATES <= self.max_candidates <= MAX_CANDIDATES:
            raise ParseError(f"max_candidates must be an int from {MIN_CANDIDATES} to {MAX_CANDIDATES}")


def _shown(value: Any) -> str:
    """``repr(value)`` cut to 80 characters (a stored setting can hold anything, of any size)."""
    try:
        text = repr(value)
    except Exception:  # an object whose repr fails is still only a bad setting
        text = f"<{type(value).__name__}>"
    return text if len(text) <= 80 else text[:77] + "..."


def _flag(values: Mapping, name: str, default: bool, warnings: List[str]) -> bool:
    if name not in values:
        return default
    value = values[name]
    if isinstance(value, bool):
        return value
    warnings.append(f"{key(name)}: expected true or false, got {_shown(value)}; using {str(default).lower()}")
    return default


def options_from_values(values: Mapping) -> Tuple[Options, Tuple[str, ...]]:
    """Options from raw setting values (by short name; missing ones take their defaults) and warnings."""
    if not isinstance(values, Mapping):
        raise ParseError(f"setting values must be a mapping, not {type(values).__name__}")
    warnings: List[str] = []
    bundled = values.get("bundledSets", "auto")
    if not isinstance(bundled, str) or bundled not in BUNDLED_SETS:
        warnings.append(f"{key('bundledSets')}: unknown value {_shown(bundled)}; using 'auto'")
        bundled = "auto"
    count: Any = values.get("maxCandidates", 300)
    if isinstance(count, float) and count.is_integer():
        count = int(count)
    if isinstance(count, bool) or not isinstance(count, int):
        warnings.append(f"{key('maxCandidates')}: expected a number, got {_shown(count)}; using 300")
        count = 300
    elif not MIN_CANDIDATES <= count <= MAX_CANDIDATES:
        clamped = min(MAX_CANDIDATES, max(MIN_CANDIDATES, count))
        warnings.append(f"{key('maxCandidates')}: {count} is outside {MIN_CANDIDATES} to {MAX_CANDIDATES}; "
                        f"using {clamped}")
        count = clamped
    options = Options(bundled, _flag(values, "typeLibraries", True, warnings), count,
                      _flag(values, "overwrite", False, warnings), _flag(values, "showReport", True, warnings))
    return options, tuple(warnings)
