"""
types - type annotations which are shared across modules

See https://www.python-ldap.org/ for details.
"""

from __future__ import annotations

import sys
from collections.abc import MutableMapping, Sequence
from typing import TYPE_CHECKING, Optional, Union

from ldap.pkginfo import __version__  # noqa: F401


# ParamSpec is only meant for annotations, import it from here under TYPE_CHECKING (it is
# missing at runtime with Python 3.9, and deliberately left out of __all__)
if sys.version_info >= (3, 10):  # workaround for mypy, which cannot distinguish between real imports in except clause
    from typing import ParamSpec as ParamSpec, TypeAlias  # noqa: PLC0414 (re-export)
elif TYPE_CHECKING:
    from typing_extensions import ParamSpec as ParamSpec, TypeAlias  # noqa: PLC0414 (re-export)
else:
    TypeAlias = object

__all__ = [
    'LDAPAddModList',
    'LDAPControlTuple',
    'LDAPControlTuples',
    'LDAPEncodedControlTuple',
    'LDAPEncodedRequestControlTuple',
    'LDAPEntryDict',
    'LDAPModList',
    'LDAPModListAddEntry',
    'LDAPModListEntry',
    'LDAPModListModifyEntry',
    'LDAPModifyModList',
    'LDAPSearchResult',
    'TypeAlias',
]

LDAPModListAddEntry = tuple[str, list[bytes]]
"""The type of an addition entry in a modlist."""

LDAPModListModifyEntry = tuple[int, str, Optional[Union[bytes, list[bytes]]]]
"""The type of a modification entry in a modlist."""

LDAPModListEntry = Union[LDAPModListAddEntry, LDAPModListModifyEntry]
"""The type of any kind of entry in a modlist."""

LDAPAddModList = Sequence[LDAPModListAddEntry]
"""The type of an add modlist."""

LDAPModifyModList = Sequence[LDAPModListModifyEntry]
"""The type of a modify modlist."""

LDAPModList = Sequence[LDAPModListEntry]
"""The type of a mixed modlist."""

LDAPEntryDict = MutableMapping[str, list[bytes]]
"""The type used to store attribute-value mappings for a given LDAP entry
(attribute name, list of binary values)."""

LDAPControlTuple = tuple[str, str, Optional[str]]
"""The type used to store controls found in LDIF records, in their textual
form (type, criticality, value)."""

LDAPControlTuples = list[LDAPControlTuple]
"""The type used to store control lists found in LDIF records."""

LDAPEncodedControlTuple = tuple[str, bool, Optional[bytes]]
"""The type used to exchange controls with the C module (type, criticality,
BER-encoded value)."""

LDAPEncodedRequestControlTuple = tuple[Optional[str], bool, Optional[bytes]]
"""The type produced by :py:func:`ldap.controls.RequestControlTuples`. It
differs from :py:data:`LDAPEncodedControlTuple` only in that
:py:attr:`ldap.controls.RequestControl.controlType` may be unset, which is
rejected at runtime."""

LDAPSearchResult = tuple[str, LDAPEntryDict]
"""The type of a search result, a tuple with a DN string and a dict of
attributes."""
