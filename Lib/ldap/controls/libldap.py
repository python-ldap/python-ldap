"""
controls.libldap - LDAP controls wrapper classes with en-/decoding done
by OpenLDAP functions

See https://www.python-ldap.org/ for details.
"""

from __future__ import annotations

from pyasn1.error import PyAsn1Error

import ldap
from ldap import _ldap
from ldap.controls import KNOWN_RESPONSE_CONTROLS, LDAPControl, RequestControl
from ldap.pkginfo import __version__


assert _ldap.__version__ == __version__, ImportError(
    f'ldap {__version__} and _ldap {_ldap.__version__} version mismatch!'
)


class AssertionControl(RequestControl):
    """
    LDAP Assertion control, as defined in RFC 4528

    filterstr
      LDAP filter string specifying which assertions have to match
      so that the server processes the operation
    """

    controlType = ldap.CONTROL_ASSERT

    def __init__(self, criticality: bool = True, filterstr: str = '(objectClass=*)') -> None:
        self.criticality = criticality
        self.filterstr = filterstr

    def encodeControlValue(self) -> bytes:
        return _ldap.encode_assertion_control(self.filterstr)


class MatchedValuesControl(RequestControl):
    """
    LDAP Matched Values control, as defined in RFC 3876

    filterstr
      LDAP filter string specifying which attribute values
      should be returned
    """

    controlType = ldap.CONTROL_VALUESRETURNFILTER

    def __init__(
        self,
        criticality: bool = False,
        filterstr: str = '(objectClass=*)',
    ) -> None:
        self.criticality = criticality
        self.filterstr = filterstr

    def encodeControlValue(self) -> bytes:
        return _ldap.encode_valuesreturnfilter_control(self.filterstr)


class SimplePagedResultsControl(LDAPControl):
    """
    LDAP Control Extension for Simple Paged Results Manipulation

    size
      Page size requested (number of entries to be returned)
    cookie
      Cookie string received with last page
    """

    controlType = ldap.CONTROL_PAGEDRESULTS

    def __init__(self, criticality: bool = False, size: int | None = None, cookie: str | bytes | None = None) -> None:
        self.criticality = criticality
        self.size, self.cookie = size, cookie

    def encodeControlValue(self) -> bytes:
        if self.size is None or self.cookie is None:
            raise TypeError('size and cookie must be set')
        return _ldap.encode_page_control(self.size, self.cookie)

    def decodeControlValue(self, encodedControlValue: bytes | None) -> None:
        if encodedControlValue is None:
            raise PyAsn1Error('control value missing')
        self.size, self.cookie = _ldap.decode_page_control(encodedControlValue)


KNOWN_RESPONSE_CONTROLS[ldap.CONTROL_PAGEDRESULTS] = SimplePagedResultsControl
