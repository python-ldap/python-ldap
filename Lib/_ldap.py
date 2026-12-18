# Keep names available pre-3.5.0 around
"""
Stub module exposing what used to be available at _ldap.

It will go away evetually, use ldap._ldap if you need it.
"""

# FIXME: raise a warning in 4.0, remove this in 5.0
from ldap._ldap import *
from ldap._ldap import (
    __author__,  # noqa: F401
    __license__,  # noqa: F401
    __version__,  # noqa: F401
    # not in ldap._ldap.__all__ since the ldap package replaces them
    get_option,  # noqa: F401
    initialize,  # noqa: F401
    set_option,  # noqa: F401
)
# _VENDOR_VERSION_RUNTIME is missing above, this is intentional as it never
# existed in a released version, import it from ldap._ldap
