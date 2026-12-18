"""Definitions for constants exported by OpenLDAP

This file lists all constants we know about, even those that aren't
available in the OpenLDAP version python-ldap is compiled against.

The information serves two purposes:

- Generate a C header with the constants
- Provide support for building documentation without compiling python-ldap

"""

from __future__ import annotations

from collections.abc import Sequence
from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    import pathlib

# This module cannot import anything from ldap.
# When building documentation, it is used to initialize ldap.__init__.


class Constant:
    """Base class for a definition of an OpenLDAP constant"""

    c_template: str | None = None

    def __init__(
        self,
        name: str,
        optional: bool = False,
        requirements: Sequence[str] = (),
        doc: str | None = None,
    ) -> None:
        self.name = name
        if optional:
            self_requirement = f'defined(LDAP_{self.name})'
            requirements = list(requirements) + [self_requirement]
        self.requirements = requirements
        self.doc = self.__doc__ = doc


class Error(Constant):
    """Definition for an OpenLDAP error code

    This is a constant at the C level; in Python errors are provided as
    exception classes.
    """

    c_template = 'add_err({self_.name});'


class Int(Constant):
    """Definition for an OpenLDAP integer constant"""

    c_template = 'add_int({self_.name});'


class TLSInt(Int):
    """Definition for a TLS integer constant -- requires HAVE_TLS"""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        requirements = list(kwargs.get('requirements', ()))
        kwargs['requirements'] = ['HAVE_TLS'] + requirements
        super().__init__(*args, **kwargs)


class Feature(Constant):
    """Definition for a feature: 0 or 1 based on a C #ifdef"""

    c_template = '\n'.join(  # noqa: FLY002
        [
            '',
            '#ifdef {self_.c_feature}',
            'if (PyModule_AddIntConstant(m, "{self_.name}", 1) != 0) goto error;',
            '#else',
            'if (PyModule_AddIntConstant(m, "{self_.name}", 0) != 0) goto error;',
            '#endif',
            '',
        ]
    )

    def __init__(self, name: str, c_feature: str, **kwargs: Any) -> None:
        super().__init__(name, **kwargs)
        self.c_feature = c_feature


class Str(Constant):
    c_template = 'add_string({self_.name});'


API_2004 = 'LDAP_API_VERSION >= 2004'

CONSTANTS = (
    Error('ADMINLIMIT_EXCEEDED'),
    Error('AFFECTS_MULTIPLE_DSAS'),
    Error('ALIAS_DEREF_PROBLEM'),
    Error('ALIAS_PROBLEM'),
    Error('ALREADY_EXISTS'),
    Error('AUTH_METHOD_NOT_SUPPORTED'),
    Error('AUTH_UNKNOWN'),
    Error('BUSY'),
    Error('CLIENT_LOOP'),
    Error('COMPARE_FALSE'),
    Error('COMPARE_TRUE'),
    Error('CONFIDENTIALITY_REQUIRED'),
    Error('CONNECT_ERROR'),
    Error('CONSTRAINT_VIOLATION'),
    Error('CONTROL_NOT_FOUND'),
    Error('DECODING_ERROR'),
    Error('ENCODING_ERROR'),
    Error('FILTER_ERROR'),
    Error('INAPPROPRIATE_AUTH'),
    Error('INAPPROPRIATE_MATCHING'),
    Error('INSUFFICIENT_ACCESS'),
    Error('INVALID_CREDENTIALS'),
    Error('INVALID_DN_SYNTAX'),
    Error('INVALID_SYNTAX'),
    Error('IS_LEAF'),
    Error('LOCAL_ERROR'),
    Error('LOOP_DETECT'),
    Error('MORE_RESULTS_TO_RETURN'),
    Error('NAMING_VIOLATION'),
    Error('NO_MEMORY'),
    Error('NO_OBJECT_CLASS_MODS'),
    Error('NO_RESULTS_RETURNED'),
    Error('NO_SUCH_ATTRIBUTE'),
    Error('NO_SUCH_OBJECT'),
    Error('NOT_ALLOWED_ON_NONLEAF'),
    Error('NOT_ALLOWED_ON_RDN'),
    Error('NOT_SUPPORTED'),
    Error('OBJECT_CLASS_VIOLATION'),
    Error('OPERATIONS_ERROR'),
    Error('OTHER'),
    Error('PARAM_ERROR'),
    Error('PARTIAL_RESULTS'),
    Error('PROTOCOL_ERROR'),
    Error('REFERRAL'),
    Error('REFERRAL_LIMIT_EXCEEDED'),
    Error('RESULTS_TOO_LARGE'),
    Error('SASL_BIND_IN_PROGRESS'),
    Error('SERVER_DOWN'),
    Error('SIZELIMIT_EXCEEDED'),
    Error('STRONG_AUTH_NOT_SUPPORTED'),
    Error('STRONG_AUTH_REQUIRED'),
    Error('SUCCESS'),
    Error('TIMELIMIT_EXCEEDED'),
    Error('TIMEOUT'),
    Error('TYPE_OR_VALUE_EXISTS'),
    Error('UNAVAILABLE'),
    Error('UNAVAILABLE_CRITICAL_EXTENSION'),
    Error('UNDEFINED_TYPE'),
    Error('UNWILLING_TO_PERFORM'),
    Error('USER_CANCELLED'),
    Error('VLV_ERROR'),
    Error('X_PROXY_AUTHZ_FAILURE'),
    Error('CANCELLED', requirements=['defined(LDAP_API_FEATURE_CANCEL)']),
    Error('NO_SUCH_OPERATION', requirements=['defined(LDAP_API_FEATURE_CANCEL)']),
    Error('TOO_LATE', requirements=['defined(LDAP_API_FEATURE_CANCEL)']),
    Error('CANNOT_CANCEL', requirements=['defined(LDAP_API_FEATURE_CANCEL)']),
    Error('ASSERTION_FAILED', optional=True),
    Error('PROXIED_AUTHORIZATION_DENIED', optional=True),
    # simple constants
    Int('API_VERSION'),
    Int('VENDOR_VERSION'),
    Int('PORT'),
    Int('VERSION1'),
    Int('VERSION2'),
    Int('VERSION3'),
    Int('VERSION_MIN'),
    Int('VERSION'),
    Int('VERSION_MAX'),
    Int('TAG_MESSAGE'),
    Int('TAG_MSGID'),
    Int('REQ_BIND'),
    Int('REQ_UNBIND'),
    Int('REQ_SEARCH'),
    Int('REQ_MODIFY'),
    Int('REQ_ADD'),
    Int('REQ_DELETE'),
    Int('REQ_MODRDN'),
    Int('REQ_COMPARE'),
    Int('REQ_ABANDON'),
    Int('TAG_LDAPDN'),
    Int('TAG_LDAPCRED'),
    Int('TAG_CONTROLS'),
    Int('TAG_REFERRAL'),
    Int('REQ_EXTENDED'),
    Int('TAG_NEWSUPERIOR', requirements=[API_2004]),
    Int('TAG_EXOP_REQ_OID', requirements=[API_2004]),
    Int('TAG_EXOP_REQ_VALUE', requirements=[API_2004]),
    Int('TAG_EXOP_RES_OID', requirements=[API_2004]),
    Int('TAG_EXOP_RES_VALUE', requirements=[API_2004]),
    Int('TAG_SASL_RES_CREDS', requirements=[API_2004, 'defined(HAVE_SASL)']),
    Int('SASL_AUTOMATIC'),
    Int('SASL_INTERACTIVE'),
    Int('SASL_QUIET'),
    # reversibles
    Int('RES_BIND'),
    Int('RES_SEARCH_ENTRY'),
    Int('RES_SEARCH_RESULT'),
    Int('RES_MODIFY'),
    Int('RES_ADD'),
    Int('RES_DELETE'),
    Int('RES_MODRDN'),
    Int('RES_COMPARE'),
    Int('RES_ANY'),
    Int('RES_SEARCH_REFERENCE'),
    Int('RES_EXTENDED'),
    Int('RES_UNSOLICITED'),
    Int('RES_INTERMEDIATE'),
    # non-reversibles
    Int('AUTH_NONE'),
    Int('AUTH_SIMPLE'),
    Int('SCOPE_BASE'),
    Int('SCOPE_ONELEVEL'),
    Int('SCOPE_SUBTREE'),
    Int('SCOPE_SUBORDINATE', optional=True),
    Int('MOD_ADD'),
    Int('MOD_DELETE'),
    Int('MOD_REPLACE'),
    Int('MOD_INCREMENT'),
    Int('MOD_BVALUES'),
    Int('MSG_ONE'),
    Int('MSG_ALL'),
    Int('MSG_RECEIVED'),
    # (error constants handled above)
    Int('DEREF_NEVER'),
    Int('DEREF_SEARCHING'),
    Int('DEREF_FINDING'),
    Int('DEREF_ALWAYS'),
    Int('NO_LIMIT'),
    Int('OPT_API_INFO'),
    Int('OPT_DEREF'),
    Int('OPT_SIZELIMIT'),
    Int('OPT_TIMELIMIT'),
    Int('OPT_REFERRALS', optional=True),
    Int('OPT_RESULT_CODE'),
    Int('OPT_ERROR_NUMBER'),
    Int('OPT_RESTART'),
    Int('OPT_PROTOCOL_VERSION'),
    Int('OPT_SERVER_CONTROLS'),
    Int('OPT_CLIENT_CONTROLS'),
    Int('OPT_API_FEATURE_INFO'),
    Int('OPT_HOST_NAME'),
    Int('OPT_DESC'),
    Int('OPT_DIAGNOSTIC_MESSAGE'),
    Int('OPT_ERROR_STRING'),
    Int('OPT_MATCHED_DN'),
    Int('OPT_DEBUG_LEVEL'),
    Int('OPT_TIMEOUT'),
    Int('OPT_REFHOPLIMIT'),
    Int('OPT_NETWORK_TIMEOUT'),
    Int('OPT_TCP_USER_TIMEOUT', optional=True),
    Int('OPT_URI'),
    Int('OPT_DEFBASE', optional=True),
    TLSInt('OPT_X_TLS_CTX'),
    TLSInt('OPT_X_TLS_CACERTFILE'),
    TLSInt('OPT_X_TLS_CACERTDIR'),
    TLSInt('OPT_X_TLS_CERTFILE'),
    TLSInt('OPT_X_TLS_KEYFILE'),
    TLSInt('OPT_X_TLS_REQUIRE_CERT'),
    TLSInt('OPT_X_TLS_CIPHER_SUITE'),
    TLSInt('OPT_X_TLS_RANDOM_FILE'),
    TLSInt('OPT_X_TLS_DHFILE'),
    TLSInt('OPT_X_TLS_NEVER'),
    TLSInt('OPT_X_TLS_HARD'),
    TLSInt('OPT_X_TLS_DEMAND'),
    TLSInt('OPT_X_TLS_ALLOW'),
    TLSInt('OPT_X_TLS_TRY'),
    TLSInt('OPT_X_TLS_VERSION', optional=True),
    TLSInt('OPT_X_TLS_CIPHER', optional=True),
    TLSInt('OPT_X_TLS_PEERCERT', optional=True),
    # only available if OpenSSL supports it => might cause
    # backward compatibility problems
    TLSInt('OPT_X_TLS_CRLCHECK', optional=True),
    TLSInt('OPT_X_TLS_CRLFILE', optional=True),
    TLSInt('OPT_X_TLS_CRL_NONE'),
    TLSInt('OPT_X_TLS_CRL_PEER'),
    TLSInt('OPT_X_TLS_CRL_ALL'),
    TLSInt('OPT_X_TLS_NEWCTX', optional=True),
    TLSInt('OPT_X_TLS_PROTOCOL_MIN', optional=True),
    TLSInt('OPT_X_TLS_PACKAGE', optional=True),
    # Added in OpenLDAP 2.4.52
    TLSInt('OPT_X_TLS_ECNAME', optional=True),
    TLSInt('OPT_X_TLS_REQUIRE_SAN', optional=True),
    # Added in OpenLDAP 2.5
    TLSInt('OPT_X_TLS_PEERCERT', optional=True),
    TLSInt('OPT_X_TLS_PROTOCOL_MAX', optional=True),
    TLSInt('OPT_X_TLS_PROTOCOL_SSL3', optional=True),
    TLSInt('OPT_X_TLS_PROTOCOL_TLS1_0', optional=True),
    TLSInt('OPT_X_TLS_PROTOCOL_TLS1_1', optional=True),
    TLSInt('OPT_X_TLS_PROTOCOL_TLS1_2', optional=True),
    TLSInt('OPT_X_TLS_PROTOCOL_TLS1_3', optional=True),
    Int('OPT_X_SASL_MECH'),
    Int('OPT_X_SASL_REALM'),
    Int('OPT_X_SASL_AUTHCID'),
    Int('OPT_X_SASL_AUTHZID'),
    Int('OPT_X_SASL_SSF'),
    Int('OPT_X_SASL_SSF_EXTERNAL'),
    Int('OPT_X_SASL_SECPROPS'),
    Int('OPT_X_SASL_SSF_MIN'),
    Int('OPT_X_SASL_SSF_MAX'),
    Int('OPT_X_SASL_NOCANON', optional=True),
    Int('OPT_X_SASL_USERNAME', optional=True),
    Int('OPT_CONNECT_ASYNC', optional=True),
    Int('OPT_X_KEEPALIVE_IDLE', optional=True),
    Int('OPT_X_KEEPALIVE_PROBES', optional=True),
    Int('OPT_X_KEEPALIVE_INTERVAL', optional=True),
    Int('DN_FORMAT_LDAP'),
    Int('DN_FORMAT_LDAPV3'),
    Int('DN_FORMAT_LDAPV2'),
    Int('DN_FORMAT_DCE'),
    Int('DN_FORMAT_UFN'),
    Int('DN_FORMAT_AD_CANONICAL'),
    # Int('DN_FORMAT_LBER'),  # for testing only
    Int('DN_FORMAT_MASK'),
    Int('DN_PRETTY'),
    Int('DN_SKIP'),
    Int('DN_P_NOLEADTRAILSPACES'),
    Int('DN_P_NOSPACEAFTERRDN'),
    Int('DN_PEDANTIC'),
    Int('AVA_NULL'),
    Int('AVA_STRING'),
    Int('AVA_BINARY'),
    Int('AVA_NONPRINTABLE'),
    Int('OPT_SUCCESS'),
    # XXX - these should be errors
    Int('URL_ERR_BADSCOPE'),
    Int('URL_ERR_MEM'),
    Feature('SASL_AVAIL', 'HAVE_SASL'),
    Feature('TLS_AVAIL', 'HAVE_TLS'),
    Feature('INIT_FD_AVAIL', 'HAVE_LDAP_INIT_FD'),
    Str('CONTROL_MANAGEDSAIT'),
    Str('CONTROL_PROXY_AUTHZ'),
    Str('CONTROL_SUBENTRIES'),
    Str('CONTROL_VALUESRETURNFILTER'),
    Str('CONTROL_ASSERT'),
    Str('CONTROL_PRE_READ'),
    Str('CONTROL_POST_READ'),
    Str('CONTROL_SORTREQUEST'),
    Str('CONTROL_SORTRESPONSE'),
    Str('CONTROL_PAGEDRESULTS'),
    Str('CONTROL_SYNC'),
    Str('CONTROL_SYNC_STATE'),
    Str('CONTROL_SYNC_DONE'),
    Str('SYNC_INFO'),
    Str('CONTROL_PASSWORDPOLICYREQUEST'),
    Str('CONTROL_PASSWORDPOLICYRESPONSE'),
    Str('CONTROL_RELAX'),
)


def print_header() -> None:  # pragma: no cover
    """Print the C header file to standard output"""

    print('/*')
    print(' * Generated with:')
    print(' *   python Lib/ldap/constants.py > Modules/constants_generated.h')
    print(' *')
    print(' * Please do any modifications there, then re-generate this file')
    print(' */')
    print()

    current_requirements: list[str] = []

    def pop_requirement() -> None:
        current_requirements.pop()
        print('#endif')
        print()

    for definition in CONSTANTS:
        while not set(current_requirements).issubset(definition.requirements):
            pop_requirement()

        for requirement in definition.requirements:
            if requirement not in current_requirements:
                current_requirements.append(requirement)
                print()
                print(f'#if {requirement}')

        if definition.c_template is not None:
            print(definition.c_template.format(self_=definition))

    while current_requirements:
        pop_requirement()


def _pyi_path() -> pathlib.Path:  # pragma: no cover
    import pathlib

    return pathlib.Path(__file__).parent / '_ldap.pyi'


def render_pyi() -> str:  # pragma: no cover
    """Return what Lib/ldap/_ldap.pyi should contain.

    The generated section is delimited by '# BEGIN GENERATED' and
    '# END GENERATED' markers in that file.  Everything outside those
    markers (hand-written imports, C-only constants, LDAPError base
    class, function stubs, etc.) is carried over untouched.
    """
    BEGIN = '# BEGIN GENERATED\n'
    END = '# END GENERATED\n'

    seen: set[str] = set()
    int_names: list[str] = []
    str_names: list[str] = []
    error_names: list[str] = []

    for definition in CONSTANTS:
        if definition.name in seen:
            continue
        seen.add(definition.name)
        if isinstance(definition, Error):
            error_names.append(definition.name)
        elif isinstance(definition, Str):
            str_names.append(definition.name)
        else:
            int_names.append(definition.name)

    lines: list[str] = [
        BEGIN,
        '# Regenerate with: python Lib/ldap/constants.py --pyi\n',
    ]
    lines.append('__all__ = [\n')
    # plain sort, which is what ruff's RUF022 (sorted __all__) expects
    lines.extend(f"    '{name}',\n" for name in sorted(int_names + str_names + error_names))
    lines.append(']\n\n')
    for name in sorted(int_names + str_names, key=str.casefold):
        typ = 'str' if name in str_names else 'int'
        lines.append(f'{name}: {typ}\n')
    lines.append('\n')
    for name in sorted(error_names, key=str.casefold):
        lines.extend((f'class {name}(LDAPError):\n', '    errnum: ClassVar[int] = ...\n', '\n'))
    lines.append(END)

    pyi = _pyi_path().read_text()
    begin_idx = pyi.index(BEGIN)
    end_idx = pyi.index(END) + len(END)
    return pyi[:begin_idx] + ''.join(lines) + pyi[end_idx:]


def generate_pyi() -> None:  # pragma: no cover
    """Update the generated section of Lib/ldap/_ldap.pyi in place."""
    _pyi_path().write_text(render_pyi())


def check_pyi() -> int:  # pragma: no cover
    """Report whether Lib/ldap/_ldap.pyi matches Lib/ldap/constants.py."""
    import difflib
    import sys

    path = _pyi_path()
    on_disk = path.read_text()
    expected = render_pyi()
    if on_disk == expected:
        return 0

    sys.stderr.writelines(
        difflib.unified_diff(
            on_disk.splitlines(keepends=True),
            expected.splitlines(keepends=True),
            fromfile=f'{path} (on disk)',
            tofile=f'{path} (expected)',
        )
    )
    sys.stderr.write('\n_ldap.pyi is out of date, regenerate it with:\n    python Lib/ldap/constants.py --pyi\n')
    return 1


if __name__ == '__main__':
    import sys

    if len(sys.argv) > 1 and sys.argv[1] == '--pyi':
        generate_pyi()
    elif len(sys.argv) > 1 and sys.argv[1] == '--check-pyi':
        sys.exit(check_pyi())
    else:
        print_header()
