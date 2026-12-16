from collections.abc import Sequence
from typing import Any, ClassVar, final

from typing_extensions import TypeAlias

from ldap._types import LDAPAddModList, LDAPEncodedRequestControlTuple, LDAPModifyModList
from ldap.sasl import sasl

_RequestControls: TypeAlias = Sequence[LDAPEncodedRequestControlTuple] | None
_DNList: TypeAlias = list[list[tuple[str, str, int]]]

__version__: str
__license__: str
__author__: str
_VENDOR_VERSION_RUNTIME: int
LIBLDAP_R: int
OPT_OFF: int
OPT_ON: int

class LDAPError(Exception): ...

error = LDAPError

# BEGIN GENERATED
# Regenerate with: python Lib/ldap/constants.py --pyi
__all__ = [
    'ADMINLIMIT_EXCEEDED',
    'AFFECTS_MULTIPLE_DSAS',
    'ALIAS_DEREF_PROBLEM',
    'ALIAS_PROBLEM',
    'ALREADY_EXISTS',
    'API_VERSION',
    'ASSERTION_FAILED',
    'AUTH_METHOD_NOT_SUPPORTED',
    'AUTH_NONE',
    'AUTH_SIMPLE',
    'AUTH_UNKNOWN',
    'AVA_BINARY',
    'AVA_NONPRINTABLE',
    'AVA_NULL',
    'AVA_STRING',
    'BUSY',
    'CANCELLED',
    'CANNOT_CANCEL',
    'CLIENT_LOOP',
    'COMPARE_FALSE',
    'COMPARE_TRUE',
    'CONFIDENTIALITY_REQUIRED',
    'CONNECT_ERROR',
    'CONSTRAINT_VIOLATION',
    'CONTROL_ASSERT',
    'CONTROL_MANAGEDSAIT',
    'CONTROL_NOT_FOUND',
    'CONTROL_PAGEDRESULTS',
    'CONTROL_PASSWORDPOLICYREQUEST',
    'CONTROL_PASSWORDPOLICYRESPONSE',
    'CONTROL_POST_READ',
    'CONTROL_PRE_READ',
    'CONTROL_PROXY_AUTHZ',
    'CONTROL_RELAX',
    'CONTROL_SORTREQUEST',
    'CONTROL_SORTRESPONSE',
    'CONTROL_SUBENTRIES',
    'CONTROL_SYNC',
    'CONTROL_SYNC_DONE',
    'CONTROL_SYNC_STATE',
    'CONTROL_VALUESRETURNFILTER',
    'DECODING_ERROR',
    'DEREF_ALWAYS',
    'DEREF_FINDING',
    'DEREF_NEVER',
    'DEREF_SEARCHING',
    'DN_FORMAT_AD_CANONICAL',
    'DN_FORMAT_DCE',
    'DN_FORMAT_LDAP',
    'DN_FORMAT_LDAPV2',
    'DN_FORMAT_LDAPV3',
    'DN_FORMAT_MASK',
    'DN_FORMAT_UFN',
    'DN_PEDANTIC',
    'DN_PRETTY',
    'DN_P_NOLEADTRAILSPACES',
    'DN_P_NOSPACEAFTERRDN',
    'DN_SKIP',
    'ENCODING_ERROR',
    'FILTER_ERROR',
    'INAPPROPRIATE_AUTH',
    'INAPPROPRIATE_MATCHING',
    'INIT_FD_AVAIL',
    'INSUFFICIENT_ACCESS',
    'INVALID_CREDENTIALS',
    'INVALID_DN_SYNTAX',
    'INVALID_SYNTAX',
    'IS_LEAF',
    'LOCAL_ERROR',
    'LOOP_DETECT',
    'MOD_ADD',
    'MOD_BVALUES',
    'MOD_DELETE',
    'MOD_INCREMENT',
    'MOD_REPLACE',
    'MORE_RESULTS_TO_RETURN',
    'MSG_ALL',
    'MSG_ONE',
    'MSG_RECEIVED',
    'NAMING_VIOLATION',
    'NOT_ALLOWED_ON_NONLEAF',
    'NOT_ALLOWED_ON_RDN',
    'NOT_SUPPORTED',
    'NO_LIMIT',
    'NO_MEMORY',
    'NO_OBJECT_CLASS_MODS',
    'NO_RESULTS_RETURNED',
    'NO_SUCH_ATTRIBUTE',
    'NO_SUCH_OBJECT',
    'NO_SUCH_OPERATION',
    'OBJECT_CLASS_VIOLATION',
    'OPERATIONS_ERROR',
    'OPT_API_FEATURE_INFO',
    'OPT_API_INFO',
    'OPT_CLIENT_CONTROLS',
    'OPT_CONNECT_ASYNC',
    'OPT_DEBUG_LEVEL',
    'OPT_DEFBASE',
    'OPT_DEREF',
    'OPT_DESC',
    'OPT_DIAGNOSTIC_MESSAGE',
    'OPT_ERROR_NUMBER',
    'OPT_ERROR_STRING',
    'OPT_HOST_NAME',
    'OPT_MATCHED_DN',
    'OPT_NETWORK_TIMEOUT',
    'OPT_PROTOCOL_VERSION',
    'OPT_REFERRALS',
    'OPT_REFHOPLIMIT',
    'OPT_RESTART',
    'OPT_RESULT_CODE',
    'OPT_SERVER_CONTROLS',
    'OPT_SIZELIMIT',
    'OPT_SUCCESS',
    'OPT_TCP_USER_TIMEOUT',
    'OPT_TIMELIMIT',
    'OPT_TIMEOUT',
    'OPT_URI',
    'OPT_X_KEEPALIVE_IDLE',
    'OPT_X_KEEPALIVE_INTERVAL',
    'OPT_X_KEEPALIVE_PROBES',
    'OPT_X_SASL_AUTHCID',
    'OPT_X_SASL_AUTHZID',
    'OPT_X_SASL_MECH',
    'OPT_X_SASL_NOCANON',
    'OPT_X_SASL_REALM',
    'OPT_X_SASL_SECPROPS',
    'OPT_X_SASL_SSF',
    'OPT_X_SASL_SSF_EXTERNAL',
    'OPT_X_SASL_SSF_MAX',
    'OPT_X_SASL_SSF_MIN',
    'OPT_X_SASL_USERNAME',
    'OPT_X_TLS_ALLOW',
    'OPT_X_TLS_CACERTDIR',
    'OPT_X_TLS_CACERTFILE',
    'OPT_X_TLS_CERTFILE',
    'OPT_X_TLS_CIPHER',
    'OPT_X_TLS_CIPHER_SUITE',
    'OPT_X_TLS_CRLCHECK',
    'OPT_X_TLS_CRLFILE',
    'OPT_X_TLS_CRL_ALL',
    'OPT_X_TLS_CRL_NONE',
    'OPT_X_TLS_CRL_PEER',
    'OPT_X_TLS_CTX',
    'OPT_X_TLS_DEMAND',
    'OPT_X_TLS_DHFILE',
    'OPT_X_TLS_ECNAME',
    'OPT_X_TLS_HARD',
    'OPT_X_TLS_KEYFILE',
    'OPT_X_TLS_NEVER',
    'OPT_X_TLS_NEWCTX',
    'OPT_X_TLS_PACKAGE',
    'OPT_X_TLS_PEERCERT',
    'OPT_X_TLS_PROTOCOL_MAX',
    'OPT_X_TLS_PROTOCOL_MIN',
    'OPT_X_TLS_PROTOCOL_SSL3',
    'OPT_X_TLS_PROTOCOL_TLS1_0',
    'OPT_X_TLS_PROTOCOL_TLS1_1',
    'OPT_X_TLS_PROTOCOL_TLS1_2',
    'OPT_X_TLS_PROTOCOL_TLS1_3',
    'OPT_X_TLS_RANDOM_FILE',
    'OPT_X_TLS_REQUIRE_CERT',
    'OPT_X_TLS_REQUIRE_SAN',
    'OPT_X_TLS_TRY',
    'OPT_X_TLS_VERSION',
    'OTHER',
    'PARAM_ERROR',
    'PARTIAL_RESULTS',
    'PORT',
    'PROTOCOL_ERROR',
    'PROXIED_AUTHORIZATION_DENIED',
    'REFERRAL',
    'REFERRAL_LIMIT_EXCEEDED',
    'REQ_ABANDON',
    'REQ_ADD',
    'REQ_BIND',
    'REQ_COMPARE',
    'REQ_DELETE',
    'REQ_EXTENDED',
    'REQ_MODIFY',
    'REQ_MODRDN',
    'REQ_SEARCH',
    'REQ_UNBIND',
    'RESULTS_TOO_LARGE',
    'RES_ADD',
    'RES_ANY',
    'RES_BIND',
    'RES_COMPARE',
    'RES_DELETE',
    'RES_EXTENDED',
    'RES_INTERMEDIATE',
    'RES_MODIFY',
    'RES_MODRDN',
    'RES_SEARCH_ENTRY',
    'RES_SEARCH_REFERENCE',
    'RES_SEARCH_RESULT',
    'RES_UNSOLICITED',
    'SASL_AUTOMATIC',
    'SASL_AVAIL',
    'SASL_BIND_IN_PROGRESS',
    'SASL_INTERACTIVE',
    'SASL_QUIET',
    'SCOPE_BASE',
    'SCOPE_ONELEVEL',
    'SCOPE_SUBORDINATE',
    'SCOPE_SUBTREE',
    'SERVER_DOWN',
    'SIZELIMIT_EXCEEDED',
    'STRONG_AUTH_NOT_SUPPORTED',
    'STRONG_AUTH_REQUIRED',
    'SUCCESS',
    'SYNC_INFO',
    'TAG_CONTROLS',
    'TAG_EXOP_REQ_OID',
    'TAG_EXOP_REQ_VALUE',
    'TAG_EXOP_RES_OID',
    'TAG_EXOP_RES_VALUE',
    'TAG_LDAPCRED',
    'TAG_LDAPDN',
    'TAG_MESSAGE',
    'TAG_MSGID',
    'TAG_NEWSUPERIOR',
    'TAG_REFERRAL',
    'TAG_SASL_RES_CREDS',
    'TIMELIMIT_EXCEEDED',
    'TIMEOUT',
    'TLS_AVAIL',
    'TOO_LATE',
    'TYPE_OR_VALUE_EXISTS',
    'UNAVAILABLE',
    'UNAVAILABLE_CRITICAL_EXTENSION',
    'UNDEFINED_TYPE',
    'UNWILLING_TO_PERFORM',
    'URL_ERR_BADSCOPE',
    'URL_ERR_MEM',
    'USER_CANCELLED',
    'VENDOR_VERSION',
    'VERSION',
    'VERSION1',
    'VERSION2',
    'VERSION3',
    'VERSION_MAX',
    'VERSION_MIN',
    'VLV_ERROR',
    'X_PROXY_AUTHZ_FAILURE',
]

API_VERSION: int
AUTH_NONE: int
AUTH_SIMPLE: int
AVA_BINARY: int
AVA_NONPRINTABLE: int
AVA_NULL: int
AVA_STRING: int
CONTROL_ASSERT: str
CONTROL_MANAGEDSAIT: str
CONTROL_PAGEDRESULTS: str
CONTROL_PASSWORDPOLICYREQUEST: str
CONTROL_PASSWORDPOLICYRESPONSE: str
CONTROL_POST_READ: str
CONTROL_PRE_READ: str
CONTROL_PROXY_AUTHZ: str
CONTROL_RELAX: str
CONTROL_SORTREQUEST: str
CONTROL_SORTRESPONSE: str
CONTROL_SUBENTRIES: str
CONTROL_SYNC: str
CONTROL_SYNC_DONE: str
CONTROL_SYNC_STATE: str
CONTROL_VALUESRETURNFILTER: str
DEREF_ALWAYS: int
DEREF_FINDING: int
DEREF_NEVER: int
DEREF_SEARCHING: int
DN_FORMAT_AD_CANONICAL: int
DN_FORMAT_DCE: int
DN_FORMAT_LDAP: int
DN_FORMAT_LDAPV2: int
DN_FORMAT_LDAPV3: int
DN_FORMAT_MASK: int
DN_FORMAT_UFN: int
DN_P_NOLEADTRAILSPACES: int
DN_P_NOSPACEAFTERRDN: int
DN_PEDANTIC: int
DN_PRETTY: int
DN_SKIP: int
INIT_FD_AVAIL: int
MOD_ADD: int
MOD_BVALUES: int
MOD_DELETE: int
MOD_INCREMENT: int
MOD_REPLACE: int
MSG_ALL: int
MSG_ONE: int
MSG_RECEIVED: int
NO_LIMIT: int
OPT_API_FEATURE_INFO: int
OPT_API_INFO: int
OPT_CLIENT_CONTROLS: int
OPT_CONNECT_ASYNC: int
OPT_DEBUG_LEVEL: int
OPT_DEFBASE: int
OPT_DEREF: int
OPT_DESC: int
OPT_DIAGNOSTIC_MESSAGE: int
OPT_ERROR_NUMBER: int
OPT_ERROR_STRING: int
OPT_HOST_NAME: int
OPT_MATCHED_DN: int
OPT_NETWORK_TIMEOUT: int
OPT_PROTOCOL_VERSION: int
OPT_REFERRALS: int
OPT_REFHOPLIMIT: int
OPT_RESTART: int
OPT_RESULT_CODE: int
OPT_SERVER_CONTROLS: int
OPT_SIZELIMIT: int
OPT_SUCCESS: int
OPT_TCP_USER_TIMEOUT: int
OPT_TIMELIMIT: int
OPT_TIMEOUT: int
OPT_URI: int
OPT_X_KEEPALIVE_IDLE: int
OPT_X_KEEPALIVE_INTERVAL: int
OPT_X_KEEPALIVE_PROBES: int
OPT_X_SASL_AUTHCID: int
OPT_X_SASL_AUTHZID: int
OPT_X_SASL_MECH: int
OPT_X_SASL_NOCANON: int
OPT_X_SASL_REALM: int
OPT_X_SASL_SECPROPS: int
OPT_X_SASL_SSF: int
OPT_X_SASL_SSF_EXTERNAL: int
OPT_X_SASL_SSF_MAX: int
OPT_X_SASL_SSF_MIN: int
OPT_X_SASL_USERNAME: int
OPT_X_TLS_ALLOW: int
OPT_X_TLS_CACERTDIR: int
OPT_X_TLS_CACERTFILE: int
OPT_X_TLS_CERTFILE: int
OPT_X_TLS_CIPHER: int
OPT_X_TLS_CIPHER_SUITE: int
OPT_X_TLS_CRL_ALL: int
OPT_X_TLS_CRL_NONE: int
OPT_X_TLS_CRL_PEER: int
OPT_X_TLS_CRLCHECK: int
OPT_X_TLS_CRLFILE: int
OPT_X_TLS_CTX: int
OPT_X_TLS_DEMAND: int
OPT_X_TLS_DHFILE: int
OPT_X_TLS_ECNAME: int
OPT_X_TLS_HARD: int
OPT_X_TLS_KEYFILE: int
OPT_X_TLS_NEVER: int
OPT_X_TLS_NEWCTX: int
OPT_X_TLS_PACKAGE: int
OPT_X_TLS_PEERCERT: int
OPT_X_TLS_PROTOCOL_MAX: int
OPT_X_TLS_PROTOCOL_MIN: int
OPT_X_TLS_PROTOCOL_SSL3: int
OPT_X_TLS_PROTOCOL_TLS1_0: int
OPT_X_TLS_PROTOCOL_TLS1_1: int
OPT_X_TLS_PROTOCOL_TLS1_2: int
OPT_X_TLS_PROTOCOL_TLS1_3: int
OPT_X_TLS_RANDOM_FILE: int
OPT_X_TLS_REQUIRE_CERT: int
OPT_X_TLS_REQUIRE_SAN: int
OPT_X_TLS_TRY: int
OPT_X_TLS_VERSION: int
PORT: int
REQ_ABANDON: int
REQ_ADD: int
REQ_BIND: int
REQ_COMPARE: int
REQ_DELETE: int
REQ_EXTENDED: int
REQ_MODIFY: int
REQ_MODRDN: int
REQ_SEARCH: int
REQ_UNBIND: int
RES_ADD: int
RES_ANY: int
RES_BIND: int
RES_COMPARE: int
RES_DELETE: int
RES_EXTENDED: int
RES_INTERMEDIATE: int
RES_MODIFY: int
RES_MODRDN: int
RES_SEARCH_ENTRY: int
RES_SEARCH_REFERENCE: int
RES_SEARCH_RESULT: int
RES_UNSOLICITED: int
SASL_AUTOMATIC: int
SASL_AVAIL: int
SASL_INTERACTIVE: int
SASL_QUIET: int
SCOPE_BASE: int
SCOPE_ONELEVEL: int
SCOPE_SUBORDINATE: int
SCOPE_SUBTREE: int
SYNC_INFO: str
TAG_CONTROLS: int
TAG_EXOP_REQ_OID: int
TAG_EXOP_REQ_VALUE: int
TAG_EXOP_RES_OID: int
TAG_EXOP_RES_VALUE: int
TAG_LDAPCRED: int
TAG_LDAPDN: int
TAG_MESSAGE: int
TAG_MSGID: int
TAG_NEWSUPERIOR: int
TAG_REFERRAL: int
TAG_SASL_RES_CREDS: int
TLS_AVAIL: int
URL_ERR_BADSCOPE: int
URL_ERR_MEM: int
VENDOR_VERSION: int
VERSION: int
VERSION1: int
VERSION2: int
VERSION3: int
VERSION_MAX: int
VERSION_MIN: int

class ADMINLIMIT_EXCEEDED(LDAPError):
    errnum: ClassVar[int] = ...

class AFFECTS_MULTIPLE_DSAS(LDAPError):
    errnum: ClassVar[int] = ...

class ALIAS_DEREF_PROBLEM(LDAPError):
    errnum: ClassVar[int] = ...

class ALIAS_PROBLEM(LDAPError):
    errnum: ClassVar[int] = ...

class ALREADY_EXISTS(LDAPError):
    errnum: ClassVar[int] = ...

class ASSERTION_FAILED(LDAPError):
    errnum: ClassVar[int] = ...

class AUTH_METHOD_NOT_SUPPORTED(LDAPError):
    errnum: ClassVar[int] = ...

class AUTH_UNKNOWN(LDAPError):
    errnum: ClassVar[int] = ...

class BUSY(LDAPError):
    errnum: ClassVar[int] = ...

class CANCELLED(LDAPError):
    errnum: ClassVar[int] = ...

class CANNOT_CANCEL(LDAPError):
    errnum: ClassVar[int] = ...

class CLIENT_LOOP(LDAPError):
    errnum: ClassVar[int] = ...

class COMPARE_FALSE(LDAPError):
    errnum: ClassVar[int] = ...

class COMPARE_TRUE(LDAPError):
    errnum: ClassVar[int] = ...

class CONFIDENTIALITY_REQUIRED(LDAPError):
    errnum: ClassVar[int] = ...

class CONNECT_ERROR(LDAPError):
    errnum: ClassVar[int] = ...

class CONSTRAINT_VIOLATION(LDAPError):
    errnum: ClassVar[int] = ...

class CONTROL_NOT_FOUND(LDAPError):
    errnum: ClassVar[int] = ...

class DECODING_ERROR(LDAPError):
    errnum: ClassVar[int] = ...

class ENCODING_ERROR(LDAPError):
    errnum: ClassVar[int] = ...

class FILTER_ERROR(LDAPError):
    errnum: ClassVar[int] = ...

class INAPPROPRIATE_AUTH(LDAPError):
    errnum: ClassVar[int] = ...

class INAPPROPRIATE_MATCHING(LDAPError):
    errnum: ClassVar[int] = ...

class INSUFFICIENT_ACCESS(LDAPError):
    errnum: ClassVar[int] = ...

class INVALID_CREDENTIALS(LDAPError):
    errnum: ClassVar[int] = ...

class INVALID_DN_SYNTAX(LDAPError):
    errnum: ClassVar[int] = ...

class INVALID_SYNTAX(LDAPError):
    errnum: ClassVar[int] = ...

class IS_LEAF(LDAPError):
    errnum: ClassVar[int] = ...

class LOCAL_ERROR(LDAPError):
    errnum: ClassVar[int] = ...

class LOOP_DETECT(LDAPError):
    errnum: ClassVar[int] = ...

class MORE_RESULTS_TO_RETURN(LDAPError):
    errnum: ClassVar[int] = ...

class NAMING_VIOLATION(LDAPError):
    errnum: ClassVar[int] = ...

class NO_MEMORY(LDAPError):
    errnum: ClassVar[int] = ...

class NO_OBJECT_CLASS_MODS(LDAPError):
    errnum: ClassVar[int] = ...

class NO_RESULTS_RETURNED(LDAPError):
    errnum: ClassVar[int] = ...

class NO_SUCH_ATTRIBUTE(LDAPError):
    errnum: ClassVar[int] = ...

class NO_SUCH_OBJECT(LDAPError):
    errnum: ClassVar[int] = ...

class NO_SUCH_OPERATION(LDAPError):
    errnum: ClassVar[int] = ...

class NOT_ALLOWED_ON_NONLEAF(LDAPError):
    errnum: ClassVar[int] = ...

class NOT_ALLOWED_ON_RDN(LDAPError):
    errnum: ClassVar[int] = ...

class NOT_SUPPORTED(LDAPError):
    errnum: ClassVar[int] = ...

class OBJECT_CLASS_VIOLATION(LDAPError):
    errnum: ClassVar[int] = ...

class OPERATIONS_ERROR(LDAPError):
    errnum: ClassVar[int] = ...

class OTHER(LDAPError):
    errnum: ClassVar[int] = ...

class PARAM_ERROR(LDAPError):
    errnum: ClassVar[int] = ...

class PARTIAL_RESULTS(LDAPError):
    errnum: ClassVar[int] = ...

class PROTOCOL_ERROR(LDAPError):
    errnum: ClassVar[int] = ...

class PROXIED_AUTHORIZATION_DENIED(LDAPError):
    errnum: ClassVar[int] = ...

class REFERRAL(LDAPError):
    errnum: ClassVar[int] = ...

class REFERRAL_LIMIT_EXCEEDED(LDAPError):
    errnum: ClassVar[int] = ...

class RESULTS_TOO_LARGE(LDAPError):
    errnum: ClassVar[int] = ...

class SASL_BIND_IN_PROGRESS(LDAPError):
    errnum: ClassVar[int] = ...

class SERVER_DOWN(LDAPError):
    errnum: ClassVar[int] = ...

class SIZELIMIT_EXCEEDED(LDAPError):
    errnum: ClassVar[int] = ...

class STRONG_AUTH_NOT_SUPPORTED(LDAPError):
    errnum: ClassVar[int] = ...

class STRONG_AUTH_REQUIRED(LDAPError):
    errnum: ClassVar[int] = ...

class SUCCESS(LDAPError):
    errnum: ClassVar[int] = ...

class TIMELIMIT_EXCEEDED(LDAPError):
    errnum: ClassVar[int] = ...

class TIMEOUT(LDAPError):
    errnum: ClassVar[int] = ...

class TOO_LATE(LDAPError):
    errnum: ClassVar[int] = ...

class TYPE_OR_VALUE_EXISTS(LDAPError):
    errnum: ClassVar[int] = ...

class UNAVAILABLE(LDAPError):
    errnum: ClassVar[int] = ...

class UNAVAILABLE_CRITICAL_EXTENSION(LDAPError):
    errnum: ClassVar[int] = ...

class UNDEFINED_TYPE(LDAPError):
    errnum: ClassVar[int] = ...

class UNWILLING_TO_PERFORM(LDAPError):
    errnum: ClassVar[int] = ...

class USER_CANCELLED(LDAPError):
    errnum: ClassVar[int] = ...

class VLV_ERROR(LDAPError):
    errnum: ClassVar[int] = ...

class X_PROXY_AUTHZ_FAILURE(LDAPError):
    errnum: ClassVar[int] = ...

# END GENERATED

# Keep in sync with init_all() in Modules/ldapmodule.c (stubtest checks it)
__all__ += [
    'LIBLDAP_R',
    'OPT_OFF',
    'OPT_ON',
    'LDAPError',
    'decode_page_control',
    'dn2str',
    'encode_assertion_control',
    'encode_page_control',
    'encode_valuesreturnfilter_control',
    'error',
    'initialize_fd',
    'is_filter',
    'str2dn',
]

# All functions and methods of the C module only accept positional arguments.

@final
class LDAP:
    """An LDAP connection handle, see ldap.ldapobject.SimpleLDAPObject."""

    def abandon_ext(
        self, msgid: int, serverctrls: _RequestControls = None, clientctrls: _RequestControls = None, /
    ) -> None: ...
    def add_ext(
        self,
        dn: str,
        modlist: LDAPAddModList,
        serverctrls: _RequestControls = None,
        clientctrls: _RequestControls = None,
        /,
    ) -> int: ...
    def cancel(
        self, cancelid: int, serverctrls: _RequestControls = None, clientctrls: _RequestControls = None, /
    ) -> int: ...
    def compare_ext(
        self,
        dn: str,
        attr: str,
        value: str | bytes,
        serverctrls: _RequestControls = None,
        clientctrls: _RequestControls = None,
        /,
    ) -> int: ...
    def connect(self) -> None: ...
    def delete_ext(
        self, dn: str, serverctrls: _RequestControls = None, clientctrls: _RequestControls = None, /
    ) -> int: ...
    def extop(
        self,
        reqoid: str,
        reqvalue: str | bytes | None,
        serverctrls: _RequestControls = None,
        clientctrls: _RequestControls = None,
        /,
    ) -> int: ...
    def get_option(self, option: int, /) -> Any: ...
    def modify_ext(
        self,
        dn: str,
        modlist: LDAPModifyModList,
        serverctrls: _RequestControls = None,
        clientctrls: _RequestControls = None,
        /,
    ) -> int: ...
    def passwd(
        self,
        user: str | bytes | None,
        oldpw: str | bytes | None,
        newpw: str | bytes | None,
        serverctrls: _RequestControls = None,
        clientctrls: _RequestControls = None,
        /,
    ) -> int: ...
    def rename(
        self,
        dn: str,
        newrdn: str,
        newSuperior: str | None = None,
        delold: int = 1,
        serverctrls: _RequestControls = None,
        clientctrls: _RequestControls = None,
        /,
    ) -> int: ...
    def result4(
        self,
        msgid: int = ...,
        all: int = 1,
        timeout: float = -1.0,
        add_ctrls: int = 0,
        add_intermediates: int = 0,
        add_extop: int = 0,
        /,
    ) -> tuple[Any, ...]: ...
    def sasl_bind_s(
        self,
        dn: str | None,
        mechanism: str | None,
        cred: str | bytes | None,
        serverctrls: _RequestControls,
        clientctrls: _RequestControls,
        /,
    ) -> int | bytes: ...
    def sasl_interactive_bind_s(
        self,
        who: str,
        auth: sasl,
        serverctrls: _RequestControls,
        clientctrls: _RequestControls,
        sasl_flags: int,
        /,
    ) -> int: ...
    def search_ext(
        self,
        base: str,
        scope: int,
        filterstr: str,
        attrlist: Sequence[str] | None = None,
        attrsonly: int = 0,
        serverctrls: _RequestControls = None,
        clientctrls: _RequestControls = None,
        timeout: float = -1.0,
        sizelimit: int = 0,
        /,
    ) -> int: ...
    def set_option(self, option: int, invalue: Any, /) -> None: ...
    def simple_bind(
        self,
        who: str | None,
        cred: str | bytes | None,
        serverctrls: _RequestControls = None,
        clientctrls: _RequestControls = None,
        /,
    ) -> int: ...
    def start_tls_s(self) -> None: ...
    def unbind_ext(self, serverctrls: _RequestControls = None, clientctrls: _RequestControls = None, /) -> None: ...
    def whoami_s(self, serverctrls: _RequestControls = None, clientctrls: _RequestControls = None, /) -> str | None: ...

def initialize(uri: str | None, /) -> LDAP: ...
def initialize_fd(fd: int, uri: str, /) -> LDAP: ...
def get_option(option: int, /) -> Any: ...
def set_option(option: int, invalue: Any, /) -> None: ...
def str2dn(dn: str | bytes, flags: int = 0, /) -> _DNList: ...
def dn2str(dn: Sequence[Sequence[tuple[str, str, int]]], flags: int, /) -> str: ...
def is_filter(ldap_filter: str, /) -> bool: ...
def decode_page_control(value: str | bytes, /) -> tuple[int, bytes | None]: ...
def encode_page_control(size: int, cookie: str | bytes, /) -> bytes: ...
def encode_assertion_control(filterstr: str, /) -> bytes: ...
def encode_valuesreturnfilter_control(filterstr: str, /) -> bytes: ...
