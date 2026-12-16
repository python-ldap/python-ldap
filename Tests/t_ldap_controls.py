import unittest

import ldap
from ldap.controls import DecodeControlTuples, ResponseControl
from ldap.controls.pwdpolicy import PasswordExpiringControl
from ldap.controls.simple import AuthorizationIdentityResponseControl, BooleanControl, OctetStringInteger


class TestDecodeControlTuples(unittest.TestCase):
    def test_empty(self) -> None:
        self.assertEqual(DecodeControlTuples(None), [])
        self.assertEqual(DecodeControlTuples([]), [])

    def test_unknown_control(self) -> None:
        self.assertEqual(DecodeControlTuples([('1.2.3.4', False, b'x')]), [])
        with self.assertRaises(ldap.UNAVAILABLE_CRITICAL_EXTENSION):
            DecodeControlTuples([('1.2.3.4', True, b'x')])

    def test_missing_value(self) -> None:
        # A response control may arrive without a value. Decoders must signal
        # that with PyAsn1Error, so that non-critical controls are dropped
        # instead of breaking result processing.
        for cls in (BooleanControl, OctetStringInteger, PasswordExpiringControl):
            with self.subTest(cls=cls):
                known: dict[str, type[ResponseControl]] = {'1.2.3.4': cls}
                self.assertEqual(DecodeControlTuples([('1.2.3.4', False, None)], known), [])

    def test_missing_authzid(self) -> None:
        oid = AuthorizationIdentityResponseControl.controlType
        (ctrl,) = DecodeControlTuples([(oid, False, None)])
        assert isinstance(ctrl, AuthorizationIdentityResponseControl)
        self.assertEqual(ctrl.authzId, '')
        self.assertIs(ctrl.criticality, False)


if __name__ == '__main__':
    unittest.main()
