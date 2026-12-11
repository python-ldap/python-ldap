import os
import unittest


# Switch off processing .ldaprc or ldap.conf before importing _ldap
os.environ['LDAPNOINIT'] = '1'

from ldap.controls import sss


class TestControlsPPolicy(unittest.TestCase):
    def test_create_sss_request_control(self):
        control = sss.SSSRequestControl(ordering_rules=['-uidNumber'])
        self.assertEqual(control.ordering_rules, ['-uidNumber'])

    def test_create_sss_request_control_from_string(self):
        control = sss.SSSRequestControl(ordering_rules='-uidNumber')
        self.assertEqual(control.ordering_rules, ['-uidNumber'])

    def test_ordering_rules_string_encodes_like_list(self):
        from_string = sss.SSSRequestControl(ordering_rules='-uidNumber')
        from_list = sss.SSSRequestControl(ordering_rules=['-uidNumber'])
        self.assertEqual(from_string.encodeControlValue(), from_list.encodeControlValue())


if __name__ == '__main__':
    unittest.main()
