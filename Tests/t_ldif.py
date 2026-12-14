"""
Automatic tests for python-ldap's module ldif

See https://www.python-ldap.org/ for details.
"""

import os
import textwrap
import unittest
from collections import namedtuple


try:
    from StringIO import StringIO
except ImportError:
    from io import StringIO

# Switch off processing .ldaprc or ldap.conf before importing _ldap
os.environ['LDAPNOINIT'] = '1'

import ldif


class TestLDIFParser(unittest.TestCase):
    """
    Various LDIF test cases
    """

    Mod = namedtuple('Mod', ['dn', 'modops', 'controls'])

    def _parse_records(
        self,
        ldif_string,
        ignored_attr_types=None,
        max_entries=0,
    ):
        """
        Parse LDIF data in `ldif_string' into list of records
        """
        ldif_file = StringIO(ldif_string)
        ldif_parser = ldif.LDIFRecordList(
            ldif_file,
            ignored_attr_types=ignored_attr_types,
            max_entries=max_entries,
        )
        if self.record_type == 'entry':
            parser_method = ldif_parser.parse_entry_records
        else:
            parser_method = ldif_parser.parse_change_records
        parser_method()
        if self.record_type == 'entry':
            return ldif_parser.all_records
        elif self.record_type == 'modify':
            for change, modify in zip(ldif_parser.all_changes, ldif_parser.all_modify_changes):
                self.assertEqual(change[0], 'modify')
                modify = TestLDIFParser.Mod(*modify)._asdict()
                self.assertEqual(change[1], modify)
            return ldif_parser.all_modify_changes
        elif self.record_type == 'change':
            return ldif_parser.all_changes

    def _unparse_records(self, records):
        """
        Returns LDIF string with entry records from list `records'
        """
        ldif_file = StringIO()
        ldif_writer = ldif.LDIFWriter(ldif_file)
        if self.record_type == 'entry':
            for dn, entry in records:
                ldif_writer.unparse(dn, entry)
        elif self.record_type == 'modify':
            for dn, modops, controls in records:
                ldif_writer.unparse(dn, modops, controls=controls)
        elif self.record_type == 'change':
            for changetype, change in records:
                if changetype == 'add':
                    ldif_writer.unparse_add(change['dn'], change['entry'], controls=change['controls'])
                elif changetype == 'modify':
                    ldif_writer.unparse_modify(change['dn'], change['modops'], controls=change['controls'])
                elif changetype == 'delete':
                    ldif_writer.unparse_delete(change['dn'], controls=change['controls'])
                elif changetype == 'modrdn':
                    ldif_writer.unparse_modrdn(
                        change['dn'],
                        change['newrdn'],
                        change['deleteoldrdn'],
                        newsuperior=change['newsuperior'],
                        controls=change['controls'],
                    )
                else:
                    raise AssertionError(f'Unknown changetype {changetype!r}')
        return ldif_file.getvalue()

    def check_records(self, ldif_string, records, ignored_attr_types=None, max_entries=0):
        """
        Checks whether entry records in `ldif_string' gets correctly parsed
        and matches list of unparsed `records'.
        """
        ldif_string = textwrap.dedent(ldif_string).lstrip()
        parsed_records = self._parse_records(
            ldif_string,
            ignored_attr_types=ignored_attr_types,
            max_entries=max_entries,
        )
        self.assertEqual(records, parsed_records)
        generated_ldif = self._unparse_records(records)
        parsed_records2 = self._parse_records(
            generated_ldif,
            ignored_attr_types=ignored_attr_types,
            max_entries=max_entries,
        )
        self.assertEqual(records, parsed_records2)


class TestEntryRecords(TestLDIFParser):
    """
    Various LDIF test cases
    """

    record_type = 'entry'

    def test_empty(self):
        self.check_records(
            """
            version: 1

            """,
            [],
        )

    def test_simple(self):
        self.check_records(
            """
            version: 1

            dn: cn=x,cn=y,cn=z
            attrib: value
            attrib: value2

            """,
            [
                (
                    'cn=x,cn=y,cn=z',
                    {
                        'attrib': [b'value', b'value2'],
                    },
                ),
            ],
        )

    def test_simple2(self):
        self.check_records(
            """
            dn:cn=x,cn=y,cn=z
            attrib:value
            attrib:value2

            """,
            [
                (
                    'cn=x,cn=y,cn=z',
                    {
                        'attrib': [b'value', b'value2'],
                    },
                ),
            ],
        )

    def test_multiple(self):
        self.check_records(
            """
            dn: cn=x,cn=y,cn=z
            a: v
            attrib: value
            attrib: value2

            dn: cn=a,cn=b,cn=c
            attrib: value2
            attrib: value3
            b: v

            """,
            [
                (
                    'cn=x,cn=y,cn=z',
                    {
                        'attrib': [b'value', b'value2'],
                        'a': [b'v'],
                    },
                ),
                (
                    'cn=a,cn=b,cn=c',
                    {
                        'attrib': [b'value2', b'value3'],
                        'b': [b'v'],
                    },
                ),
            ],
        )

    def test_folded(self):
        self.check_records(
            """
            dn: cn=x,cn=y,cn=z
            attrib: very\x20
             long
              line-folded\x20
             value
            attrib2: %s

            """
            % ('asdf.' * 20),
            [
                (
                    'cn=x,cn=y,cn=z',
                    {
                        'attrib': [b'very long line-folded value'],
                        'attrib2': [b'asdf.' * 20],
                    },
                ),
            ],
        )

    def test_empty_attr_values(self):
        self.check_records(
            """
            dn: cn=x,cn=y,cn=z
            attrib1:
            attrib1: foo
            attrib2:
            attrib2: foo

            """,
            [
                (
                    'cn=x,cn=y,cn=z',
                    {
                        'attrib1': [b'', b'foo'],
                        'attrib2': [b'', b'foo'],
                    },
                ),
            ],
        )

    def test_binary(self):
        self.check_records(
            """
            dn: cn=x,cn=y,cn=z
            attrib:: CQAKOiVA

            """,
            [
                (
                    'cn=x,cn=y,cn=z',
                    {
                        'attrib': [b'\t\0\n:%@'],
                    },
                ),
            ],
        )

    def test_binary2(self):
        self.check_records(
            """
            dn: cn=x,cn=y,cn=z
            attrib::CQAKOiVA

            """,
            [
                (
                    'cn=x,cn=y,cn=z',
                    {'attrib': [b'\t\0\n:%@']},
                ),
            ],
        )

    def test_big_binary(self):
        self.check_records(
            """
            dn: cn=x,cn=y,cn=z
            attrib:: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
             AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
             AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
             AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
             AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
             AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
             AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
             AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
             AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
             =

            """,
            [
                (
                    'cn=x,cn=y,cn=z',
                    {'attrib': [500 * b'\0']},
                ),
            ],
        )

    def test_unicode(self):
        # Encode "Ströder" as UTF-8+Base64
        # Putting "Ströder" in a single line would be an invalid LDIF file
        # per https://tools.ietf.org/html/rfc2849 (only safe ascii is allowed in a file)
        self.check_records(
            """
            dn: cn=Michael Stroeder,dc=stroeder,dc=com
            lastname:: U3Ryw7ZkZXI=

            """,
            [
                (
                    'cn=Michael Stroeder,dc=stroeder,dc=com',
                    {'lastname': [b'Str\303\266der']},
                ),
            ],
        )

    def test_unencoded_unicode(self):
        # Encode "Ströder" as UTF-8, without base64
        # This is an invalid LDIF file, but such files are often found in the wild.
        self.check_records(
            """
            dn: cn=Michael Stroeder,dc=stroeder,dc=com
            lastname: Ströder

            """,
            [
                (
                    'cn=Michael Stroeder,dc=stroeder,dc=com',
                    {'lastname': [b'Str\303\266der']},
                ),
            ],
        )

    def test_sorted(self):
        self.check_records(
            """
            dn: cn=x,cn=y,cn=z
            b: value_b
            c: value_c
            a: value_a

            """,
            [
                (
                    'cn=x,cn=y,cn=z',
                    {
                        'a': [b'value_a'],
                        'b': [b'value_b'],
                        'c': [b'value_c'],
                    },
                ),
            ],
        )

    def test_ignored_attr_types(self):
        self.check_records(
            """
            dn: cn=x,cn=y,cn=z
            a: value_a
            b: value_b
            c: value_c

            """,
            [
                (
                    'cn=x,cn=y,cn=z',
                    {
                        'a': [b'value_a'],
                        'c': [b'value_c'],
                    },
                ),
            ],
            ignored_attr_types=['b'],
        )

    def test_comments(self):
        self.check_records(
            """
            # comment #1
             with line-folding
            dn: cn=x1,cn=y1,cn=z1
            b1: value_b1
            c1: value_c1
            a1: value_a1

            # comment #2.1
            # comment #2.2
            dn: cn=x2,cn=y2,cn=z2
            b2: value_b2
            c2: value_c2
            a2: value_a2

            """,
            [
                (
                    'cn=x1,cn=y1,cn=z1',
                    {
                        'a1': [b'value_a1'],
                        'b1': [b'value_b1'],
                        'c1': [b'value_c1'],
                    },
                ),
                (
                    'cn=x2,cn=y2,cn=z2',
                    {
                        'a2': [b'value_a2'],
                        'b2': [b'value_b2'],
                        'c2': [b'value_c2'],
                    },
                ),
            ],
        )

    def test_max_entries(self):
        self.check_records(
            """
            dn: cn=x1,cn=y1,cn=z1
            b1: value_b1
            a1: value_a1

            dn: cn=x2,cn=y2,cn=z2
            b2: value_b2
            a2: value_a2

            dn: cn=x3,cn=y3,cn=z3
            b3: value_b3
            a3: value_a3

            dn: cn=x4,cn=y4,cn=z4
            b2: value_b4
            a2: value_a4

            """,
            [
                (
                    'cn=x1,cn=y1,cn=z1',
                    {
                        'a1': [b'value_a1'],
                        'b1': [b'value_b1'],
                    },
                ),
                (
                    'cn=x2,cn=y2,cn=z2',
                    {
                        'a2': [b'value_a2'],
                        'b2': [b'value_b2'],
                    },
                ),
            ],
            max_entries=2,
        )

    def test_missing_trailing_line_separator(self):
        self.check_records(
            """
            dn: cn=x1,cn=y1,cn=z1
            first: value_a1
            middle: value_b1
            last: value_c1

            dn: cn=x2,cn=y2,cn=z2
            first: value_a2
            middle: value_b2
            last: value_c2""",
            [
                (
                    'cn=x1,cn=y1,cn=z1',
                    {
                        'first': [b'value_a1'],
                        'middle': [b'value_b1'],
                        'last': [b'value_c1'],
                    },
                ),
                (
                    'cn=x2,cn=y2,cn=z2',
                    {
                        'first': [b'value_a2'],
                        'middle': [b'value_b2'],
                        'last': [b'value_c2'],
                    },
                ),
            ],
        )

    def test_weird_empty_lines(self):
        self.check_records(
            """

            # comment before version

            version: 1


            dn: cn=x1,cn=y1,cn=z1
            first: value_a1
            middle: value_b1
            last: value_c1


            dn: cn=x2,cn=y2,cn=z2
            first: value_a2
            middle: value_b2
            last: value_c2""",
            [
                (
                    'cn=x1,cn=y1,cn=z1',
                    {
                        'first': [b'value_a1'],
                        'middle': [b'value_b1'],
                        'last': [b'value_c1'],
                    },
                ),
                (
                    'cn=x2,cn=y2,cn=z2',
                    {
                        'first': [b'value_a2'],
                        'middle': [b'value_b2'],
                        'last': [b'value_c2'],
                    },
                ),
            ],
        )

    def test_multiple_empty_lines(self):
        """
        test malformed LDIF with multiple empty lines
        """
        self.check_records(
            """
            # normal
            dn: uid=one,dc=tld
            uid: one



            # after extra empty line
            dn: uid=two,dc=tld
            uid: two

            """,
            [
                ('uid=one,dc=tld', {'uid': [b'one']}),
                ('uid=two,dc=tld', {'uid': [b'two']}),
            ],
        )


class TestModifyRecords(TestLDIFParser):
    """
    Various LDIF test cases
    """

    record_type = 'modify'

    def test_empty(self):
        self.check_records(
            """
            version: 1
            """,
            [],
        )

    def test_simple(self):
        self.check_records(
            """
            version: 1

            dn: cn=x,cn=y,cn=z
            changetype: modify
            replace: attrib
            attrib: value
            attrib: value2
            -
            add: attrib2
            attrib2: value
            attrib2: value2
            -
            delete: attrib3
            attrib3: value
            -
            delete: attrib4
            -

            """,
            [
                (
                    'cn=x,cn=y,cn=z',
                    [
                        (ldif.MOD_OP_INTEGER['replace'], 'attrib', [b'value', b'value2']),
                        (ldif.MOD_OP_INTEGER['add'], 'attrib2', [b'value', b'value2']),
                        (ldif.MOD_OP_INTEGER['delete'], 'attrib3', [b'value']),
                        (ldif.MOD_OP_INTEGER['delete'], 'attrib4', None),
                    ],
                    None,
                ),
            ],
        )

    def test_weird_empty_lines(self):
        self.check_records(
            """

            # comment before version

            version: 1


            dn: cn=x,cn=y,cn=z
            changetype: modify
            replace: attrib
            attrib: value
            attrib: value2
            -
            add: attrib2
            attrib2: value
            attrib2: value2
            -
            delete: attrib3
            attrib3: value
            -
            delete: attrib4
            -


            dn: cn=foo,cn=bar
            changetype: modify
            replace: attrib
            attrib: value
            attrib: value2
            -
            add: attrib2
            attrib2: value
            attrib2: value2
            -
            delete: attrib3
            attrib3: value
            -
            delete: attrib4""",
            [
                (
                    'cn=x,cn=y,cn=z',
                    [
                        (ldif.MOD_OP_INTEGER['replace'], 'attrib', [b'value', b'value2']),
                        (ldif.MOD_OP_INTEGER['add'], 'attrib2', [b'value', b'value2']),
                        (ldif.MOD_OP_INTEGER['delete'], 'attrib3', [b'value']),
                        (ldif.MOD_OP_INTEGER['delete'], 'attrib4', None),
                    ],
                    None,
                ),
                (
                    'cn=foo,cn=bar',
                    [
                        (ldif.MOD_OP_INTEGER['replace'], 'attrib', [b'value', b'value2']),
                        (ldif.MOD_OP_INTEGER['add'], 'attrib2', [b'value', b'value2']),
                        (ldif.MOD_OP_INTEGER['delete'], 'attrib3', [b'value']),
                        (ldif.MOD_OP_INTEGER['delete'], 'attrib4', None),
                    ],
                    None,
                ),
            ],
        )

    def test_missing_trailing_dash_separator(self):
        self.check_records(
            """
            version: 1

            dn: cn=x,cn=y,cn=z
            changetype: modify
            replace: attrib
            attrib: value
            attrib: value2
            -
            add: attrib2
            attrib2: value
            attrib2: value2

            """,
            [
                (
                    'cn=x,cn=y,cn=z',
                    [
                        (ldif.MOD_OP_INTEGER['replace'], 'attrib', [b'value', b'value2']),
                        (ldif.MOD_OP_INTEGER['add'], 'attrib2', [b'value', b'value2']),
                    ],
                    None,
                ),
            ],
        )

    def test_bad_modify_records(self):
        for bad_ldif_string in (
            """
            changetype: modify
            replace: attrib
            attrib: value
            attrib: value2

            """,
        ):
            ldif_string = textwrap.dedent(bad_ldif_string).lstrip() + '\n'
            try:
                self._parse_records(ldif_string)
            except ValueError:
                pass
            else:
                self.fail(f'should have raised ValueError: {bad_ldif_string!r}')

    def test_mod_increment(self):
        self.check_records(
            """
            version: 1

            dn: cn=x,cn=y,cn=z
            changetype: modify
            increment: gidNumber
            gidNumber: 1
            -

            """,
            [
                (
                    'cn=x,cn=y,cn=z',
                    [
                        (ldif.MOD_OP_INTEGER['increment'], 'gidNumber', [b'1']),
                    ],
                    None,
                ),
            ],
        )


class TestChangeRecords(TestLDIFParser):
    """
    Various LDIF test cases
    """

    record_type = 'change'

    def test_simple(self):
        self.check_records(
            """
            version: 1

            dn: cn=x,cn=y,cn=z
            changetype: delete

            dn: cn=foo,cn=bar
            changetype: add
            objectClass: device
            cn: foo

            dn: cn=old,cn=baz
            changetype: modrdn
            newrdn: cn=new
            deleteoldrdn: 0
            newsuperior: cn=y,cn=z
            """,
            [
                (
                    'delete',
                    {
                        'dn': 'cn=x,cn=y,cn=z',
                        'controls': None,
                    },
                ),
                (
                    'add',
                    {
                        'dn': 'cn=foo,cn=bar',
                        'entry': {
                            'objectClass': [b'device'],
                            'cn': [b'foo'],
                        },
                        'controls': None,
                    },
                ),
                (
                    'modrdn',
                    {
                        'dn': 'cn=old,cn=baz',
                        'newrdn': 'cn=new',
                        'deleteoldrdn': False,
                        'newsuperior': 'cn=y,cn=z',
                        'controls': None,
                    },
                ),
            ],
        )

    def test_modrdn_variants(self):
        for changetype in ('modrdn', 'ReNaMe', 'moDDN'):
            self.check_records(
                f"""
                version: 1

                dn: cn=old,cn=baz
                changetype: {changetype}
                newrdn: cn=new
                deleteoldrdn: 1
                """,
                [
                    (
                        'modrdn',
                        {
                            'dn': 'cn=old,cn=baz',
                            'newrdn': 'cn=new',
                            'deleteoldrdn': True,
                            'newsuperior': None,
                            'controls': None,
                        },
                    ),
                ],
            )

    def test_bad_change_records(self):
        for bad_ldif_string in (
            # missing dn
            """
            changetype: modify
            replace: attrib
            attrib: value
            attrib: value2

            """,
            # missing newrdn
            """
            dn: cn=x,cn=y,cn=z
            changetype: rename
            deleteoldrdn: 1
            newsuperior: cn=bar

            """,
            # missing deleteoldrdn
            """
            dn: cn=x,cn=y,cn=z
            changetype: modrdn
            newrdn: cn=new
            newsuperior: cn=bar

            """,
            # invalid deleteoldrdn
            """
            dn: cn=x,cn=y,cn=z
            changetype: modrdn
            deleteoldrdn: TRUE
            newrdn: cn=new
            newsuperior: cn=bar

            """,
            # extra lines in delete
            """
            dn: cn=x,cn=y,cn=z
            changetype: delete
            replace: attrib
            attrib: value
            attrib: value2

            """,
            # extra lines in modrdn
            """
            dn: cn=x,cn=y,cn=z
            changetype: modrdn
            newrdn: cn=new
            newsuperior: cn=y,cn=z
            cn: other

            """,
        ):
            ldif_string = textwrap.dedent(bad_ldif_string).lstrip() + '\n'
            with self.assertRaises(ValueError):
                self._parse_records(ldif_string)


class TestLDIFWriterChangeRecords(TestLDIFParser):
    record_type = 'change'

    def test_controls_round_trip(self):
        self.check_records(
            """
            dn: cn=x,cn=y,cn=z
            control: 1.2.840.113556.1.4.805 true
            changetype: delete

            dn: cn=foo,cn=bar
            control: 1.2.3 false some value
            changetype: add
            cn: foo

            dn: cn=old,cn=baz
            control: 1.2.4 true
            changetype: modrdn
            newrdn: cn=new
            deleteoldrdn: 1

            dn: cn=x,cn=y,cn=z
            control: 1.2.5 false
            changetype: modify
            replace: attrib
            attrib: value
            -

            """,
            [
                (
                    'delete',
                    {
                        'dn': 'cn=x,cn=y,cn=z',
                        'controls': [('1.2.840.113556.1.4.805', 'true', None)],
                    },
                ),
                (
                    'add',
                    {
                        'dn': 'cn=foo,cn=bar',
                        'entry': {'cn': [b'foo']},
                        'controls': [('1.2.3', 'false', 'some value')],
                    },
                ),
                (
                    'modrdn',
                    {
                        'dn': 'cn=old,cn=baz',
                        'newrdn': 'cn=new',
                        'deleteoldrdn': True,
                        'newsuperior': None,
                        'controls': [('1.2.4', 'true', None)],
                    },
                ),
                (
                    'modify',
                    {
                        'dn': 'cn=x,cn=y,cn=z',
                        'modops': [(ldif.MOD_OP_INTEGER['replace'], 'attrib', [b'value'])],
                        'controls': [('1.2.5', 'false', None)],
                    },
                ),
            ],
        )

    def test_boolean_criticality(self):
        ldif_file = StringIO()
        ldif_writer = ldif.LDIFWriter(ldif_file)
        ldif_writer.unparse_delete('cn=x', controls=[('1.2.3', True, None)])
        self.assertEqual(
            ldif_file.getvalue(),
            'dn: cn=x\ncontrol: 1.2.3 true\nchangetype: delete\n\n',
        )
        self.assertEqual(ldif_writer.records_written, 1)

    def test_invalid_controls_write_nothing(self):
        for controls in (
            [('1.2.3', 'maybe', None)],
            [('1.2.3 true', 'true', None)],
            [('1.2.3', 'true')],
            [('1.2.3', 'true', b'value')],
        ):
            ldif_file = StringIO()
            ldif_writer = ldif.LDIFWriter(ldif_file)
            with self.assertRaises(ValueError):
                ldif_writer.unparse_delete('cn=x', controls=controls)
            self.assertEqual(ldif_file.getvalue(), '')
            self.assertEqual(ldif_writer.records_written, 0)


if __name__ == '__main__':
    unittest.main()
