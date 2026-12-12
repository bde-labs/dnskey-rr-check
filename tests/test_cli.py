import base64
import contextlib
import importlib
import io
import subprocess
import sys
import unittest

from dnskey_rr_check.cli import evaluate_bytes, main, NAMES


def key(n):
    return base64.b64encode(bytes([0x11]) * n).decode('ascii')


def line(flags=257, algorithm=15, n=32):
    return '{} 3 {} {}'.format(flags, algorithm, key(n)).encode()


def expected(flags=257, algorithm=15, n=32, finding=''):
    name = NAMES.get(algorithm, 'reserved' if algorithm in (4, 9, 11, 255) or 123 <= algorithm <= 251 else 'unassigned')
    return 'flags {}\nprotocol 3\nalgorithm {} {}\nkey-octets {}\n{}'.format(flags, algorithm, name, n, finding)


class Checks(unittest.TestCase):
    def result(self, data, code, output):
        self.assertEqual(evaluate_bytes(data), (code, output, ''))

    def test_clean_sample(self):
        self.result(b'DNSKEY ' + line() + b'\n', 0, expected())

    def test_bad_sample(self):
        self.result(b'DNSKEY ' + line(n=31) + b'\n', 1, expected(n=31, finding='error bad-key-length\n'))

    def test_clean_crlf_and_dnskey_case(self):
        self.result(b'dnskey ' + line() + b'\r\n', 0, expected())

    def test_flags_0_and_256(self):
        for flags in (0, 256): self.result(line(flags), 0, expected(flags))

    def test_leading_zeros(self):
        self.result(('00000 003 015 ' + key(32)).encode(), 0, expected(0))

    def test_sep_without_zone(self):
        self.result(line(1), 1, expected(1, finding='error sep-without-zone\n'))

    def test_reserved_flag_values(self):
        for flags in (2, 3, 512): self.result(line(flags), 1, expected(flags, finding='error reserved-flag\n'))

    def test_reserved_flag_and_bad_length(self):
        self.result(line(2, 13, 63), 1, expected(2, 13, 63, 'error reserved-flag\nerror bad-key-length\n'))

    def test_sep_and_must_not(self):
        self.result(line(1, 5, 8), 1, expected(1, 5, 8, 'error sep-without-zone\nerror must-not-sign\n'))

    def test_must_not_sign_numbers(self):
        for alg in (1, 3, 5, 6, 7, 12): self.result(line(257, alg, 2), 1, expected(257, alg, 2, 'error must-not-sign\n'))

    def test_must_not_mnemonics(self):
        for alg in (5, 7, 12, 3): self.result(line(257, NAMES[alg], 8), 1, expected(257, alg, 8, 'error must-not-sign\n'))

    def test_not_zone_signing(self):
        for alg in (0, 2, 252):
            for token in (alg, NAMES[alg]): self.result(line(257, token, 2), 1, expected(257, alg, 2, 'error not-zone-signing\n'))

    def test_reserved_algorithm(self):
        for alg in (4, 9, 11, 123, 251, 255): self.result(line(257, alg, 2), 1, expected(257, alg, 2, 'error reserved-algorithm\n'))

    def test_warning_10(self):
        for n in (4, 64): self.result(line(257, 10, n), 0, expected(257, 10, n, 'warning not-recommended-sign\ninfo unchecked-key-length\n'))

    def test_unknown_algorithm(self):
        for alg in (20, 22, 24, 122): self.result(line(257, alg, 2), 0, expected(257, alg, 2, 'info unknown-algorithm\ninfo unchecked-key-length\n'))

    def test_private_algorithm(self):
        for alg in (253, 254): self.result(line(257, NAMES[alg], 2), 0, expected(257, alg, 2, 'info private-algorithm\ninfo unchecked-key-length\n'))

    def test_unchecked_known_algorithms(self):
        for alg in (8, 17, 18, 19, 23):
            for token in (alg, NAMES[alg]): self.result(line(257, token, 2), 0, expected(257, alg, 2, 'info unchecked-key-length\n'))

    def length_pair(self, alg, good, bad):
        self.result(line(257, alg, good), 0, expected(257, alg, good))
        self.result(line(257, alg, bad), 1, expected(257, alg, bad, 'error bad-key-length\n'))

    def test_length_13_ok_and_short(self): self.length_pair(13, 64, 63)
    def test_length_14_ok_and_short(self): self.length_pair(14, 96, 64)
    def test_length_15_long(self): self.result(line(n=33), 1, expected(n=33, finding='error bad-key-length\n'))
    def test_length_16_ok_and_short(self): self.length_pair(16, 57, 32)
    def test_status_error_skips_length(self): self.result(line(257, 5, 64), 1, expected(257, 5, 64, 'error must-not-sign\n'))
    def test_parentheses_and_spaces(self): self.result(('DNSKEY 257 3 15 (' + key(32)[:20] + ' ' + key(32)[20:] + ')').encode(), 0, expected())

    def test_bad_public_key_shapes(self):
        for value in ('*', '()', 'AA', 'AB==', '====', '', '(AA==))'):
            self.result(('257 3 15 ' + value).encode(), 1, 'error bad-public-key\n')

    def test_bad_flags_shapes(self):
        zone = '.'.join(('example', 'test')) + ' 3600 IN DNSKEY 257 3 15 ' + key(32)
        for value in ('', 'DNSKEY', 'DNSKEY DNSKEY 3 15 AA==', zone, '65536 3 15 AA==', '+256 3 15 AA==', '٣ 3 15 AA==', 'dnskeK 3 15 AA==', 'DNSKEİ 3 15 AA=='):
            self.result(value.encode(), 1, 'error bad-flags\n')

    def test_bad_protocol_shapes(self):
        for protocol in ('4', '0003', '+3'): self.result(('257 ' + protocol + ' 15 ' + key(32)).encode(), 1, 'error bad-protocol\n')

    def test_unknown_mnemonic_shapes(self):
        for alg in ('ECC', 'ed25519', '256', '+1'): self.result(line(257, alg), 1, 'error unknown-mnemonic\n')

    def test_control_chars_are_bad_public_key(self):
        for char in ('\v', '\f', '\u2028'): self.result(('257 3 15 ' + key(32) + char).encode(), 1, 'error bad-public-key\n')

    def test_extra_line(self): self.result(line() + b'\n\n', 1, 'error extra-line\n')
    def test_nul_and_non_utf8(self):
        for value in (b'\0', b'\xff'): self.result(value, 1, 'error bad-encoding\n')
    def test_file_2048_and_2049(self):
        data = line().ljust(2048, b' ')
        self.result(data, 0, expected())
        self.result(data + b' ', 1, 'error too-large\n')
    def test_stdout_omits_key(self):
        encoded = base64.b64encode(b'MARKER' + bytes([0x11]) * 26)
        self.assertIn(b'TUFSS0VS', encoded)
        self.assertNotIn('TUFSS0VS', evaluate_bytes(b'257 3 15 ' + encoded)[1])
    def test_closed_mnemonic_map(self):
        words = {0: 'DELETE', 1: 'RSAMD5', 2: 'DH', 3: 'DSA', 5: 'RSASHA1',
                 6: 'DSA-NSEC3-SHA1', 7: 'RSASHA1-NSEC3-SHA1', 8: 'RSASHA256',
                 10: 'RSASHA512', 12: 'ECC-GOST', 13: 'ECDSAP256SHA256',
                 14: 'ECDSAP384SHA384', 15: 'ED25519', 16: 'ED448', 17: 'SM2SM3',
                 18: 'MLDSA44', 19: 'MTLMLDSA44', 23: 'ECC-GOST12',
                 252: 'INDIRECT', 253: 'PRIVATEDNS', 254: 'PRIVATEOID'}
        self.assertEqual(NAMES, words)
        for number, name in words.items():
            self.assertIn('algorithm {} {}\n'.format(number, name), evaluate_bytes(line(257, name, 2))[1])
            self.result(line(257, name.lower(), 2), 1, 'error unknown-mnemonic\n')

    def call_main(self, args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err): code = main(args)
        return code, out.getvalue(), err.getvalue()
    def test_help(self):
        for arg in ('--help', '-h'): self.assertEqual(self.call_main([arg]), (0, 'usage: dnskey-rr-check <file>\n', ''))
    def test_usage_error_includes_newline_argument(self):
        for args in ([], ['a', 'b'], ['--bad'], [''], ['-file'], ['a\nb'], ['a\rb'], ['a\0b']):
            self.assertEqual(self.call_main(args), (2, '', 'dnskey-rr-check: usage error\n'))
    def test_unreadable_missing_and_directory(self):
        for path in ('missing-file-for-test', '.'): self.assertEqual(self.call_main([path]), (2, '', 'dnskey-rr-check: unreadable\n'))
    def test_both_module_entry_points(self):
        for module in ('dnskey_rr_check', 'dnskey_rr_check.cli'):
            for sample, code, output in (('clean', 0, expected()), ('bad', 1, expected(n=31, finding='error bad-key-length\n'))):
                result = subprocess.run([sys.executable, '-B', '-m', module, 'samples/' + sample + '-dnskey.txt'], capture_output=True)
                self.assertEqual((result.returncode, result.stdout, result.stderr), (code, output.encode(), b''))
    def test_import_does_not_call_main(self):
        result = subprocess.run([sys.executable, '-B', '-c', 'import dnskey_rr_check; import dnskey_rr_check.cli'], capture_output=True)
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, b'', b''))


if __name__ == '__main__': unittest.main()
