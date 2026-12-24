import math
import string
import unittest

from password_analyzer import analyze_password, calculate_entropy, generate_password, verdict_for


class AnalysisTests(unittest.TestCase):
    def test_empty_input(self):
        result = analyze_password("")
        self.assertEqual((result.length, result.entropy_bits, result.score, result.verdict), (0, 0, 0, "Not analyzed"))
        self.assertFalse(any(check.passed for check in result.checks))

    def test_tutorial_admin_example(self):
        result = analyze_password("admin")
        self.assertTrue(result.common_password)
        self.assertEqual(result.score, 0)
        self.assertEqual(result.verdict, "Weak")

    def test_case_insensitive_common_lookup(self):
        self.assertTrue(analyze_password("PASSWORD").common_password)
        self.assertEqual(analyze_password("ADMIN").score, 0)

    def test_entropy_formula(self):
        self.assertAlmostEqual(calculate_entropy("pass1234"), 8 * math.log2(36), places=2)
        self.assertAlmostEqual(calculate_entropy("aB3!"), 4 * math.log2(94), places=2)
        self.assertAlmostEqual(calculate_entropy("abcd"), 4 * math.log2(26), places=2)
        self.assertEqual(calculate_entropy(""), 0)
        self.assertEqual(calculate_entropy(" "), 0)

    def test_unicode_and_whitespace(self):
        result = analyze_password("café☕")
        self.assertEqual(result.length, 5)
        self.assertEqual(result.unique_characters, len(set("café☕")))
        self.assertIn("Unicode", result.entropy_note)
        self.assertEqual(analyze_password(" a ").length, 3)

    def test_complexity_points(self):
        result = analyze_password("aB3!")
        self.assertTrue(all(result.categories.values()))
        self.assertEqual(result.score_breakdown["complexity"], 40)

    def test_password_ratio(self):
        result = analyze_password("aaab")
        self.assertEqual(result.unique_characters, 2)
        self.assertEqual(result.unique_ratio, 0.5)

    def test_short_password_is_weak(self):
        self.assertLess(analyze_password("aB3!xY").score, 40)

    def test_moderate_example(self):
        self.assertEqual(analyze_password("T0day-demo!").verdict, "Moderate")

    def test_complex_example(self):
        result = analyze_password("g8V$rx#5D!2mPw^7nQz@")
        self.assertEqual(result.verdict, "Very strong")
        self.assertEqual(result.score, 100)
        self.assertFalse(result.findings)

    def test_common_word_variant(self):
        result = analyze_password("P@ssw0rd2027!!!")
        self.assertLess(result.score, 40)
        self.assertIn("Predictable word", {item.name for item in result.findings})

    def test_sequential_patterns(self):
        for password in ("zzABCD!98aX&fD2", "xY9876&z#pQ47uM", "T7!qwer3X#zY8mN"):
            with self.subTest(password=password):
                self.assertIn("Sequential characters", {item.name for item in analyze_password(password).findings})

    def test_repeated_block(self):
        for password in ("aB9!aB9!aB9!", "sample!sample!", "x" * 20):
            with self.subTest(password=password):
                result = analyze_password(password)
                self.assertLess(result.score, 40)
                self.assertIn("Repetition", {item.name for item in result.findings})

    def test_diversity_detection(self):
        result = analyze_password("aaaaabbbbbbbbb")
        self.assertIn("Low character diversity", {item.name for item in result.findings})

    def test_score_accounting_and_range(self):
        for password in ("", "admin", "T0day-demo!", "Abcdef12345!", "g8V$rx#5D!2mPw^7nQz@"):
            result = analyze_password(password)
            points = result.score_breakdown
            self.assertEqual(points["length"] + points["complexity"] + points["entropy"] - points["deductions"], result.score)
            self.assertGreaterEqual(result.score, 0)
            self.assertLessEqual(result.score, 100)

    def test_verdict_boundaries(self):
        for score, expected in [(0, "Weak"), (39, "Weak"), (40, "Moderate"), (59, "Moderate"), (60, "Strong"), (79, "Strong"), (80, "Very strong"), (100, "Very strong")]:
            self.assertEqual(verdict_for(score), expected)

    def test_invalid_input(self):
        for password in (None, 123, ["text"], "x" * 513, "abc\x00", "\ud800"):
            with self.subTest(password=repr(password)[:50]), self.assertRaises(ValueError):
                analyze_password(password)

    def test_max_length(self):
        self.assertEqual(analyze_password("X" * 512).length, 512)

    def test_serialization_omits_original(self):
        password = "g8V$rx#5D!2mPw^7nQz@"
        self.assertNotIn(password, str(analyze_password(password).to_dict()))


class GeneratorTests(unittest.TestCase):
    def test_default_groups_and_length(self):
        for _ in range(20):
            password = generate_password()
            self.assertEqual(len(password), 24)
            self.assertTrue(any(c in string.ascii_lowercase for c in password))
            self.assertTrue(any(c in string.ascii_uppercase for c in password))
            self.assertTrue(any(c in string.digits for c in password))
            self.assertTrue(any(c in string.punctuation for c in password))

    def test_digit_only(self):
        password = generate_password(16, lowercase=False, uppercase=False, symbols=False)
        self.assertTrue(password.isascii() and password.isdigit())
        self.assertEqual(len(password), 16)

    def test_selected_groups(self):
        password = generate_password(128, lowercase=False, digits=False)
        self.assertTrue(all(c in string.ascii_uppercase + string.punctuation for c in password))
        self.assertTrue(any(c in string.ascii_uppercase for c in password))
        self.assertTrue(any(c in string.punctuation for c in password))
        self.assertEqual(len(password), 128)

    def test_no_groups(self):
        with self.assertRaises(ValueError):
            generate_password(lowercase=False, uppercase=False, digits=False, symbols=False)

    def test_invalid_lengths(self):
        for length in (0, 15, 129, 24.0, True, "24", None):
            with self.subTest(length=length), self.assertRaises(ValueError):
                generate_password(length)

    def test_invalid_group_types(self):
        with self.assertRaises(ValueError):
            generate_password(lowercase="yes")


if __name__ == "__main__":
    unittest.main()
