import unittest

from shipcheck.rules import (
    BLOCK, REVIEW, entropy, is_public_email, looks_like_placeholder, scan_line, valid_dni, valid_iban,
)
from tests import fakes


def codes(line, **kwargs):
    return [hit.rule.code for hit in scan_line(line, **kwargs)]


class SecretRules(unittest.TestCase):
    def test_each_known_format_is_detected(self):
        cases = {
            "clave-stripe": fakes.STRIPE_LIVE,
            "clave-stripe-test": fakes.STRIPE_TEST,
            "webhook-stripe": fakes.STRIPE_WEBHOOK,
            "clave-aws": fakes.AWS,
            "token-github": fakes.GITHUB,
            "clave-anthropic": fakes.ANTHROPIC,
            "clave-openai": fakes.OPENAI,
            "clave-google": fakes.GOOGLE,
            "token-slack": fakes.SLACK,
            "token-telegram": fakes.TELEGRAM,
            "token-jwt": fakes.JWT,
            "clave-privada": fakes.PRIVATE_KEY,
            "url-con-clave": fakes.DB_URL,
            "clave-generica": fakes.GENERIC,
        }
        for code, text in cases.items():
            with self.subTest(code=code):
                self.assertEqual(codes(f"const value = {text}"), [code])

    def test_anthropic_key_is_not_reported_as_openai(self):
        self.assertEqual(codes(fakes.ANTHROPIC), ["clave-anthropic"])

    def test_known_key_inside_assignment_is_reported_once(self):
        self.assertEqual(codes(f'STRIPE_SECRET_KEY = "{fakes.STRIPE_LIVE}"'), ["clave-stripe"])

    def test_severities(self):
        severity = {hit.rule.code: hit.rule.severity for hit in scan_line(fakes.STRIPE_LIVE)}
        self.assertEqual(severity, {"clave-stripe": BLOCK})
        severity = {hit.rule.code: hit.rule.severity for hit in scan_line(fakes.STRIPE_TEST)}
        self.assertEqual(severity, {"clave-stripe-test": REVIEW})

    def test_placeholders_are_ignored(self):
        for line in (
            "AWS_KEY=AKIAIOSFODNN7EXAMPLE",
            'api_key = "your_api_key_here"',
            'password = "changeme-please-now"',
            'token = "<pega-aqui-tu-token>"',
            'secret = "${STRIPE_SECRET_KEY}"',
            "postgres://user:password@localhost:5432/db",
            'api_key = "xxxxxxxxxxxxxxxxxxxx"',
        ):
            with self.subTest(line=line):
                self.assertEqual(codes(line), [])

    def test_generic_rule_needs_a_random_looking_value(self):
        self.assertEqual(codes('password = "aaaaaaaabbbbbbbb"'), [])
        self.assertEqual(codes('token_name = "mi-token-de-prueba"'), [])
        self.assertEqual(codes("token = get_token_from_env()"), [])

    def test_only_secrets_when_asked(self):
        line = f"{fakes.EMAIL} {fakes.STRIPE_LIVE}"
        self.assertEqual(codes(line, kinds=("secret",)), ["clave-stripe"])

    def test_very_long_lines_do_not_hang(self):
        self.assertEqual(codes("a" * 200_000), [])


class PersonalRules(unittest.TestCase):
    def test_personal_data_is_detected(self):
        cases = {
            "correo": f"Contacto: {fakes.EMAIL}",
            "telefono": f"Llama al {fakes.PHONE}",
            "dni": f"DNI: {fakes.DNI}",
            "iban": f"Cuenta: {fakes.IBAN}",
            "ruta-local": f'open("{fakes.LOCAL_PATH}")',
        }
        for code, line in cases.items():
            with self.subTest(code=code):
                self.assertEqual(codes(line), [code])

    def test_phone_formats(self):
        for text in ("+34 612 345 678", "+34612345678", "612-345-678", "912 34 56 78",
                     "Tel: 612345678", "WhatsApp 612345678", "+44 20 7946 0958"):
            with self.subTest(text=text):
                self.assertEqual(codes(text), ["telefono"])

    def test_plain_numbers_are_not_phones(self):
        for text in ("id = 612345678", "total: 1234567890", "v1.612.345.678", "#612345678", "width: 900px"):
            with self.subTest(text=text):
                self.assertEqual(codes(text), [])

    def test_emails_that_identify_nobody_are_ignored(self):
        for text in ("12345+user@users.noreply.github.com", "git@github.com:user/repo.git",
                     "hola@example.com", "no-reply@empresa.es", "logo@2x.png", "npm install pkg@1.2.3",
                     "@types/node"):
            with self.subTest(text=text):
                self.assertEqual(codes(text), [])

    def test_dni_checks_the_letter(self):
        self.assertTrue(valid_dni("12345678Z"))
        self.assertTrue(valid_dni("X1234567L"))
        self.assertFalse(valid_dni("12345678A"))
        self.assertEqual(codes("ref 12345678A"), [])

    def test_iban_checks_the_control_digits(self):
        self.assertTrue(valid_iban(fakes.IBAN))
        self.assertFalse(valid_iban("ES00 2100 0418 4502 0005 1332"))
        self.assertEqual(codes("ES00 2100 0418 4502 0005 1332"), [])

    def test_generic_usernames_in_paths_are_ignored(self):
        for text in ("/Users/you/project", "/home/runner/work", "/Users/Shared/x", "C:\\Users\\username\\x"):
            with self.subTest(text=text):
                self.assertEqual(codes(text), [])
        self.assertEqual(codes("C:\\Users\\marta\\Desktop"), ["ruta-local"])


class Redaction(unittest.TestCase):
    def test_the_full_value_never_appears(self):
        for text in (fakes.STRIPE_LIVE, fakes.AWS, fakes.GITHUB, fakes.GENERIC, fakes.DB_URL,
                     fakes.EMAIL, fakes.PHONE, fakes.DNI, fakes.IBAN, fakes.LOCAL_PATH):
            for hit in scan_line(text):
                with self.subTest(code=hit.rule.code):
                    self.assertNotIn(hit.raw, hit.redacted)

    def test_same_value_has_same_key_and_key_hides_it(self):
        first, second = next(scan_line(fakes.AWS)), next(scan_line(f"x = {fakes.AWS}"))
        self.assertEqual(first.key, second.key)
        self.assertNotIn(fakes.AWS, first.key)


class Helpers(unittest.TestCase):
    def test_entropy(self):
        self.assertEqual(entropy(""), 0.0)
        self.assertLess(entropy("aaaaaaaaaaaa"), 1)
        self.assertGreater(entropy("Zk9Qw2Lr8Tn4Vb6Xc1Md"), 3.5)

    def test_placeholder(self):
        self.assertTrue(looks_like_placeholder("YOUR_KEY_HERE"))
        self.assertFalse(looks_like_placeholder("Zk9Qw2Lr8Tn4Vb6Xc1Md"))

    def test_public_email(self):
        self.assertTrue(is_public_email("a@users.noreply.github.com"))
        self.assertFalse(is_public_email("persona@gmail.com"))


if __name__ == "__main__":
    unittest.main()
