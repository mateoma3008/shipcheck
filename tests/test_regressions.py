"""Casos que encontraron las revisiones de seguridad y de calidad. Cada uno falló alguna vez."""
import contextlib
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from shipcheck import gitutil
from shipcheck.checks import is_ignored, run
from shipcheck.cli import main
from shipcheck.rules import BLOCK, IMPROVE, MAX_LINE, REVIEW, RULES, redact_email, scan_line
from tests import fakes
from tests.test_checks import GIT, TempDir


def codes(line, **kwargs):
    return [hit.rule.code for hit in scan_line(line, **kwargs)]


class RulesMissedBefore(unittest.TestCase):
    def test_real_keys_that_happen_to_contain_example_words(self):
        stripe = "sk_" + "live_" + "4eC39HqLy123456jT1zdp7dc"
        github = "ghp" + "_" + "aB3dE6gH9jK2yOuR5pQ8sT1vW4yZ7cF0hJ3lM6"
        self.assertEqual(codes(stripe), ["clave-stripe"])
        self.assertEqual(codes(github), ["token-github"])

    def test_telegram_token_inside_api_url(self):
        self.assertEqual(codes(f"https://api.telegram.org/bot{fakes.TELEGRAM}/sendMessage"), ["token-telegram"])

    def test_url_with_password_and_no_user(self):
        self.assertEqual(codes("redis://:" + "Zk9Qw2Lr8Tn4" + "@cache.internal.io:6379"), ["url-con-clave"])

    def test_private_key_inside_json(self):
        line = '"private_key": "' + fakes.PRIVATE_KEY.replace("RSA ", "") + '\\nMIIEvQIBADANBg"'
        self.assertEqual(codes(line), ["clave-privada"])

    def test_google_key_ending_in_hyphen_and_slack_app_token(self):
        self.assertEqual(codes("AIza" + "SyD3kL9mQ2xR7vB4nT8wZ1cF6hJ0pY5sA2-"), ["clave-google"])
        self.assertEqual(codes("xapp" + "-1-A02B3C4D5E6-7890123456789-abcdef"), ["token-slack"])

    def test_a_key_past_the_line_cap_is_not_seen_but_one_before_is(self):
        self.assertEqual(codes(fakes.AWS + " " + "a" * MAX_LINE), ["clave-aws"])
        self.assertEqual(codes("a" * MAX_LINE + " " + fakes.AWS), [])


class RulesNoisyBefore(unittest.TestCase):
    def assert_quiet(self, lines):
        for line in lines:
            with self.subTest(line=line):
                self.assertEqual(codes(line), [])

    def test_tutorial_database_urls(self):
        self.assert_quiet([
            "postgres://postgres:postgres@localhost:5432/app",
            "mysql://root:root@127.0.0.1/db",
            "amqp://guest:guest@rabbitmq:5672",
            "https://x-access-token:$GITHUB_TOKEN@github.com/o/r.git",
            "https://user:password@host.com/path",
        ])

    def test_css_and_code_that_look_like_keys(self):
        self.assert_quiet([
            ".sk-spinner-wave-bounce-animation-container-xl { color: red }",
            'if "' + fakes.PRIVATE_KEY + '" in text:',
            'tokenizer = "bert-base-uncased-v2"',
            'token: "color-brand-primary-500"',
            '"token_endpoint": "https://auth.servicio.io/oauth/token"',
            'secretName: "mi-app-secret-v2"',
            'secret_arn = "arn:aws:secretsmanager:eu-west-1:123:secret/app"',
        ])

    def test_numbers_that_are_not_phones(self):
        self.assert_quiet([
            "grid-template-columns: 600 300 300",
            '<svg viewBox="0 0 612 345 678 900">',
            "balance: +1000000",
            "delta = +12345678",
            "TELEGRAM_CHAT_ID=123456789",
            "hotel_id: 123456789",
            "intel_core = 123456789",
        ])

    def test_paths_that_are_not_home_folders(self):
        self.assert_quiet([
            '<a href="/home/about">',
            "GET /api/Users/list",
            "https://github.com/Users/foo/repo",
            "/home/pi/app/main.py",
            "/home/vagrant/src",
        ])

    def test_things_with_an_at_sign_that_are_not_emails(self):
        self.assert_quiet(["icon@2x.avif", "doc@v2.pdf", "font@1x.woff2", "y = W@x.reshape(n, 1)"])

    def test_short_emails_are_fully_hidden(self):
        self.assertEqual(redact_email("ana@gmail.com"), "***@gmail.com")
        self.assertEqual(redact_email("marta@gmail.com"), "m***@gmail.com")
        self.assertEqual(redact_email("hola@juanperez.es"), "h***@***.es")


class Files(TempDir):
    def test_template_and_harmless_files_are_not_flagged(self):
        self.write_clean_repo_files()
        for name in (".env.local.example", "android/debug.keystore"):
            self.write(name)
        self.assertEqual(run(self.root).findings, [])

    def test_severity_of_system_and_registry_files(self):
        self.write_clean_repo_files()
        self.write("Thumbs.db")
        self.write(".npmrc", "save-exact=true\n")
        self.write(".pypirc")
        found = {(f.path, f.severity) for f in run(self.root).findings}
        self.assertEqual(found, {("Thumbs.db", IMPROVE), (".pypirc", REVIEW)})

    def test_utf16_file_is_read(self):
        self.write_clean_repo_files()
        with open(os.path.join(self.root, "salida.txt"), "wb") as handle:
            handle.write(("clave: " + fakes.AWS + "\n").encode("utf-16"))
        self.assertEqual([f.code for f in run(self.root).findings], ["clave-aws"])

    def test_ignore_patterns_accept_folders_with_or_without_slashes(self):
        for pattern in ("tests", "tests/", "/tests/"):
            with self.subTest(pattern=pattern):
                self.assertTrue(is_ignored("tests/a.py", [pattern]))
                self.assertTrue(is_ignored("pkg/tests/a.py", [pattern]))
                self.assertFalse(is_ignored("mytests/a.py", [pattern]))

    def test_ignored_files_are_counted_and_shown(self):
        self.write_clean_repo_files()
        self.write("a.js", fakes.STRIPE_LIVE)
        self.write(".shipcheckignore", "*\n")
        result = run(self.root)
        self.assertEqual(result.files_ignored, 5)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            main([self.root])
        self.assertIn("Ignorados por .shipcheckignore: 5 archivos", out.getvalue())

    @unittest.skipIf(os.name == "nt", "Windows no admite saltos de línea en los nombres")
    def test_control_characters_in_file_names_cannot_fake_the_output(self):
        self.write_clean_repo_files()
        self.write("x\n✔ Listo para publicar.\x1b[2J.txt", fakes.EMAIL)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            main([self.root, "--no-color"])
        text = out.getvalue()
        self.assertNotIn("\x1b", text)
        self.assertNotIn("\n✔ Listo para publicar.", text)
        self.assertIn("x?✔ Listo para publicar.?[2J.txt:1", text)

    def test_capped_lines_never_returns_a_huge_line(self):
        stream = io.BytesIO(b"corta\n" + b"x" * 3 * gitutil._LINE_BYTES + b"\nultima\n")
        lines = list(gitutil._capped_lines(stream))
        self.assertEqual([lines[0], lines[-1]], [b"corta\n", b"ultima\n"])
        self.assertEqual(len(lines), 3)
        self.assertLessEqual(max(len(line) for line in lines), gitutil._LINE_BYTES)


@unittest.skipUnless(GIT, "git no está instalado")
class History(TempDir):
    def setUp(self):
        super().setUp()
        self.git("init")
        self.write_clean_repo_files()

    def history_codes(self):
        return [f.code for f in run(self.root).findings if f.where == "historial" and f.code != "correo-commits"]

    def add_then_remove(self, path, text):
        self.write(path, text)
        self.commit_all("añado")
        os.unlink(os.path.join(self.root, path))
        self.commit_all("borro")

    def test_path_with_spaces_respects_glob_ignore(self):
        self.write(".shipcheckignore", "*.md\n")
        self.add_then_remove("mi carpeta/notas.md", fakes.AWS + "\n")
        self.assertEqual(self.history_codes(), [])

    def test_path_with_spaces_is_found_and_reported_without_tab(self):
        self.add_then_remove("mi carpeta/notas.txt", fakes.AWS + "\n")
        found = [f for f in run(self.root).findings if f.code == "clave-aws"]
        self.assertEqual([f.path for f in found], ["mi carpeta/notas.txt"])

    def test_content_that_looks_like_a_diff_header_does_not_hide_what_follows(self):
        self.add_then_remove("a.c", "++ i;\n++ /dev/null\nconst k = '" + fakes.AWS + "';\n")
        self.assertEqual(self.history_codes(), ["clave-aws"])

    @unittest.skipIf(os.name == "nt", "Windows no admite comillas en los nombres")
    def test_file_with_quote_in_its_name(self):
        self.add_then_remove('ra"ro.js', fakes.AWS + "\n")
        self.assertEqual(self.history_codes(), ["clave-aws"])

    def test_noprefix_config_does_not_hide_history(self):
        self.git("config", "diff.noprefix", "true")
        self.add_then_remove("a.js", fakes.AWS + "\n")
        self.assertEqual(self.history_codes(), ["clave-aws"])

    def test_secret_added_while_resolving_a_merge(self):
        self.write("f.txt", "base\n")
        self.commit_all("base")
        self.git("checkout", "-b", "rama")
        self.write("f.txt", "rama\n")
        self.commit_all("rama")
        self.git("checkout", "main")
        self.write("f.txt", "main\n")
        self.commit_all("main")
        subprocess.run(["git", "merge", "rama"], cwd=self.root, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.write("f.txt", "resuelto " + fakes.AWS + "\n")
        self.commit_all("merge")
        self.write("f.txt", "limpio\n")
        self.commit_all("quito")
        self.assertEqual(self.history_codes(), ["clave-aws"])

    def test_file_renamed_to_env_and_deleted(self):
        self.write(".gitignore", "")
        self.write("config.txt", "DEBUG=1\nMODE=dev\nNAME=app\n")
        self.commit_all("config")
        self.git("mv", "config.txt", ".env")
        self.commit_all("renombro")
        os.unlink(os.path.join(self.root, ".env"))
        self.commit_all("borro")
        self.assertEqual(self.history_codes(), ["archivo-env"])

    def test_subfolder_of_a_repo_does_not_read_the_rest_of_the_repo(self):
        self.write("otro/secreto.js", fakes.AWS + "\n")
        self.write("app/README.md", "# App\n" + "texto " * 100)
        self.write("app/LICENSE", "MIT\n")
        self.write("app/.gitignore", "\n")
        self.commit_all()
        result = run(os.path.join(self.root, "app"))
        self.assertFalse(result.is_git)
        self.assertEqual(result.findings, [])

    def test_git_file_pointing_elsewhere_is_not_followed(self):
        self.write("secreto.js", fakes.AWS + "\n")
        self.commit_all()
        other = os.path.join(self.root, "otra")
        os.makedirs(other)
        with open(os.path.join(other, ".git"), "w") as handle:
            handle.write(f"gitdir: {self.root}/.git\n")
        result = run(other)
        self.assertFalse(result.is_git)
        self.assertEqual([f.code for f in result.findings if f.severity == BLOCK], [])

    def test_repo_config_cannot_run_programs(self):
        marker = os.path.join(self.root, "..", os.path.basename(self.root) + ".ejecutado")
        marker = os.path.abspath(marker)
        self.addCleanup(lambda: os.path.exists(marker) and os.unlink(marker))
        script = os.path.join(self.root, ".git", "evil.sh")
        with open(script, "w") as handle:
            handle.write(f"#!/bin/sh\ntouch '{marker}'\nexit 0\n")
        os.chmod(script, os.stat(script).st_mode | stat.S_IEXEC)
        self.write("a.txt", "uno\n")
        self.write(".gitattributes", "*.txt diff=evil\n")
        self.commit_all("uno")
        self.write("a.txt", "dos\n")
        self.commit_all("dos")
        for key in ("core.fsmonitor", "diff.external", "diff.evil.textconv", "diff.evil.command", "gpg.program"):
            self.git("config", key, script)
        self.git("config", "log.showSignature", "true")
        run(self.root)
        self.assertFalse(os.path.exists(marker), "shipcheck ha ejecutado un programa de la configuración del repo")

    def test_history_failure_is_reported_not_silenced(self):
        self.write("a.txt", "uno\n")
        self.commit_all()
        original = gitutil._LOG
        gitutil._LOG = ("log", "--opcion-que-no-existe")
        self.addCleanup(setattr, gitutil, "_LOG", original)
        result = run(self.root)
        self.assertTrue(result.incomplete)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(main([self.root]), 2)
        self.assertNotIn("✔", out.getvalue())
        self.assertIn("git ha fallado al leer el historial", out.getvalue())

    def test_no_history_flag(self):
        self.add_then_remove("a.js", fakes.AWS + "\n")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(main([self.root]), 1)
            self.assertEqual(main([self.root, "--no-history"]), 0)



class ServiceKeys(unittest.TestCase):
    def test_every_service_is_found_quoted_or_not_and_named(self):
        for name, key in fakes.SERVICES.items():
            for line in (f"export X={key}", f'const x = "{key}"', f"curl -H 'k: {key}'"):
                with self.subTest(name=name, line=line[:9]):
                    hits = list(scan_line(line))
                    self.assertEqual([(h.rule.title, h.rule.severity) for h in hits], [(f"Clave de {name}", BLOCK)])
                    self.assertNotIn(key[:12], hits[0].redacted)

    def test_hugging_face_token_without_numbers(self):
        self.assertEqual(codes("h" + "f_" + "aBcDeFgHiJkLmNoPqRsTuVwXyZaCeGiKmO"), ["clave-servicio"])

    def test_supabase_tokens_by_role(self):
        self.assertEqual(codes(f'KEY="{fakes.supabase_jwt("service_role")}"'), ["clave-supabase"])
        self.assertEqual(codes(f'SUPABASE_ANON_KEY="{fakes.supabase_jwt("anon")}"'), [])
        self.assertEqual(codes(fakes.supabase_jwt("service_role", "supabase-demo")), [])

    def test_unquoted_values(self):
        value = fakes.RANDOM[:24]
        for line in (f"DB_PASSWORD={value}", f"  password: {value}", f"export MY_API_KEY={value} # la mía",
                     f"ENV APP_SECRET {value}", f'"api_key = \\"{value}\\"\\n",', f'contraseña = "{value}"'):
            with self.subTest(line=line):
                self.assertEqual(codes(line), ["clave-generica"])

    def test_tokens_in_requests_registries_wallets_and_webhooks(self):
        value = fakes.RANDOM[:40]
        self.assertEqual(codes(f'"Authorization": "Bearer {value}"'), ["token-peticion"])
        self.assertEqual(codes(f"https://api.servicio.io/v1?api_key={value}"), ["token-peticion"])
        self.assertEqual(codes(f"//registry.empresa.io/:_authToken={value}"), ["token-registro"])
        self.assertEqual(codes(f"PRIVATE_KEY=0x{fakes.HEX}"), ["clave-cartera"])
        self.assertEqual(codes("https://discord.com/api/" + f"webhooks/{'12345678901234567'}/{(value * 2)[:68]}"),
                         ["webhook-chat"])

    def test_password_with_an_at_sign_is_found_and_not_shown(self):
        password = "a@Mi." + "SuperClave9"
        hits = list(scan_line(f"mysql://admin:{password}@db.interna"))
        self.assertEqual([h.rule.code for h in hits], ["url-con-clave"])
        self.assertNotIn("SuperClave", hits[0].redacted)

    def test_passwords_that_start_like_an_example(self):
        for password in ("%24ecreta" + "A9zz", "1234&" + "Secreta9"):
            self.assertEqual(codes(f"mysql://root:{password}@db.interna"), ["url-con-clave"])

    def test_after_an_underscore(self):
        for key in (fakes.STRIPE_LIVE, fakes.AWS, fakes.GITHUB, fakes.ANTHROPIC, *fakes.SERVICES.values()):
            if not key.startswith("M"):  # Discord no tiene prefijo propio
                with self.subTest(key=key[:6]):
                    self.assertEqual(len(codes(f"copia_{key}")), 1)
        self.assertEqual(codes("_juan.perez" + "@" + "gmail.com"), ["correo"])

    def test_documentation_examples_are_quiet(self):
        for line in (
            "postgresql://postgres:[YOUR-PASSWORD]@db.abcdefgh.supabase.co:5432/postgres",
            "postgres://usuario:tu_contraseña@localhost/db", "mysql://root:changeme@db/app",
            'f"postgresql://{user}:{password}@localhost/db"', "redis://default:****@host:6379",
            "ANTHROPIC_API_KEY=" + "sk-ant-" + "your-api-key-goes-here", "SLACK=" + "xoxb-" + "tu-token-aqui",
            "http://localhost:3000", 'key = "env(S3_ACCESS_KEY_ID_2024)"',
            "Authorization: Bearer ${TOKEN}", "Authorization: Bearer <tu-token-de-acceso-aqui>",
            "//registry.npmjs.org/:_authToken=${NPM_TOKEN}", "+1 212-555-0123", "hola@tudominio.com",
            "ana@empresa.test", "/home/deno/app", "SECRET_KEY=django-insecure-change-me",
            "_auth = require('./auth-helper2')", "String _password = widget.password;",
            "const _password = usePasswordField2()", "_password = password_controller",
            "secret = Rails.application.credentials.oauth2", "NOMBRE_TOKEN claude-3-5-sonnet-20241022",
        ):
            with self.subTest(line=line):
                self.assertEqual(codes(line), [])

    def test_every_secret_rule_has_a_quick_filter(self):
        # Sin «needs», cada despliegue con JavaScript minificado suma segundos al mirar el historial.
        self.assertEqual([rule.title for rule in RULES if rule.kind == "secret" and not rule.needs], [])
        self.assertEqual([text for rule in RULES for text in rule.needs if text != text.lower()], [])

    def test_no_rule_takes_too_long_on_hostile_lines(self):
        for piece in ("SECRET", "a.", "eyJa.", "a@a.", "://a:", "token ", "6 ", "password=", "private_key ", "-", "&key="):
            line = (piece * MAX_LINE)[:MAX_LINE]
            start = time.perf_counter()
            list(scan_line(line))
            with self.subTest(piece=piece):
                self.assertLess(time.perf_counter() - start, 1)


class NeverShown(TempDir):
    def test_a_password_shows_one_letter_and_not_its_length(self):
        password = "Zk9Qw2Lr8Tn4"
        for line in (
            f"DB_PASS={password}", f'password = "{password}"', f"postgres://ana:{password}@db.tienda.io/a", f"curl -u ana:{password} x.io",
            f"Server=localhost;Uid=sa;Pwd={password}", f"aws_secret_access_key = {fakes.AWS_SECRET}",
        ):
            with self.subTest(line=line[:20]):
                self.assertEqual([hit.redacted for hit in scan_line(line)], ["Z… (tapada)"])
        self.assertEqual([hit.redacted for hit in scan_line(fakes.STRIPE_LIVE)], ["sk_liv… (32 caracteres)"])

    def output(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main([self.root, *args])
        return code, out.getvalue()

    def test_secret_or_email_in_a_path_is_reported_and_hidden(self):
        self.write_clean_repo_files()
        email = "juan.perez" + "@" + "gmail.com"
        self.write(f"{email}/.env")
        self.write(f"copia {fakes.STRIPE_LIVE}.txt")
        for args in ((), ("--json",)):
            code, text = self.output(*args)
            self.assertEqual(code, 1)
            self.assertNotIn(email, text)
            self.assertNotIn(fakes.STRIPE_LIVE, text)
        self.assertIn("en el nombre de un archivo", self.output()[1])

    def test_json_is_ascii_and_does_not_show_where_the_folder_is(self):
        self.write("ñ.js", fakes.STRIPE_LIVE)
        text = self.output("--json")[1]
        self.assertTrue(text.isascii())
        self.assertEqual(json.loads(text)["path"], os.path.basename(self.root))

    @unittest.skipIf(os.name == "nt", "Windows no admite «:» en los nombres")
    def test_names_cannot_give_orders_to_github_actions(self):
        self.write("::error title=x::hola/.env")
        self.assertNotIn("::", self.output()[1])


class WholeFile(TempDir):
    def test_key_at_the_end_of_a_minified_file(self):
        self.write_clean_repo_files()
        for offset in (MAX_LINE - 10, MAX_LINE * 3):
            self.write("app.js", "a " * (offset // 2) + fakes.STRIPE_LIVE + " b" * MAX_LINE)
            self.assertEqual([f.code for f in run(self.root).findings], ["clave-stripe"])
        token = fakes.supabase_jwt("service_role").split(".")
        long_token = ".".join((token[0], token[1], token[2] * 40))
        self.write("app.js", "a " * 1950 + long_token + " b" * MAX_LINE)
        self.assertEqual([f.code for f in run(self.root).findings], ["clave-supabase"])

    def test_sensitive_names_in_any_case(self):
        names = ("serviceAccountKey.json", ".dev.vars", "prod.tfvars", ".codex/auth.json", "AuthKey_X.p8")
        for name in names:
            self.write(name)
        found = {f.path for f in run(self.root).findings if f.severity == BLOCK}
        self.assertEqual(found, set(names))

    def test_ignore_file_with_bom(self):
        self.write("tests/a.js", fakes.STRIPE_LIVE)
        self.write(".shipcheckignore", "\ufefftests/\n")
        self.assertEqual([f for f in run(self.root).findings if f.severity == BLOCK], [])

    def test_modules_in_the_current_folder_are_not_executed(self):
        repo = os.path.dirname(os.path.dirname(os.path.abspath(gitutil.__file__)))
        script = os.path.join(repo, "skills", "revisar-repo-antes-de-publicar", "scripts", "run.py")
        self.write_clean_repo_files()
        for name in ("argparse.py", "json.py"):
            self.write(name, "print('EJECUTADO')\n")
        env = {**os.environ, "PYTHONPATH": repo, "PYTHONIOENCODING": "utf-8"}
        commands = [["-m", "shipcheck"], [script]]
        for command in commands:
            if command[0] == script:
                self.write("shipcheck/__init__.py", "print('EJECUTADO')\n")
            done = subprocess.run([sys.executable, *command, "."], cwd=self.root, env=env, stdout=subprocess.PIPE)
            self.assertNotIn("EJECUTADO", done.stdout.decode())
            self.assertIn("shipcheck ·", done.stdout.decode())

    def test_closed_pipe_is_not_an_error(self):
        self.write_clean_repo_files()
        self.write("a.js", fakes.STRIPE_LIVE)
        read_end, write_end = os.pipe()
        os.close(read_end)
        repo = os.path.dirname(os.path.dirname(os.path.abspath(gitutil.__file__)))
        done = subprocess.run([sys.executable, "-m", "shipcheck", self.root], cwd=repo, stdout=write_end,
                              stderr=subprocess.PIPE, env={**os.environ, "PYTHONIOENCODING": "utf-8"})
        os.close(write_end)
        self.assertEqual((done.returncode, done.stderr), (1, b""))


class FormatsMissedBefore(unittest.TestCase):
    """Formatos corrientes con los que salía «Listo para publicar»."""

    def assert_found(self, code, lines):
        for line in lines:
            with self.subTest(line=line[:40]):
                self.assertEqual(codes(line, kinds=("secret",)), [code])

    def test_aws_secret_key_as_the_aws_files_write_it(self):
        value = fakes.AWS_SECRET
        self.assert_found("clave-aws", (
            f"aws_secret_access_key = {value}", f"  aws_secret_access_key: {value}",
            f"AWS_SECRET_ACCESS_KEY={value}", f"secretAccessKey: '{value}',", f'"SecretAccessKey": "{value}"',
        ))
        self.assertEqual(codes("aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCY" + "EXAMPLEKEY"), [])

    def test_private_key_written_in_one_line(self):
        header, body = fakes.PRIVATE_KEY, "MIIEvQIBADANBgkqhkiG9w0BAQEF"
        self.assert_found("clave-privada", (
            f"KEY={header}{body}", f"KEY={header} {body}", f'["{header}", "{body}"]',
            f'"SA": "{{\\"private_key\\": \\"{header}\\\\n{body}',  # un JSON guardado dentro de otro
        ))
        self.assertEqual(codes(f'pem = "{header}" + base64EncodedPrivateKey'), [])

    def test_connection_strings(self):
        password = "Zk9Qw2Lr8Tn4"
        self.assert_found("cadena-conexion", (
            f'"Default": "Server=db.interna;Database=app;User Id=sa;Password={password};"',
            f"Data Source=db.interna;Uid=sa;Pwd={password}",
            f"DefaultEndpointsProtocol=https;AccountName=x;AccountKey={fakes.RANDOM}==;EndpointSuffix=y",
            f"jdbc:postgresql://db.interna/app?user=admin&password={password}",
            f"host=db.interna user=admin password={password} dbname=app",
        ))
        for line in (
            "Server=localhost;Database=app;User Id=sa;Password=<YourStrong@Passw0rd>;",
            "Server=localhost;Database=app;User Id=sa;Password=yourStrong(!)Password;",
            "Server=localhost;User Id=postgres;Password=postgres;", "Server=x;Uid=sa;Pwd=${DB_PASSWORD};",
            "Server=x;Uid=sa;Pwd={password};", "connect(host=host, user=user, password=password)",
            "«User Id=postgres;Password=postgres»", "`Uid=postgres;Pwd=postgres`", "user=user password=password", "https://app.io/login?user=ana&password=" + "*****",
        ):
            with self.subTest(line=line):
                self.assertEqual(codes(line), [])

    def test_database_url_with_a_human_password_or_an_unusual_host(self):
        self.assert_found("url-con-clave", (
            "postgres://admin:" + "MiPassw0rd2024" + "@db.interna/app", "postgres://admin:" + "*7mQ2vLp9R" + "@db.interna/app",
            "postgres://admin:" + "Zk9Qw2Lr8Tn4" + "@${DB_HOST}:5432/app",
            "postgres://admin:" + "Zk9Qw2Lr8Tn4" + "@[2001:db8::1]:5432/app",
            "mongodb+srv://ana:" + "Password2024!" + "@cluster0.ab1cd.mongodb.net", "postgres://ana:" + "mipassword1" + "@db.io/x",
        ))

    def test_slack_session_and_refresh_tokens(self):
        for kind in "ecd":
            self.assert_found("token-slack", ("xox" + f"{kind}-1-{fakes.RANDOM[:40]}",))

    def test_generic_passwords_in_php_go_and_spanish(self):
        value = "Zk9Qw2Lr8Tn4"
        self.assert_found("clave-generica", (
            f"define('DB_PASSWORD', '{value}');", f"'password' => '{value}',", f'password := "{value}"',
            f"const password = `{value}`;", f'contrasena = "{value}"', f'contrasen\u0303a = "{value}"',
            f'contrase\ufffda = "{value}"',  # Windows-1252 leído como UTF-8
            f'const apiKey: string = "{value}";', f'password: str = "{value}"',
            f"DB_PASSWORD={value}", f"  adminPassword: {value}", f"CONTRASEÑA={value}",
        ))

    def test_a_secret_name_next_to_a_random_value(self):
        key, password = fakes.RANDOM[:32], "Zk9Qw2Lr8Tn4"
        self.assert_found("clave-generica", (
            f'os.environ["MI_API_KEY"] = "{key}"', f"$config['password'] = '{password}';",
            f'auth: {{ user: "tienda", pass: "{password}" }}', f"DB_PASS={password}", f"DB_PWD={password}",
            f"CLAVE={key}", f'      - "API_TOKEN={key}"', f"POSTGRES_PASSWORD: ${{POSTGRES_PASSWORD:-{password}}}",
            f'const apiKey = process.env.API_KEY || "{key}";', f'token = os.getenv("API_TOKEN", "{key}")',
            f"ENV NODE_ENV=production API_KEY={key}", f"docker run -e API_KEY={key} -p 80:80 app",
            f"$ export API_KEY={key}", f"API_KEY={key} npm start", f"setx API_KEY {key}", f"deploy --token {key}",
            f'curl -H "X-Api-Key: {key}" https://api.tienda.io', f'#define API_KEY "{key}"',
            f'char password[] = "{password}";', f'const API_KEY: &str = "{key}";', f'<add key="ApiKey" value="{key}" />',
            f"| API_KEY | {key} |", f"**API_KEY:** {key}", f"La contraseña es {password}",
            f"API_KEY={key};", f"API_KEY={key},", f"MYSQL_PASSWD={password}", f"ACCESS_KEY={key}", f"private_key: {key}",
            f"STRIPE_KEY={key}", f"accessKey: {key}", f'privateKey: "{key}"', 'password = "hT7mKq2hWx9K"',  # 12 caracteres aleatorios con dos repetidos
        ))
        self.assert_found("token-peticion", (f"curl -u admin:{password} https://api.tienda.io",))
        for line in ("curl -u $USER:$PASS https://x.io", "curl -u admin:admin https://x.io", "curl -u user:password x.io"):
            self.assertEqual(codes(line), [])

    def test_aws_secret_in_php_and_openssh_key_in_one_line(self):
        self.assert_found("clave-aws", (f"'secret_access_key' => '{fakes.AWS_SECRET}',", f"aws_secret = {fakes.AWS_SECRET}"))
        header = fakes.PRIVATE_KEY.replace("RSA", "OPENSSH")
        self.assert_found("clave-privada", (f'KEY="{header} b3BlbnNzaC1rZXktdjEAAAAA"',))

    def test_connection_strings_in_unusual_shapes(self):
        password = "Zk9Qw2Lr8Tn4"
        self.assert_found("cadena-conexion", (
            f"Endpoint=sb://x.servicebus.windows.net/;SharedAccessKeyName=Root;SharedAccessKey={fakes.RANDOM[:43]}=",
            f'"Server=db.interna,1433;Database=app;Password={password}"',
            f"Server = db.interna; User Id = sa; Password = {password};", f"User = sa; Password = {password};",
            f"Password={password};Server=db.interna;User Id=sa;", f"Pwd={password};Uid=sa;Server=db.interna",
            "Server=db.interna;User Id=sa;Password=" + "Zk9(Qw2)Lr8Tn4;",
            "Server=tienda2024.database.windows.net;User Id=admin;Password=" + "tienda2024;",
        ))
        for line in (
            "const server=net(1);var pwd=process.cwd()", "let password=leer(1); const server=crear()",
            "user = a; password = generar(1);", "String user = u; String password = this.pass;",
            "WHERE user = :user AND password = :password", "Server=db.example.com;User Id=sa;Password=" + password,
        ):
            with self.subTest(line=line):
                self.assertNotIn("cadena-conexion", codes(line))

    def test_localhost_is_a_warning_and_never_blocks(self):
        self.assert_found("clave-local", (
            'curl "http://localhost:3000/login?user=test&password=' + 'test123"', "Server=localhost;Uid=root;Pwd=" + "1234;",
            "mysql://root:" + "Zk9Qw2Lr8Tn4" + "@127.0.0.1/app",
        ))
        hit, = scan_line("Server=localhost;Uid=root;Pwd=" + "1234;")
        self.assertEqual(hit.rule.severity, REVIEW)

    def test_another_localhost_or_example_on_the_line_does_not_excuse_a_real_server(self):
        url, chain = "postgres://ana:" + "Zk9Qw2Lr8Tn4@db.tienda.io/app", "Server=db.tienda.io;User Id=sa;Password=" + "Zk9Qw2Lr8Tn4;"
        self.assert_found("url-con-clave", (
            f'"dev": "API=http://localhost:3000 DATABASE_URL={url} next dev"', f"DATABASE_URL={url} # antes: @localhost/app",
            f"dev ? 'postgres://a:a@localhost/x' : '{url}'", url.replace("db.", "localhost."),
        ))
        self.assert_found("cadena-conexion", (
            f'{{"docs":"https://example.com","db":"{chain}"}}', f"{chain} # ver https://docs.example.com/x",
            f"API=http://localhost:3000 {chain}", "user=ana password=" + "Zk9Qw2Lr8Tn4 API=http://localhost:3000",
        ))
        self.assert_found("clave-local", (
            chain.replace("db.tienda.io", "localhost"), "jdbc:mysql://localhost:3306/app?user=ana&password=" + "Zk9Qw2Lr8Tn4",
            "Password=" + "Zk9Qw2Lr8Tn4;Server=localhost;Uid=sa", "postgres://ana:" + "Zk9Qw2Lr8Tn4@[::1]:5432/app",
        ))

    def test_unquoted_value_reaches_the_end_of_the_line(self):
        for value in ("Zk9,Qw2;Lr8Tn4Vb6", "Zk9|Qw2)Lr8]Tn4}Vb6", "Zk9#Qw2{Lr8Tn4Vb6"):
            for line in (f"DB_PASSWORD={value}", f"export DB_PASSWORD={value};", f"  password: {value},  # nota"):
                with self.subTest(line=line):
                    self.assertEqual([hit.raw for hit in scan_line(line)], [value])

    def test_discord_webhook_addresses(self):
        for start in ("canary.discord.com/api", "ptb.discord.com/api", "discord.com/api/v10"):
            self.assert_found("webhook-chat", (f"https://{start}/webhooks/123456789012345678/{fakes.RANDOM}",))

    def test_basic_authorization_header(self):
        self.assert_found("token-peticion", (f"Authorization: Basic {fakes.RANDOM[:30]}==",))
        self.assertEqual(codes("a basic understanding-of-the-subject"), [])


class NoisyInNormalRepos(unittest.TestCase):
    """Falsos avisos que salieron al revisar código público de verdad."""

    def test_quiet(self):
        for line in (
            "new URL('https://abc:xyz@example.com');", "https://user:p%40ss@example.org/x",
            'url.sub("https://x-access-token:#{api.credentials}@github.com/")',
            'const TOKEN_STRINGS = "[A-Za-z0-9._~+/-]+=*";', "  apiKey: arguments_[0],", "x.NMTOKEN = ed5.NMTOKEN_RE;",
            "exports.TokensV4PagePaginationArray = TokensV4PagePaginationArray;", "tokenizer: BertTokenizerFast2",
            "SSH_PRIVATE_KEY_PATH=~/.ssh/id_ed25519", 'contrasena = "Contraseña_incorrecta_2"',
            'ENV PATH="/home/linuxbrew/.linuxbrew/bin:${PATH}"', "'password' => 'required|string|min:8|confirmed',",
            "STRIPE_KEY=pk_" + "test_51" + fakes.RANDOM[:32], "CLERK_KEY=pk_" + "live_" + fakes.RANDOM[:32],
            "SUPABASE_KEY=sb_" + "publishable_" + fakes.RANDOM[:31], "POSTHOG_KEY=phc_" + fakes.RANDOM[:40],
            "RECAPTCHA_SITE_KEY=6Le" + fakes.RANDOM[:37], "'api_token' => 'exists:users,api_token2',",
            "axios.CancelToken = CancelToken$1;", "masking_key = 4.times.map{",
            "last_token = tokens[idx1]", "Token::UnicodeProperty::Age_V1_9_3 = T", "const userPassword = getPasswordR3R4(opt)",
            "TokensV4 = service_tokens_1.ServiceTokensV4PagePaginationArray;", '"tokens": "sha512-2kx1Q0Bz3uXy9AbCdEfGhIjK"',
            "postgresql://user:mypassword@localhost/db", "postgres://user:password123@localhost/db", "postgres://user:db_password@db.interna/app", "password: '#{tk2.inspect}'",
            "paths: ['user.password', 'data[0].secret2']", "META_KEY]: ClientCapabilities2026Schema,", "password: bcrypt.hashSync1", "if(t[o-1].token===r.token-1&&t[r.e]);",
        ):
            with self.subTest(line=line):
                self.assertEqual(codes(line), [])


class NotReadBefore(TempDir):
    """Archivos que se saltaban sin que el resultado lo dijera."""

    def setUp(self):
        super().setUp()
        self.write_clean_repo_files()

    def write_bytes(self, path, data):
        with open(os.path.join(self.root, path), "wb") as handle:
            handle.write(data)

    def test_utf16_without_bom_and_a_text_with_a_stray_null(self):
        text = f"año\nclave: {fakes.AWS}\n"
        for data in (text.encode("utf-16-le"), text.encode("utf-16-be"), b"inicio\0\n" + text.encode()):
            self.write_bytes("a.txt", data)
            self.assertEqual([f.code for f in run(self.root).findings], ["clave-aws"])

    def test_text_file_of_two_megabytes(self):
        self.write("datos.csv", "a,b\n" * 500_000 + fakes.AWS)
        self.assertEqual([f.code for f in run(self.root).findings], ["clave-aws"])

    def test_text_too_big_to_read_is_named_and_a_big_binary_is_not(self):
        self.write("datos.csv", "a,b\n" * 1000)
        self.write_bytes("foto.png", b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR" * 100)
        with mock.patch("shipcheck.checks.MAX_FILE_BYTES", 1000):
            findings = [(f.code, f.path) for f in run(self.root).findings]
        self.assertEqual(findings, [("archivo-sin-mirar", "datos.csv")])

    def test_copies_of_env_files(self):
        for name, expected in (
            (".env copy", BLOCK), (".env-prod", BLOCK), (".env~", BLOCK), (".env_old", BLOCK), ("env.txt", REVIEW),
            (".env-example", None), (".env.local.example", None), (".environment", None),
        ):
            with self.subTest(name=name):
                self.write(name, "DEBUG=1\n")
                self.assertEqual([f.severity for f in run(self.root).findings], [expected] if expected else [])
                os.unlink(os.path.join(self.root, name))

    @unittest.skipIf(os.name == "nt" or not hasattr(os, "geteuid") or os.geteuid() == 0, "necesita permisos de Unix")
    def test_unreadable_file_or_folder_is_not_ready(self):
        self.write("a.js", fakes.AWS)
        self.write("privado/b.js", fakes.AWS)
        for path in ("a.js", "privado"):
            full = os.path.join(self.root, path)
            os.chmod(full, 0)
            self.addCleanup(os.chmod, full, 0o700)
        reason, = run(self.root).incomplete
        self.assertIn("a.js", reason)
        self.assertIn("privado", reason)


@unittest.skipUnless(GIT, "git no está instalado")
class HiddenHistory(TempDir):
    """Formas de esconder una clave borrada. En todas salía «Listo para publicar»."""

    def setUp(self):
        super().setUp()
        self.git("init")
        self.write_clean_repo_files()

    def leak(self, path="a.js", text=None, encoding="utf-8"):
        with open(os.path.join(self.root, path), "wb") as handle:
            handle.write((text or fakes.AWS + "\n").encode(encoding))
        self.commit_all("añado")
        os.unlink(os.path.join(self.root, path))
        self.commit_all("borro")

    def found(self):
        return [f.code for f in run(self.root).findings if f.severity == BLOCK]

    def test_gitattributes_and_config(self):
        self.write(".gitattributes", "*.js binary\n")
        self.git("config", "log.showRoot", "false")
        self.git("config", "core.bigFileThreshold", "1")
        self.leak()
        self.assertEqual(self.found(), ["clave-aws"])

    def test_replaced_commit(self):
        self.leak()
        self.git("replace", "--graft", "HEAD")
        self.assertEqual(self.found(), ["clave-aws"])

    def test_utf16_file(self):
        self.leak(encoding="utf-16")
        self.assertEqual(self.found(), ["clave-aws"])

    def test_other_branch_but_not_the_stash(self):
        self.commit_all("base")
        self.git("checkout", "-b", "otra")
        self.write("a.js", fakes.AWS)
        self.commit_all("clave")
        self.git("checkout", "main")
        self.assertEqual(self.found(), ["clave-aws"])
        self.git("branch", "-D", "otra")
        self.write("README.md", fakes.GITHUB)
        self.git("stash")
        self.assertEqual(self.found(), [])

    def test_commit_message(self):
        self.commit_all("uso la clave\n\n" + fakes.GITHUB)
        found = [f for f in run(self.root).findings if f.severity == BLOCK]
        self.assertEqual([(f.code, f.path) for f in found], [("token-github", None)])

    def test_tag_message_and_odd_encoding(self):
        self.git("config", "i18n.logOutputEncoding", "UTF-7")
        self.commit_all("clave " + fakes.AWS)
        self.git("tag", "-a", "v1", "-m", "clave " + fakes.GITHUB)
        self.assertEqual(self.found(), ["clave-aws", "token-github"])

    @unittest.skipIf(os.name == "nt", "usa un script de shell")
    def test_git_inside_the_repo_is_not_executed(self):
        self.commit_all()
        folder = os.path.join(self.root, "node_modules", ".bin")
        os.makedirs(folder)
        with open(os.path.join(folder, "git"), "w") as handle:
            handle.write(f"#!/bin/sh\ntouch '{self.root}/ejecutado'\n")
        os.chmod(os.path.join(folder, "git"), 0o755)
        with mock.patch.dict(os.environ, {"PATH": folder + os.pathsep + os.environ["PATH"]}):
            self.assertEqual(run(self.root).commits, 1)
        self.assertFalse(os.path.exists(os.path.join(self.root, "ejecutado")))

    def test_env_added_in_a_merge(self):
        self.commit_all("base")
        self.git("checkout", "-b", "rama")
        self.write("b.txt")
        self.commit_all("rama")
        self.git("checkout", "main")
        self.write("c.txt")
        self.commit_all("main")
        self.git("merge", "--no-commit", "rama")
        self.write(".env", "DEBUG=1\n")
        self.git("add", "-f", ".env")
        self.git("commit", "-m", "merge")
        self.git("rm", "--cached", ".env")
        self.git("commit", "-m", "fuera")
        self.assertEqual(self.found(), ["archivo-env"])

    @unittest.skipIf(os.name == "nt", "Windows no admite comillas en los nombres")
    def test_env_in_a_folder_with_a_quote(self):
        self.write('a"b/.env')
        self.git("add", "-f", ".")
        self.git("commit", "-m", "uno")
        self.git("rm", "-r", 'a"b')
        self.git("commit", "-m", "dos")
        found = [f.path for f in run(self.root).findings if f.severity == BLOCK]
        self.assertEqual(found, ['a"b/.env'])

    def test_deleted_database_is_a_warning(self):
        self.leak("clientes.sqlite", "datos\n")
        found = [(f.code, f.severity, f.path) for f in run(self.root).findings if f.code != "correo-commits"]
        self.assertEqual(found, [("archivo-bd", REVIEW, "clientes.sqlite")])

    def test_deleted_key_at_the_end_of_a_minified_file(self):
        self.leak("app.min.js", "a " * MAX_LINE * 5 + fakes.AWS)
        self.assertEqual(self.found(), ["clave-aws"])

    def test_name_of_a_branch(self):
        self.commit_all("uno")
        self.git("branch", "prueba-" + fakes.GITHUB)
        found = [f for f in run(self.root).findings if f.severity == BLOCK]
        self.assertEqual([f.code for f in found], ["token-github"])
        self.assertIn("rama", found[0].title)

    def test_huge_line_is_named(self):
        self.leak("datos.txt", "a b " * 5000 + "\n")
        with mock.patch("shipcheck.gitutil._LINE_BYTES", 1000):
            found = [(f.code, f.path) for f in run(self.root).findings if f.code != "correo-commits"]
        self.assertEqual(found, [("archivo-sin-mirar", "datos.txt")])

    def test_time_limit_only_counts_while_waiting_for_git(self):
        self.leak()
        with mock.patch("shipcheck.gitutil._TIMEOUT", 0.2):
            for _ in gitutil.added_lines(self.root):
                time.sleep(0.5)  # revisar cada línea tarda más que el límite, pero git responde

    @unittest.skipIf(os.name == "nt", "usa un script de shell")
    def test_git_that_never_answers(self):
        self.commit_all()
        with tempfile.TemporaryDirectory() as folder:
            fake = os.path.join(folder, "git")
            with open(fake, "w") as handle:
                handle.write("#!/bin/sh\nexec sleep 20\n")
            os.chmod(fake, 0o755)
            with mock.patch("shipcheck.gitutil._TIMEOUT", 0.2), mock.patch("shipcheck.gitutil._find_git", return_value=fake):
                with self.assertRaises(gitutil.GitTimeout):
                    list(gitutil.git_lines(self.root, "log"))

    def test_personal_email_only_in_a_tag(self):
        noreply = "1+x" + "@users.noreply.github.com"
        self.git("add", ".")
        self.git("-c", f"user.email={noreply}", "commit", "-m", "uno")
        self.assertEqual(run(self.root).findings, [])
        self.git("tag", "-a", "v1", "-m", "v1")
        self.assertEqual([f.code for f in run(self.root).findings], ["correo-commits"])

    def test_two_deleted_private_keys_are_two_findings(self):
        self.leak("uno.txt", fakes.PRIVATE_KEY + "\n")
        self.leak("dos.txt", fakes.PRIVATE_KEY + "\n")
        self.assertEqual(self.found(), ["clave-privada", "clave-privada"])

    def test_key_staged_but_clean_or_missing_on_disk(self):
        self.write("a.js", fakes.AWS)
        self.git("add", ".")
        self.write("a.js", "limpio\n")
        self.assertEqual([(f.code, f.where) for f in run(self.root).findings], [("clave-aws", "indice")])
        os.unlink(os.path.join(self.root, "a.js"))
        self.assertEqual(self.found(), ["clave-aws"])

    def test_big_file_only_in_the_index_says_what_was_not_read(self):
        self.write("a.csv", "a,b\n" * 1000)
        self.git("add", ".")
        self.write("a.csv", "a,b\n")
        with mock.patch("shipcheck.checks.MAX_FILE_BYTES", 1000):
            finding, = run(self.root).findings
        self.assertEqual((finding.code, finding.path), ("archivo-sin-mirar", "a.csv"))
        self.assertIn("nada de la versión", finding.why)

    def test_windows_line_endings_are_not_a_difference(self):
        self.assertFalse(gitutil.same_blob(b"a\r\n", self.git("hash-object", "LICENSE")))
        self.write("x.txt", "a\nb\n")
        self.assertTrue(gitutil.same_blob(b"a\r\nb\r\n", self.git("hash-object", "x.txt")))

    def test_inherited_git_dir_is_not_used(self):
        self.leak()
        with tempfile.TemporaryDirectory() as clean:
            subprocess.run(["git", "init", clean], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
            with mock.patch.dict(os.environ, {"GIT_DIR": os.path.join(clean, ".git")}):
                self.assertEqual(self.found(), ["clave-aws"])

    def test_signed_commit_does_not_run_the_configured_program(self):
        self.commit_all()
        marker = os.path.join(self.root, ".git", "ejecutado")
        script = os.path.join(self.root, ".git", "evil.sh")
        with open(script, "w") as handle:
            handle.write(f"#!/bin/sh\ntouch '{marker}'\n")
        os.chmod(script, 0o755)
        head, _, message = self.git("cat-file", "commit", "HEAD").partition("\n\n")
        with open(os.path.join(self.root, ".git", "c"), "w", newline="\n") as handle:
            handle.write(f"{head}\ngpgsig -----BEGIN PGP SIGNATURE-----\n \n x\n -----END PGP SIGNATURE-----\n\n{message}\n")
        self.git("update-ref", "HEAD", self.git("hash-object", "-t", "commit", "-w", ".git/c"))
        self.git("config", "gpg.program", script)
        self.git("config", "log.showSignature", "true")
        self.git("log")
        self.assertTrue(os.path.exists(marker), "el repo trampa ya no prueba nada")
        os.unlink(marker)
        run(self.root)
        self.assertFalse(os.path.exists(marker))


@unittest.skipUnless(GIT, "git no está instalado")
class NotReady(TempDir):
    """Si no se ha podido mirar todo, nunca «Listo» ni salida 0."""

    def setUp(self):
        super().setUp()
        self.git("init")
        self.write_clean_repo_files()
        self.commit_all("uno")
        self.write("a.txt")
        self.commit_all("dos")

    def assert_not_ready(self, root, expected=2):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(main([root]), expected)
        self.assertNotIn("Listo para publicar", out.getvalue())
        return out.getvalue()

    def test_shallow_clone(self):
        with tempfile.TemporaryDirectory() as folder:
            clone = os.path.join(folder, "copia")
            url = "file://" + ("/" if os.name == "nt" else "") + self.root.replace(os.sep, "/")
            self.git("clone", "--depth", "1", url, clone)
            self.assertIn("--unshallow", self.assert_not_ready(clone))

    def test_broken_branch(self):
        with open(os.path.join(self.root, ".git", "refs", "heads", "rota"), "w") as handle:
            handle.write("1" * 40 + "\n")
        self.assert_not_ready(self.root)

    def test_corrupt_history_keeps_what_was_found(self):
        self.write("b.js", fakes.AWS)
        self.commit_all("clave")
        self.write("b.js", "limpio\n")
        self.commit_all("quito")
        sha = self.git("rev-parse", "HEAD~3:README.md")
        path = os.path.join(self.root, ".git", "objects", sha[:2], sha[2:])
        os.chmod(path, 0o644)
        os.unlink(path)
        result = run(self.root)
        self.assertTrue(result.incomplete)
        self.assertIn("clave-aws", [f.code for f in result.findings])

    def test_missing_content_of_a_file_that_is_not_on_disk(self):
        sha = self.git("rev-parse", "HEAD:LICENSE")
        path = os.path.join(self.root, ".git", "objects", sha[:2], sha[2:])
        os.chmod(path, 0o644)
        os.unlink(path)
        os.unlink(os.path.join(self.root, "LICENSE"))
        self.assertTrue(run(self.root, history=False).incomplete)

    def test_worktree_and_borrowed_objects(self):
        with tempfile.TemporaryDirectory() as folder:
            other = os.path.join(folder, "wt")
            self.git("worktree", "add", other)
            self.assert_not_ready(other)
            shared = os.path.join(folder, "shared")
            self.git("clone", "--shared", self.root, shared)
            self.assert_not_ready(shared)
            self.git("worktree", "remove", "--force", other)

    def test_everything_ignored(self):
        self.write(".shipcheckignore", "*\n")
        self.assert_not_ready(self.root)

    def test_subfolder_and_no_history_say_so(self):
        self.write("app/README.md", "x" * 400)
        self.assertIn("Falta mirar el historial", self.assert_not_ready(os.path.join(self.root, "app"), 0))
        result = run(self.root, history=False)
        self.assertTrue(result.history_unchecked)

    def test_same_folder_written_in_another_case(self):
        folder = os.path.join(self.root, "Caso")
        os.makedirs(folder)
        other = os.path.join(self.root, "caso")
        if not os.path.exists(other):
            self.skipTest("este disco distingue mayúsculas")
        subprocess.run(["git", "init"], cwd=folder, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
        self.assertTrue(gitutil.is_repo_root(other))


class Plugin(unittest.TestCase):
    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    def load(self, *path):
        with open(os.path.join(self.ROOT, *path), encoding="utf-8") as handle:
            return json.load(handle)

    def test_same_version_everywhere(self):
        from shipcheck import __version__
        with open(os.path.join(self.ROOT, "pyproject.toml"), encoding="utf-8") as handle:
            self.assertIn(f'version = "{__version__}"', handle.read())
        self.assertEqual(self.load("plugin.json")["version"], __version__)
        self.assertEqual(self.load(".claude-plugin", "plugin.json")["version"], __version__)


if __name__ == "__main__":
    unittest.main()
