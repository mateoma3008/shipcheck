import contextlib
import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest

from shipcheck.checks import is_ignored, run
from shipcheck.cli import main
from shipcheck.rules import BLOCK, IMPROVE, REVIEW
from tests import fakes

GIT = shutil.which("git")
AUTHOR_EMAIL = "persona.real" + "@" + "correo-demo.es"


class TempDir(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = os.path.realpath(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)

    def write(self, path, text="x\n"):
        full = os.path.join(self.root, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w", encoding="utf-8") as handle:
            handle.write(text)

    def write_clean_repo_files(self):
        self.write("README.md", "# Proyecto\n\n" + "Texto de sobra para que no sea un README corto. " * 10)
        self.write("LICENSE", "MIT\n")
        self.write(".gitignore", ".env\n")

    def git(self, *args):
        env = {name: value for name, value in os.environ.items() if not name.startswith("GIT_")}
        return subprocess.run(
            ["git", "-c", "user.name=Test", "-c", f"user.email={AUTHOR_EMAIL}",
             "-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main", *args],
            cwd=self.root, env=env, check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        ).stdout.decode().strip()

    def commit_all(self, message="cambios"):
        self.git("add", "-A")
        self.git("commit", "-m", message)

    def codes(self, **kwargs):
        return [(f.code, f.severity, f.where) for f in run(self.root, **kwargs).findings]


class PlainFolder(TempDir):
    def test_clean_folder_has_no_findings(self):
        self.write_clean_repo_files()
        self.write("app.py", "print('hola')\n")
        result = run(self.root)
        self.assertEqual(result.findings, [])
        self.assertFalse(result.is_git)

    def test_empty_folder_only_suggests_basics(self):
        self.assertEqual(
            sorted(self.codes()),
            [("sin-gitignore", IMPROVE, "repo"), ("sin-licencia", IMPROVE, "repo"), ("sin-readme", IMPROVE, "repo")],
        )

    def test_short_readme(self):
        self.write_clean_repo_files()
        self.write("README.md", "# Hola\n")
        self.assertEqual(self.codes(), [("readme-corto", IMPROVE, "repo")])

    def test_secret_and_personal_data_in_files(self):
        self.write_clean_repo_files()
        self.write("src/pay.js", f"// cobros\nconst key = '{fakes.STRIPE_LIVE}';\n")
        self.write("README.md", "# Web del cliente\n" + "x" * 300 + f"\nTel: {fakes.PHONE}\n{fakes.EMAIL}\n")
        findings = run(self.root).findings
        self.assertEqual([(f.code, f.path, f.line) for f in findings], [
            ("clave-stripe", "src/pay.js", 2),
            ("correo", "README.md", 4),
            ("telefono", "README.md", 3),
        ])

    def test_sensitive_files_by_name(self):
        self.write_clean_repo_files()
        for name in (".env", ".env.production", "config/id_rsa", "credentials.json", "data.sqlite",
                     ".DS_Store", ".claude/settings.local.json", ".env.example"):
            self.write(name)
        found = {(f.path, f.severity) for f in run(self.root).findings}
        self.assertEqual(found, {
            (".env", BLOCK), (".env.production", BLOCK), ("config/id_rsa", BLOCK),
            ("credentials.json", BLOCK), ("data.sqlite", REVIEW), (".DS_Store", IMPROVE),
            (".claude/settings.local.json", REVIEW),
        })

    def test_repeated_value_in_a_file_is_reported_once(self):
        self.write_clean_repo_files()
        self.write("contactos.txt", (fakes.EMAIL + "\n") * 20)
        self.assertEqual(len(run(self.root).findings), 1)

    def test_binary_big_and_lock_files_are_skipped(self):
        self.write_clean_repo_files()
        with open(os.path.join(self.root, "logo.bin"), "wb") as handle:
            handle.write(b"\0\1\2" + fakes.STRIPE_LIVE.encode())
        self.write("grande.txt", fakes.STRIPE_LIVE + "\n" + "x" * 1_100_000)
        self.write("package-lock.json", f'{{"k": "{fakes.STRIPE_LIVE}"}}')
        result = run(self.root)
        self.assertEqual(result.findings, [])
        self.assertEqual(result.files_skipped, 2)

    def test_symlinks_are_not_followed(self):
        self.write_clean_repo_files()
        outside = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False)
        self.addCleanup(os.unlink, outside.name)
        outside.write(fakes.STRIPE_LIVE)
        outside.close()
        os.symlink(outside.name, os.path.join(self.root, "enlace.txt"))
        self.assertEqual(run(self.root).findings, [])

    def test_skipped_folders_when_not_a_repo(self):
        self.write_clean_repo_files()
        self.write("node_modules/pkg/index.js", fakes.STRIPE_LIVE)
        self.write(".venv/lib/x.py", fakes.STRIPE_LIVE)
        self.assertEqual(run(self.root).findings, [])

    def test_ignore_file(self):
        self.write_clean_repo_files()
        self.write("tests/data.py", fakes.STRIPE_LIVE)
        self.write("docs/ejemplo.md", fakes.EMAIL)
        self.write(".shipcheckignore", "# datos de prueba\ntests/\n*.md\n")
        self.assertEqual(run(self.root).findings, [])

    def test_is_ignored_patterns(self):
        self.assertTrue(is_ignored("tests/a.py", ["tests/"]))
        self.assertTrue(is_ignored("pkg/tests/a.py", ["tests/"]))
        self.assertTrue(is_ignored("a/b/c.md", ["*.md"]))
        self.assertTrue(is_ignored("src/gen/x.js", ["src/gen/*"]))
        self.assertFalse(is_ignored("mytests/a.py", ["tests/"]))
        self.assertFalse(is_ignored("a.py", []))


@unittest.skipUnless(GIT, "git no está instalado")
class GitRepo(TempDir):
    def setUp(self):
        super().setUp()
        self.git("init")
        self.write_clean_repo_files()

    def test_gitignored_env_is_not_reported(self):
        self.write(".env", f"STRIPE={fakes.STRIPE_LIVE}\n")
        self.commit_all()
        result = run(self.root, history=False)
        self.assertTrue(result.is_git)
        self.assertEqual(result.findings, [])

    def test_untracked_file_is_reported(self):
        self.commit_all()
        self.write("nuevo.js", fakes.GITHUB)
        self.assertEqual(self.codes(history=False), [("token-github", BLOCK, "archivos")])

    def test_author_email_in_commits(self):
        self.commit_all("uno")
        self.write("a.txt")
        self.commit_all("dos")
        findings = run(self.root).findings
        self.assertEqual([(f.code, f.severity) for f in findings], [("correo-commits", REVIEW)])
        self.assertNotIn(AUTHOR_EMAIL, findings[0].excerpt)
        self.assertIn("en 2 commits", findings[0].excerpt)
        self.assertEqual(run(self.root).commits, 2)

    def test_secret_removed_from_files_is_still_found_in_history(self):
        self.write("config.js", f"const k = '{fakes.AWS}';\n")
        self.commit_all("con clave")
        self.write("config.js", "const k = process.env.AWS_KEY;\n")
        self.commit_all("quito la clave")
        found = [f for f in run(self.root).findings if f.code == "clave-aws"]
        self.assertEqual(len(found), 1)
        self.assertEqual((found[0].where, found[0].path, found[0].severity), ("historial", "config.js", BLOCK))
        self.assertTrue(found[0].commit)
        self.assertEqual([f for f in run(self.root, history=False).findings], [])

    def test_secret_still_in_files_is_not_repeated_from_history(self):
        self.write("config.js", f"const k = '{fakes.AWS}';\n")
        self.commit_all()
        found = [f.where for f in run(self.root).findings if f.code == "clave-aws"]
        self.assertEqual(found, ["archivos"])

    def test_deleted_env_file_is_found_in_history(self):
        self.write(".gitignore", "")
        self.write(".env", "DEBUG=1\n")
        self.commit_all("ups")
        os.unlink(os.path.join(self.root, ".env"))
        self.write(".gitignore", ".env\n")
        self.commit_all("fuera")
        found = [(f.code, f.where, f.path) for f in run(self.root).findings if f.severity == BLOCK]
        self.assertEqual(found, [("archivo-env", "historial", ".env")])

    def test_ignore_file_also_applies_to_history(self):
        self.write("tests/data.py", f"K = '{fakes.AWS}'\n")
        self.write(".shipcheckignore", "tests/\n")
        self.commit_all()
        os.unlink(os.path.join(self.root, "tests/data.py"))
        self.commit_all("borro")
        self.assertEqual([f.code for f in run(self.root).findings], ["correo-commits"])

    def test_repo_without_commits(self):
        self.assertEqual(run(self.root).findings, [])

    def test_filename_with_spaces_and_accents(self):
        self.write("mi carpeta/señal ñ.txt", fakes.GITHUB)
        self.commit_all()
        paths = [f.path for f in run(self.root, history=False).findings]
        self.assertEqual(paths, ["mi carpeta/señal ñ.txt"])


class Cli(TempDir):
    def call(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main([self.root, *args])
        return code, out.getvalue(), err.getvalue()

    def test_clean_folder_exits_zero(self):
        self.write_clean_repo_files()
        code, out, _ = self.call()
        self.assertEqual(code, 0)
        self.assertIn("Listo para publicar", out)

    def test_blocking_finding_exits_one_and_hides_the_secret(self):
        self.write_clean_repo_files()
        self.write("a.js", fakes.STRIPE_LIVE)
        for args in ((), ("--json",)):
            code, out, _ = self.call(*args)
            self.assertEqual(code, 1)
            self.assertNotIn(fakes.STRIPE_LIVE, out)
        self.assertIn("No lo publiques todavía", self.call()[1])

    def test_review_only_fails_with_strict(self):
        self.write_clean_repo_files()
        self.write("a.txt", fakes.EMAIL)
        self.assertEqual(self.call()[0], 0)
        self.assertEqual(self.call("--strict")[0], 1)

    def test_json_output(self):
        self.write("a.js", fakes.STRIPE_LIVE)
        data = json.loads(self.call("--json")[1])
        self.assertEqual(data["summary"]["bloquea"], 1)
        self.assertEqual(data["summary"]["mejora"], 3)
        first = data["findings"][0]
        self.assertEqual((first["code"], first["path"], first["line"]), ("clave-stripe", "a.js", 1))
        self.assertNotIn("key", first)

    def test_many_locations_are_summarised(self):
        self.write_clean_repo_files()
        for index in range(8):
            self.write(f"f{index}.txt", f"persona{index}" + "@" + "dominio-demo.es")
        self.assertIn("… y 3 más", self.call()[1])

    def test_missing_folder_exits_two(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main([os.path.join(self.root, "no-existe")])
        self.assertEqual(code, 2)
        self.assertIn("no es una carpeta", err.getvalue())

    def test_module_entry_point(self):
        self.write_clean_repo_files()
        repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        done = subprocess.run(
            [os.sys.executable, "-m", "shipcheck", self.root, "--no-color"],
            cwd=repo, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env={**os.environ, "PYTHONIOENCODING": "utf-8"},
        )
        self.assertEqual(done.returncode, 0, done.stderr.decode())
        self.assertIn("Listo para publicar", done.stdout.decode())


if __name__ == "__main__":
    unittest.main()
