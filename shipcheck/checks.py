"""Las comprobaciones: archivos que sobran, contenido, básicos del repo e historial."""
from __future__ import annotations

import os
import re
from collections import Counter
from dataclasses import asdict, dataclass, field
from fnmatch import fnmatch, fnmatchcase
from functools import lru_cache
from typing import Dict, Iterable, Iterator, List, Optional, Sequence, Set, Tuple

from . import gitutil
from .rules import (
    BLOCK, IMPROVE, MAX_LINE, REVIEW, ROTATE, SEVERITIES, Hit, is_public_email, redact_email, redact_path,
    scan_line,
)

MAX_FILE_BYTES = 5_000_000  # unos 5 segundos por archivo
BIG_FILE_BYTES = 50_000_000
IGNORE_FILE = ".shipcheckignore"
MAX_IGNORE_BYTES = 64_000
_OVERLAP = 2500  # lo que se repite entre dos trozos de una línea larga, para no partir una clave

_SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".next", ".tox"}
_LOCKFILES = {
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb", "poetry.lock", "uv.lock",
    "Cargo.lock", "go.sum", "composer.lock", "Gemfile.lock", "Pipfile.lock",
}
_TEMPLATE_SUFFIXES = tuple(
    sep + word for sep in "._-" for word in ("example", "sample", "template", "dist", "defaults", "ejemplo")
)
# La clave de depuración de Android es pública y .env.vault va cifrado: están hechos para subirse.
_HARMLESS_FILES = {"debug.keystore", ".env.vault"}

# (patrones en minúsculas sobre el nombre o la ruta, gravedad, código, título, porqué, arreglo)
_SENSITIVE_FILES = (
    (
        (".ds_store", "thumbs.db"), IMPROVE, "archivo-sistema", "Archivo del sistema",
        "No es peligroso, pero es basura de tu sistema operativo.",
        "Añádelo a .gitignore.",
    ),
    (
        # También las copias: «.env copy», «.env-prod», «.env_old», «.env~».
        (".env", ".env[-._ ~]*", ".dev.vars", ".dev.vars.*"), BLOCK, "archivo-env", "Archivo .env (o .dev.vars)",
        "Ahí viven tus claves. Si se sube, se suben todas a la vez.",
        "Añade «.env» a .gitignore y, si ya estaba añadido, quítalo con «git rm --cached .env». "
        "Para enseñar qué variables hacen falta, sube un .env.example sin valores.",
    ),
    (
        ("id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "*.p12", "*.pfx", "*.p8", "*.keystore",
         "*.jks", "*.mobileprovision"),
        BLOCK, "archivo-clave", "Archivo de clave o certificado privado",
        "Sirve para entrar en servidores o firmar apps como si fueras tú.",
        "Sácalo del repo, añádelo a .gitignore y genera uno nuevo.",
    ),
    (
        ("credentials.json", "service-account*.json", "*serviceaccount*.json", "*firebase-adminsdk*.json",
         "client_secret*.json", ".netrc", ".htpasswd", ".git-credentials", "*.tfstate", "*.tfstate.*",
         "*.tfvars", ".streamlit/secrets.toml", ".claude/.credentials.json", ".codex/auth.json"),
        BLOCK, "archivo-credenciales", "Archivo que suele guardar credenciales",
        "Estos archivos suelen llevar dentro contraseñas o tokens de acceso.",
        "Comprueba qué contiene. Si lleva credenciales, sácalo del repo, añádelo a .gitignore y cámbialas.",
    ),
    (
        ("*.sqlite", "*.sqlite3", "*.db", "dump*.sql", "backup*.sql"), REVIEW, "archivo-bd", "Base de datos",
        "Puede llevar dentro datos de usuarios o de clientes.",
        "Si no es una base de datos de ejemplo, sácala del repo y añádela a .gitignore.",
    ),
    (
        (".claude/settings.local.json", ".claude.json", "claude.local.md"), REVIEW, "archivo-local",
        "Configuración local de Claude Code",
        "Es la configuración de tu ordenador: lleva rutas, permisos y a veces claves tuyas.",
        "Sácalo del repo y añádelo a .gitignore.",
    ),
    (
        (".bash_history", ".zsh_history", ".python_history", ".node_repl_history", "history.jsonl",
         ".specstory/*", ".aider.chat.history.md"),
        REVIEW, "archivo-historial", "Historial de comandos o de conversaciones con un agente",
        "Suele llevar claves pegadas, rutas y cosas que no escribiste para que se leyeran.",
        "Sácalo del repo y añádelo a .gitignore.",
    ),
    (
        (".envrc", "*.env", "env.txt"), REVIEW, "archivo-variables", "Archivo con variables de entorno",
        "Suele ser el sitio donde se guardan las claves.",
        "Ábrelo: si lleva valores reales, sácalo del repo, añádelo a .gitignore y cambia las claves.",
    ),
    (
        (".pypirc",), REVIEW, "archivo-registro", "Configuración de PyPI",
        "A veces lleva dentro el token con el que publicas paquetes.",
        "Ábrelo: si hay una línea con «password», sácalo del repo y cambia el token.",
    ),
)

_HISTORY_FIX = (
    "Borrarla en un commit nuevo no basta: sigue en el historial. " + ROTATE + " Si además quieres "
    "que no se vea, reescribe el historial con git filter-repo o publica desde un repo nuevo sin historial."
)


@dataclass
class Finding:
    code: str
    severity: str
    title: str
    why: str
    fix: str
    path: Optional[str] = None
    line: Optional[int] = None
    excerpt: str = ""
    where: str = "archivos"  # "archivos", "indice" (preparado con git add), "historial" o "repo"
    commit: Optional[str] = None

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Result:
    root: str
    findings: List[Finding] = field(default_factory=list)
    is_git: bool = False
    files_scanned: int = 0
    files_skipped: int = 0  # binarios
    unreadable: List[str] = field(default_factory=list)  # archivos y carpetas sin permiso de lectura
    files_ignored: int = 0  # excluidos por .shipcheckignore
    history_ignored: int = 0  # ídem, archivos que solo están en el historial
    commits: int = 0
    history_unchecked: bool = False  # hay historial, pero no se ha pedido mirarlo o es de otra carpeta
    incomplete: List[str] = field(default_factory=list)  # por qué no se puede dar por buena la revisión

    def count(self, severity: str) -> int:
        return sum(1 for f in self.findings if f.severity == severity)


# --- qué archivos se miran -------------------------------------------------

def load_ignore(root: str) -> List[str]:
    path = os.path.join(root, IGNORE_FILE)
    if os.path.islink(path) or not os.path.isfile(path):
        return []
    try:
        with open(path, encoding="utf-8-sig", errors="replace") as handle:
            lines = [line.strip() for line in handle.read(MAX_IGNORE_BYTES).splitlines()]
    except OSError:
        return []
    return [line for line in lines if line and not line.startswith("#")]


def is_ignored(path: str, patterns: Iterable[str]) -> bool:
    """«tests», «tests/» y «/tests/» ignoran la carpeta; «*.md» o «docs/a.md», archivos."""
    name = path.rsplit("/", 1)[-1]
    for pattern in patterns:
        pattern = pattern.strip("/")
        if not pattern:
            continue
        if fnmatch(path, pattern) or fnmatch(name, pattern) or f"/{pattern}/" in f"/{path}":
            return True
    return False


def _walk(root: str, unreadable: List[str]) -> List[str]:
    found = []
    for folder, dirs, names in os.walk(root, onerror=lambda e: unreadable.append(os.path.relpath(e.filename, root))):
        dirs[:] = [d for d in dirs if d not in _SKIP_DIRS]
        for name in names:
            found.append(os.path.relpath(os.path.join(folder, name), root).replace(os.sep, "/"))
    return sorted(found)


def list_files(root: str, unreadable: List[str]) -> Tuple[List[str], bool]:
    """(archivos que se publicarían, si la carpeta es un repo de git). Apunta las carpetas que no puede abrir."""
    files = gitutil.publishable_files(root) if gitutil.is_repo_root(root) else None
    return (files, True) if files is not None else (_walk(root, unreadable), False)


# --- comprobaciones --------------------------------------------------------

def _sensitive_match(path: str):
    path = path.lower()
    name = path.rsplit("/", 1)[-1]
    if name.endswith(_TEMPLATE_SUFFIXES) or name in _HARMLESS_FILES:
        return None
    for entry in _SENSITIVE_FILES:
        if any(fnmatchcase(name, p) or fnmatchcase(path, p) or fnmatchcase(path, "*/" + p) for p in entry[0]):
            return entry
    return None


def check_filenames(files: Iterable[str]) -> List[Finding]:
    findings = []
    for path in files:
        entry = _sensitive_match(path)
        if entry:
            _, severity, code, title, why, fix = entry
            findings.append(Finding(code, severity, title, why, fix, path=path))
        for hit in scan_line(path):
            rule = hit.rule
            findings.append(Finding(
                rule.code, rule.severity, f"{rule.title}, en el nombre de un archivo", rule.why, rule.fix,
                path=path, excerpt=hit.redacted,
            ))
    return findings


_CONTROL = re.compile(rb"[\x01-\x08\x0e-\x1a\x1c-\x1f]")


def _decode(data: bytes) -> Optional[str]:
    """El texto de un archivo, o None si es binario."""
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", errors="replace")  # lo que guarda PowerShell en Windows
    head = data[:8192]
    if b"\0" in head:
        # Un binario lleva, además de nulos, muchos caracteres de control. Si no, es texto: UTF-16 sin
        # su marca inicial o un log con un nulo suelto.
        if len(_CONTROL.findall(head)) * 100 > len(head):
            return None
        data = data.replace(b"\0", b"")
    return data.decode("utf-8", errors="replace")


_BASE64 = re.compile(r"[A-Za-z0-9+/=\\]{%d}" % MAX_LINE)


def _scan_long_line(line: str, kinds: Sequence[str] = ("secret", "personal")) -> Iterator[Hit]:
    """Como scan_line, pero por trozos: así se ve también el final de un archivo minificado."""
    step = MAX_LINE - _OVERLAP
    for start in range(0, max(len(line) - _OVERLAP, 1), step):
        chunk = line[start:start + MAX_LINE]
        if _BASE64.match(chunk):
            continue  # el interior de una imagen (p. ej. en un notebook): sin separadores no hay clave que ver
        is_last = start + MAX_LINE >= len(line)
        for hit in scan_line(chunk, kinds):
            if is_last or not chunk.endswith(hit.raw):  # partido por el corte: sale entero en el siguiente
                yield hit


@lru_cache(maxsize=100_000)
def _secrets_in(line: str) -> Tuple[Hit, ...]:
    """Las claves de una línea corta. En un historial la misma línea sale muchas veces: así tarda la mitad."""
    return tuple(scan_line(line, kinds=("secret",)))


def _fingerprint(hit: Hit, path: str) -> str:
    # De una clave privada solo se ve la cabecera, que es igual en todas: cuenta una por archivo.
    return f"{hit.key}:{path}" if hit.rule.code == "clave-privada" else hit.key


def _scan_text(text: str, path: str) -> Iterator[Tuple[int, Hit, str]]:
    """(línea, dato, huella), una sola vez por dato."""
    seen: Set[str] = set()
    for number, line in enumerate(text.split("\n"), 1):
        for hit in _scan_long_line(line):
            key = _fingerprint(hit, path)
            if key not in seen:
                seen.add(key)
                yield number, hit, key


def _read(root: str, real_root: str, path: str, result: Result) -> Optional[bytes]:
    """Contenido de un archivo normal que cuelga de `root`, o None si no se puede o no se debe leer.

    Si pasa de MAX_FILE_BYTES, solo el principio (y un byte más, para que se note).
    """
    full = os.path.join(root, path)
    if os.path.islink(full) or not os.path.isfile(full):
        return None
    try:
        if os.path.commonpath([real_root, os.path.realpath(full)]) != real_root:
            return None  # una carpeta enlazada apunta fuera: eso no se publica ni se lee
    except ValueError:
        return None  # Windows: apunta a otra unidad
    try:
        with open(full, "rb") as handle:
            return handle.read(MAX_FILE_BYTES + 1)
    except OSError:
        result.unreadable.append(path)
        return None


def check_contents(root: str, files: Iterable[str], result: Result) -> Tuple[List[Finding], Set[str]]:
    """Mira cada archivo de texto línea a línea. Devuelve los avisos y sus huellas."""
    findings: List[Finding] = []
    keys: Set[str] = set()
    real_root = os.path.realpath(root)
    staged = gitutil.staged_blobs(root) if result.is_git else {}
    missing = 0
    for path in files:
        if path.rsplit("/", 1)[-1] in _LOCKFILES:
            continue
        here: Set[str] = set()
        data = _read(root, real_root, path, result)
        text = None if data is None else _decode(data)
        too_big = text is not None and len(data or b"") > MAX_FILE_BYTES
        if text is not None:
            result.files_scanned += 1
            for number, hit, key in _scan_text(text, path):
                here.add(key)
                rule = hit.rule
                findings.append(Finding(
                    rule.code, rule.severity, rule.title, rule.why, rule.fix,
                    path=path, line=number, excerpt=hit.redacted,
                ))
        elif data is not None:
            result.files_skipped += 1  # binario
        keys |= here

        # Lo que se publica es lo que hay en git, que puede no ser lo que hay en el disco.
        sha = staged.get(path)
        blob: Optional[bytes] = b""
        if sha is not None and (data is None or not gitutil.same_blob(data, sha)):
            try:
                blob = gitutil.read_blob(root, sha, MAX_FILE_BYTES)
            except gitutil.GitError:
                missing += 1
        if too_big or (blob is None and (data is None or text is not None)):
            looked = "Solo se han mirado los primeros 5 MB" if text is not None else "No se ha mirado"
            if blob is None and text is not None:
                looked += " del archivo del disco, y nada de la versión distinta que tiene guardada git"
            findings.append(Finding(
                "archivo-sin-mirar", REVIEW, "Archivo de más de 5 MB, sin mirar entero",
                looked + ": lo que falta puede llevar claves o datos de clientes.",
                f"Ábrelo tú. Si está bien, añádelo a {IGNORE_FILE}; si lleva datos reales, sácalo del repo.",
                path=path,
            ))
        for _, hit, key in _scan_text(_decode(blob or b"") or "", path):
            if key not in here:
                rule = hit.rule
                findings.append(Finding(
                    rule.code, rule.severity, f"{rule.title}, en lo que git tiene guardado", rule.why,
                    "En el disco ya no está, pero git conserva la versión anterior: haz «git add» del archivo "
                    "antes del próximo commit. " + rule.fix,
                    path=path, excerpt=hit.redacted, where="indice",
                ))
    if missing:
        result.incomplete.append(
            f"a git le falta el contenido de {missing} archivo{'' if missing == 1 else 's'} (¿un clon parcial "
            "o un repo dañado?). Revisa un clon completo."
        )
    return findings, keys


def check_basics(root: str, files: List[str]) -> List[Finding]:
    findings = []
    top = {path.lower(): path for path in files if "/" not in path}

    # GitHub también enseña el README si está en .github/ o en docs/.
    places = ("", ".github/", "docs/")
    readme = next((p for place in places for p in files if p.lower().startswith(place + "readme")), None)
    if readme is None:
        findings.append(Finding(
            "sin-readme", IMPROVE, "Falta el README",
            "Es lo primero que se ve. Sin él nadie sabe qué hace el proyecto ni cómo usarlo.",
            "Crea un README.md con qué es, cómo se instala y un ejemplo de uso.", where="repo",
        ))
    else:
        try:
            short = os.path.getsize(os.path.join(root, readme)) < 300
        except OSError:
            short = False
        if short:
            findings.append(Finding(
                "readme-corto", IMPROVE, "El README está casi vacío",
                "Con tan poco texto nadie sabrá qué hace el proyecto ni cómo usarlo.",
                "Explica qué es, cómo se instala y pon un ejemplo de uso.", path=readme, where="repo",
            ))

    if not any(name.startswith(("license", "licence", "copying")) for name in top):
        findings.append(Finding(
            "sin-licencia", IMPROVE, "Falta la licencia",
            "Sin licencia, por ley nadie puede usar ni copiar tu código aunque sea público.",
            "Añade un archivo LICENSE. La MIT es la más sencilla: https://choosealicense.com/licenses/mit/",
            where="repo",
        ))

    if ".gitignore" not in top:
        findings.append(Finding(
            "sin-gitignore", IMPROVE, "Falta el .gitignore",
            "Sin él es fácil subir sin querer un .env, node_modules o archivos de tu sistema.",
            "Crea un .gitignore. Hay plantillas por lenguaje en https://github.com/github/gitignore",
            where="repo",
        ))

    for path in files:
        full = os.path.join(root, path)
        try:
            big = not os.path.islink(full) and os.path.getsize(full) > BIG_FILE_BYTES
        except OSError:
            big = False
        if big:
            findings.append(Finding(
                "archivo-enorme", REVIEW, "Archivo de más de 50 MB",
                "GitHub avisa a partir de 50 MB y rechaza los de más de 100 MB.",
                "Sácalo del repo (y añádelo a .gitignore) o súbelo como archivo de una release.",
                path=path,
            ))
    return findings


def check_history(
    root: str, files: List[str], tree_keys: Set[str], ignore: List[str], result: Result
) -> Iterator[Finding]:
    """Avisos del historial, según salen: si git falla a mitad, los anteriores no se pierden."""
    emails = Counter(e for e in gitutil.author_emails(root) if not is_public_email(e))
    for email in gitutil.tagger_emails(root):
        if not is_public_email(email):
            emails.setdefault(email, 0)
    for email, uses in sorted(emails.items()):
        yield Finding(
            "correo-commits", REVIEW, "Correo personal en los commits",
            "Cada commit lleva el correo de quien lo hizo, y al publicar el repo lo puede ver cualquiera.",
            "Para los próximos commits: en GitHub → Settings → Emails, activa «Keep my email addresses "
            "private» y pon ese correo con «git config user.email». Para los commits ya hechos hay que "
            "reescribir el historial o publicar desde un repo nuevo.",
            excerpt=f"{redact_email(email)} · en "
                    + (f"{uses} commit{'' if uses == 1 else 's'}" if uses else "una etiqueta"),
            where="historial",
        )

    current = set(files)
    ignored: Dict[str, bool] = {}

    def is_out(path: str) -> bool:
        if path not in ignored:
            ignored[path] = is_ignored(path, ignore)
            if ignored[path] and not os.path.lexists(os.path.join(root, path)):
                result.history_ignored += 1
        return ignored[path]

    reported: Set[str] = set()
    for path in gitutil.files_ever_added(root):
        entry = _sensitive_match(path)
        if not entry or entry[1] == IMPROVE or path in current or path in reported or is_out(path):
            continue
        reported.add(path)
        yield Finding(
            entry[2], entry[1], f"{entry[3]}: ya no está, pero sigue en el historial",
            "Aunque lo hayas borrado, cualquiera puede recuperarlo de los commits antiguos.",
            "Cambia todas las claves que tuviera. Para que desaparezca, reescribe el historial con "
            "git filter-repo o publica desde un repo nuevo sin historial.",
            path=path, where="historial",
        )

    seen = set(tree_keys)
    for name in gitutil.ref_names(root):
        for hit in scan_line(name, kinds=("secret",)):
            if hit.key not in seen:
                seen.add(hit.key)
                rule = hit.rule
                yield Finding(
                    rule.code, rule.severity, f"{rule.title}, en el nombre de una rama o etiqueta", rule.why,
                    "Borra esa rama o etiqueta (también en GitHub, si ya la subiste). " + ROTATE,
                    excerpt=hit.redacted, where="historial",
                )

    for commit, line in gitutil.message_lines(root):
        for hit in _scan_long_line(line, kinds=("secret",)):
            if hit.key not in seen:
                seen.add(hit.key)
                rule = hit.rule
                yield Finding(
                    rule.code, rule.severity, f"{rule.title}, en el mensaje de un commit o etiqueta", rule.why, _HISTORY_FIX,
                    excerpt=hit.redacted, where="historial", commit=commit or None,
                )

    cut: Set[str] = set()
    for commit, path, line in gitutil.added_lines(root):
        if path.rsplit("/", 1)[-1] in _LOCKFILES or is_out(path):
            continue
        if line.endswith(gitutil.CUT) and path not in cut:
            cut.add(path)
            yield Finding(
                "archivo-sin-mirar", REVIEW, "Línea de más de 5 MB en el historial, sin mirar entera",
                "Solo se han mirado sus primeros 5 MB: el resto puede llevar claves o datos de clientes.",
                f"Ábrelo tú en ese commit. Si está bien, añádelo a {IGNORE_FILE}.",
                path=path, where="historial", commit=commit,
            )
        for hit in _secrets_in(line) if len(line) <= 200 else _scan_long_line(line, kinds=("secret",)):
            key = _fingerprint(hit, path)
            if key in seen:
                continue
            seen.add(key)
            rule = hit.rule
            yield Finding(
                rule.code, rule.severity, f"{rule.title}, en el historial", rule.why, _HISTORY_FIX,
                path=path, excerpt=hit.redacted, where="historial", commit=commit,
            )


def run(root: str, history: bool = True) -> Result:
    """Ejecuta todas las comprobaciones sobre `root`."""
    result = Result(root=root)
    ignore = load_ignore(root)
    all_files, result.is_git = list_files(root, result.unreadable)
    files = [path for path in all_files if not is_ignored(path, ignore)]
    result.files_ignored = len(all_files) - len(files)

    findings = check_filenames(files)
    content, keys = check_contents(root, files, result)
    findings += content
    findings += check_basics(root, all_files)
    if result.unreadable:
        names = ", ".join(f"«{redact_path(path)}»" for path in result.unreadable[:5])
        more = f" y {len(result.unreadable) - 5} más" if len(result.unreadable) > 5 else ""
        result.incomplete.append(f"no tengo permiso para leer {names}{more}. Dame permiso o sácalo de la carpeta.")

    if not result.is_git:
        if os.path.lexists(os.path.join(root, ".git")):
            result.incomplete.append(
                "hay un «.git», pero no se puede leer como un repo propio, así que no se ha mirado el historial. "
                "Si es un worktree, un submódulo o un clon con «--shared», revisa el repo original. Si no, "
                "comprueba que git está instalado y que «git status» funciona en esta carpeta."
            )
        else:
            result.history_unchecked = gitutil.git(root, "rev-parse", "--show-toplevel") is not None
    elif not history:
        result.history_unchecked = True
    else:
        try:
            if gitutil.has_commits(root):
                result.commits = gitutil.commit_count(root)
                if gitutil.is_shallow(root):
                    result.incomplete.append(
                        "el clon no trae el historial entero. Descárgalo con «git fetch --unshallow» "
                        "(en GitHub Actions, «fetch-depth: 0») y vuelve a probar."
                    )
                for finding in check_history(root, files, keys, ignore, result):
                    findings.append(finding)
        except gitutil.GitTimeout:
            result.incomplete.append(
                "git lleva 10 minutos sin responder al leer el historial, así que no se ha mirado entero. "
                "Comprueba que «git log -p --all» termina en esta carpeta."
            )
        except gitutil.GitError:
            result.incomplete.append(
                "git ha fallado al leer el historial, así que no se ha mirado entero. Prueba «git fsck» y "
                "comprueba que tienes git 2.31 o posterior."
            )
    if result.files_ignored and not result.files_scanned:
        result.incomplete.append(f"{IGNORE_FILE} no deja ningún archivo por mirar.")

    for finding in findings:
        if finding.path:
            finding.path = redact_path(finding.path)
    order = {severity: index for index, severity in enumerate(SEVERITIES)}
    findings.sort(key=lambda f: (order[f.severity], f.code, f.where, f.path or "", f.line or 0))
    result.findings = findings
    return result
