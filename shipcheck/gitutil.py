"""Todas las llamadas a git, en un solo sitio y con opciones seguras."""
from __future__ import annotations

import hashlib
import os
import re
import subprocess
import threading
import time
from typing import IO, Dict, Iterator, List, Optional, Tuple

# Leer un repo ajeno no debe ejecutar nada de su configuración (.git/config).
_SAFE = [
    "-c", "core.fsmonitor=false",
    "-c", "core.quotepath=false",
    "-c", "log.showSignature=false",  # si no, «gpg.program» se ejecuta al leer commits firmados
    "-c", "diff.submodule=short",  # si no, se ejecuta la configuración de los submódulos
    # Y tampoco debe poder esconder parte del historial:
    "-c", "log.showRoot=true",
    "-c", "log.mailmap=false",
    "-c", "i18n.logOutputEncoding=UTF-8",
    "-c", "core.commitGraph=false",
]
_ENV = {
    "GIT_OPTIONAL_LOCKS": "0",
    "GIT_TERMINAL_PROMPT": "0",
    "GIT_NO_LAZY_FETCH": "1",  # un clon parcial no debe descargar (ni ejecutar) nada
    "GIT_ALLOW_PROTOCOL": "",  # lo mismo, para versiones de git que no conocen la anterior
    "GIT_NO_REPLACE_OBJECTS": "1",  # «git replace» y los «grafts» cambian el historial que se ve
    "GIT_GRAFT_FILE": os.devnull,
    "LC_ALL": "C",
}
# Todas las ramas y etiquetas, menos lo que un push normal no sube.
_ALL = ("--exclude=refs/stash", "--exclude=refs/notes/*", "--all")
_LOG = ("log", *_ALL, "--no-color", "--no-ext-diff", "--no-textconv", "--no-renames",
        "--diff-merges=first-parent")
_TIMEOUT = 600  # segundos sin que git dé nada: un archivo especial (FIFO) en el repo lo dejaría esperando siempre
_LINE_BYTES = 5_000_000  # de cada línea del historial, como de cada archivo, se miran 5 MB
CUT = "\0"  # marca al final de una línea recortada: el contenido nunca lleva nulos, se quitan antes


class GitError(Exception):
    """git ha terminado con error a mitad de una lectura."""


class GitTimeout(GitError):
    """git lleva _TIMEOUT segundos sin responder."""


def _find_git(root: str) -> str:
    """Ruta absoluta de git: nunca uno que esté en la carpeta que se revisa."""
    inside = os.path.join(os.path.realpath(root), "")
    names = ("git.exe", "git.cmd") if os.name == "nt" else ("git",)
    for folder in os.environ.get("PATH", "").split(os.pathsep):
        if os.path.join(os.path.realpath(folder), "").startswith(inside):
            continue  # p. ej. node_modules/.bin, que «npm run» pone el primero
        for name in names:
            path = os.path.join(folder, name)
            if os.path.isabs(folder) and os.path.isfile(path) and os.access(path, os.X_OK):
                return path
    raise FileNotFoundError("git no está instalado")


def _cmd(root: str, args: Tuple[str, ...]) -> List[str]:
    return [_find_git(root), *_SAFE, *args]


def _env() -> dict:
    # Un GIT_DIR heredado (p. ej. dentro de un hook) haría leer otro repo.
    inherited = {name: value for name, value in os.environ.items() if not name.upper().startswith("GIT_")}
    return {**inherited, **_ENV}


def git(root: str, *args: str) -> Optional[bytes]:
    """Salida de `git args` en `root`, o None si falla o git no está instalado."""
    try:
        result = subprocess.run(
            _cmd(root, args), cwd=root, env=_env(), stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=_TIMEOUT,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return result.stdout if result.returncode == 0 else None


def _capped_lines(stream: IO[bytes]) -> Iterator[bytes]:
    """Líneas de `stream`, recortadas: una línea de 300 MB no debe acabar en memoria."""
    while True:
        chunk = stream.readline(_LINE_BYTES)
        if not chunk:
            return
        rest = chunk
        while rest and not rest.endswith(b"\n"):  # tirar el resto de una línea demasiado larga
            rest = stream.readline(_LINE_BYTES)
        yield chunk


def git_lines(root: str, *args: str) -> Iterator[str]:
    """Salida de `git args` línea a línea, sin cargarla entera. Lanza GitError si git falla."""
    try:
        process = subprocess.Popen(
            _cmd(root, args), cwd=root, env=_env(), stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        )
    except OSError as error:
        raise GitError(str(error)) from error
    assert process.stdout is not None
    finished = False
    waiting_since: Optional[float] = time.monotonic()  # None mientras se revisa lo leído: ese rato no cuenta
    done, timed_out = threading.Event(), threading.Event()

    def watch() -> None:
        while not done.wait(min(_TIMEOUT / 4, 5)):
            since = waiting_since
            if since is not None and time.monotonic() - since > _TIMEOUT:
                timed_out.set()
                process.kill()
                return

    threading.Thread(target=watch, daemon=True).start()
    try:
        for raw in _capped_lines(process.stdout):
            waiting_since = None
            cut = CUT if len(raw) >= _LINE_BYTES and not raw.endswith(b"\n") else ""
            # Sin los bytes nulos, un archivo UTF-16 (lo que guarda PowerShell) se lee como texto normal.
            yield raw.replace(b"\0", b"").decode("utf-8", errors="replace").rstrip("\n") + cut
            waiting_since = time.monotonic()
        finished = True
    finally:
        done.set()
        process.stdout.close()
        code = process.wait()
        if timed_out.is_set():
            raise GitTimeout(f"git {args[0]} no responde")
        if code != 0 and finished:
            raise GitError(f"git {args[0]} ha terminado con el código {process.returncode}")


def is_repo_root(root: str) -> bool:
    """True solo si `root` es la raíz de un repo con su propia carpeta .git.

    Una subcarpeta de otro repo, o un .git que apunta a otro sitio, no cuentan: se acabaría
    leyendo (y enseñando) un repo que no es el que se ha pedido revisar.
    """
    dot_git = os.path.join(root, ".git")
    if os.path.islink(dot_git) or not os.path.isdir(dot_git):
        return False
    if any(os.path.lexists(os.path.join(dot_git, *name.split("/"))) for name in ("commondir", "objects/info/alternates")):
        return False
    inner = ("objects", "objects/info", "objects/pack", "refs", "refs/heads", "refs/tags", "packed-refs", "HEAD")
    if any(os.path.islink(os.path.join(dot_git, *name.split("/"))) for name in inner):
        return False
    top = git(root, "rev-parse", "--show-toplevel")
    if top is None:
        return False
    try:
        # No se comparan los textos: en macOS y Windows «Caso» y «caso» son la misma carpeta.
        return os.path.samefile(os.fsdecode(top.rstrip(b"\r\n")), root)
    except OSError:
        return False


def has_commits(root: str) -> bool:
    out = git(root, "rev-list", *_ALL, "--max-count=1")
    if out is None:
        raise GitError("git no puede leer los commits")
    return bool(out.strip())


def is_shallow(root: str) -> bool:
    """True si el clon no trae el historial entero («git clone --depth 1»)."""
    return (git(root, "rev-parse", "--is-shallow-repository") or b"").strip() != b"false"


def _names(out: bytes) -> List[str]:
    return [os.fsdecode(name) for name in out.split(b"\0") if name]


def publishable_files(root: str) -> Optional[List[str]]:
    """Lo ya añadido más lo nuevo que no está ignorado: lo que subiría `git add .`."""
    out = git(root, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
    return None if out is None else sorted(set(_names(out)))


def staged_blobs(root: str) -> Dict[str, str]:
    """{archivo: huella} de los archivos normales tal como están en el índice (`git add`)."""
    blobs = {}
    for entry in _names(git(root, "ls-files", "-z", "--stage") or b""):
        info, _, path = entry.partition("\t")
        mode, sha = info.split()[:2]
        if mode.startswith("100"):  # ni enlaces simbólicos ni submódulos
            blobs[path] = sha
    return blobs


def same_blob(data: bytes, sha: str) -> bool:
    """True si `data` es el contenido que git guarda con la huella `sha`."""
    algorithm = hashlib.sha256 if len(sha) == 64 else hashlib.sha1
    # git puede haber cambiado los saltos de línea de Windows al guardar el archivo.
    return any(
        algorithm(b"blob %d\0" % len(version) + version).hexdigest() == sha
        for version in (data, data.replace(b"\r\n", b"\n"))
    )


def read_blob(root: str, sha: str, limit: int) -> Optional[bytes]:
    """Contenido guardado en git, o None si pasa de `limit` bytes. Lanza GitError si no está."""
    # ponytail: dos procesos por archivo (unos 20 ms). Con miles de archivos fuera del disco
    # (sparse checkout) tardaría minutos: entonces, un solo «git cat-file --batch».
    size = git(root, "cat-file", "-s", sha)
    if size is not None and int(size) > limit:
        return None
    data = git(root, "cat-file", "blob", sha) if size is not None else None
    if data is None:
        raise GitError(f"falta el objeto {sha}")
    return data


def author_emails(root: str) -> Iterator[str]:
    """Los correos de cada commit (autor y «committer»), una vez por commit."""
    for line in git_lines(root, "log", *_ALL, "--format=%ae%x01%ce"):
        yield from {email for email in line.split("\x01") if email}


def tagger_emails(root: str) -> Iterator[str]:
    """Los correos de quien creó cada etiqueta anotada."""
    for line in git_lines(root, "for-each-ref", "--format=%(taggeremail)", "refs/tags"):
        if line:
            yield line.strip("<>")


def ref_names(root: str) -> Iterator[str]:
    """Los nombres de las ramas y etiquetas, que también se publican."""
    return git_lines(root, "for-each-ref", "--format=%(refname)")


_ESCAPE = re.compile(r'\\([0-7]{3}|.)')
_ESCAPED = {"a": "\a", "b": "\b", "t": "\t", "n": "\n", "v": "\v", "f": "\f", "r": "\r"}


def _unquote(path: str) -> str:
    """Deshace los escapes con los que git escribe las rutas con comillas o caracteres de control."""
    return _ESCAPE.sub(
        lambda m: chr(int(m.group(1), 8)) if len(m.group(1)) == 3 else _ESCAPED.get(m.group(1), m.group(1)),
        path,
    )


def _header_path(line: str) -> str:
    """Ruta de una cabecera «+++ b/ruta» ("" si es /dev/null)."""
    path = line[4:].rstrip("\t")  # git añade un tabulador si la ruta lleva espacios
    if len(path) > 1 and path[0] == path[-1] == '"':
        path = _unquote(path[1:-1])  # ruta con caracteres raros: git la entrecomilla
    return path[2:] if path.startswith("b/") else ""


def added_lines(root: str) -> Iterator[Tuple[str, str, str]]:
    """(commit, archivo, línea) por cada línea añadida en cualquier commit de cualquier rama."""
    commit, path, in_header = "", "", False
    # --text: si no, «*.js binary» en .gitattributes esconde el contenido.
    args = (*_LOG, "-p", "--text", "--unified=0", "--src-prefix=a/", "--dst-prefix=b/", "--format=%x01%h")
    for line in git_lines(root, *args):
        # Las líneas de contenido empiezan siempre por «+», «-», « » o «\», así que ni la marca
        # de commit ni «diff --git» pueden venir del contenido de un archivo.
        if line.startswith("\x01"):
            commit, path, in_header = line[1:], "", False
        elif line.startswith("diff --git "):
            path, in_header = "", True
        elif in_header:
            if line.startswith("+++ "):
                path = _header_path(line)
            elif line.startswith("@@"):
                in_header = False
        elif line.startswith("+") and path:
            yield commit, path, line[1:]


def message_lines(root: str) -> Iterator[Tuple[str, str]]:
    """(commit, línea) de los mensajes de todos los commits y etiquetas ("" si es de una etiqueta)."""
    commit = ""
    # %w(0,1,1) mete un espacio delante de cada línea: ningún mensaje puede imitar la marca de commit.
    for line in git_lines(root, "log", *_ALL, "--format=%x01%h%n%w(0,1,1)%B"):
        if line.startswith("\x01"):
            commit = line[1:]
        elif line:
            yield commit, line[1:]
    for line in git_lines(root, "for-each-ref", "--format=%(contents)", "refs/tags"):
        yield "", line


def files_ever_added(root: str) -> List[str]:
    """Todos los archivos que han existido alguna vez en el historial."""
    out = git(root, *_LOG, "--diff-filter=A", "--name-only", "--format=", "-z")
    if out is None:
        raise GitError("git no puede leer los archivos del historial")
    return _names(out)


def commit_count(root: str) -> int:
    out = git(root, "rev-list", *_ALL, "--count")
    return int(out.strip() or 0) if out else 0
