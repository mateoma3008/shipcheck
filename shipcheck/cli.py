"""Línea de comandos."""
from __future__ import annotations

import argparse
import errno
import os
import sys
from typing import List, Optional

from . import __version__
from .checks import run
from .report import render_json, render_text
from .rules import BLOCK, REVIEW


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="shipcheck",
        description="Revisa una carpeta de código antes de hacerla pública.",
        epilog="Código de salida: 0 si nada lo bloquea, 1 si hay algo que bloquea, 2 si no se ha podido "
               "revisar entero o el comando está mal escrito.",
    )
    parser.add_argument("path", nargs="?", default=".", help="carpeta que quieres revisar (por defecto, la actual)")
    parser.add_argument("--json", action="store_true", help="salida en JSON, para scripts")
    parser.add_argument("--no-history", action="store_true", help="no mirar el historial de git")
    parser.add_argument("--strict", action="store_true", help="fallar también con los avisos de «revisa»")
    parser.add_argument("--no-color", action="store_true", help="salida sin colores")
    parser.add_argument("--version", action="version", version=f"shipcheck {__version__}")
    args = parser.parse_args(argv)

    # En Windows la salida redirigida usa cp1252, que no tiene «✖»: mejor «?» que un error.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")

    if not os.path.isdir(args.path):
        print(f"shipcheck: «{args.path}» no es una carpeta.", file=sys.stderr)
        return 2

    try:
        os.listdir(args.path)
    except OSError:
        print(f"shipcheck: no tengo permiso para leer «{args.path}».", file=sys.stderr)
        return 2

    try:
        result = run(args.path, history=not args.no_history)
    except KeyboardInterrupt:
        print("shipcheck: cancelado.", file=sys.stderr)
        return 130

    color = sys.stdout.isatty() and not args.no_color and "NO_COLOR" not in os.environ
    try:
        print(render_json(result) if args.json else render_text(result, color=color), flush=True)
    except OSError as error:  # «shipcheck . | head»: no es un error. Windows lo llama EINVAL
        if not (isinstance(error, BrokenPipeError) or (os.name == "nt" and error.errno == errno.EINVAL)):
            raise
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())

    if result.count(BLOCK) or (args.strict and result.count(REVIEW)):
        return 1
    return 2 if result.incomplete else 0


if __name__ == "__main__":
    sys.exit(main())
