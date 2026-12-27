"""Ejecuta el shipcheck que viene dentro del plugin.

No se usa «python3 -m shipcheck» porque «-m» busca primero en la carpeta actual: un repo con
su propia carpeta «shipcheck/» haría que se ejecutase su código en vez del nuestro.
"""
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[3]))

from shipcheck.cli import main  # noqa: E402

sys.exit(main())
