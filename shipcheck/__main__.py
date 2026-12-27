import sys

# «python3 -m» busca los módulos primero en la carpeta actual: un repo con un «argparse.py» dentro
# conseguiría que se ejecutase. El paquete ya está cargado, así que esa carpeta no hace falta.
if not (sys.flags.isolated or getattr(sys.flags, "safe_path", False)):
    del sys.path[0]

from .cli import main  # noqa: E402

sys.exit(main())
