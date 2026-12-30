"""Salida en texto (para personas) y en JSON (para scripts)."""
from __future__ import annotations

import json
import os
import unicodedata
from typing import Dict, List, Tuple

from . import __version__
from .checks import Finding, Result
from .rules import BLOCK, IMPROVE, REVIEW, SEVERITIES, redact_path

MAX_LOCATIONS = 5

_HEADINGS = {
    BLOCK: ("✖ BLOQUEA", "no lo publiques así", "31"),
    REVIEW: ("● REVISA", "puede estar bien, pero decide tú", "33"),
    IMPROVE: ("○ MEJORA", "no es peligroso, pero el repo queda mejor", "36"),
}


def _plural(n: int, one: str, many: str) -> str:
    return f"{n} {one if n == 1 else many}"


_HIDDEN = {"Cc", "Cf", "Cs", "Zl", "Zp"}  # control, formato (texto al revés, ancho cero) y saltos


def _clean(text: str) -> str:
    """Un nombre de archivo no puede pintar líneas falsas ni dar órdenes a GitHub Actions («::», «##[»)."""
    text = "".join("?" if unicodedata.category(char) in _HIDDEN else char for char in text)
    return text.replace("::", ": :").replace("##[", "## [")


def _location(finding: Finding) -> str:
    parts = []
    if finding.commit:
        parts.append(f"commit {finding.commit}")
    if finding.path:
        parts.append(finding.path + (f":{finding.line}" if finding.line else ""))
    place = " · ".join(parts)
    return _clean(f"{place}   {finding.excerpt}".strip() if finding.excerpt else place)


def render_text(result: Result, color: bool = False) -> str:
    def paint(text: str, code: str) -> str:
        return f"\033[{code}m{text}\033[0m" if color else text

    name = os.path.basename(os.path.abspath(result.root)) or result.root
    header = f"shipcheck · {_clean(redact_path(name))} · {_plural(result.files_scanned, 'archivo', 'archivos')}"
    if result.commits:
        header += f" · {_plural(result.commits, 'commit', 'commits')}"
    out = [paint(header, "1"), ""]

    for severity in SEVERITIES:
        items = [f for f in result.findings if f.severity == severity]
        if not items:
            continue
        label, hint, code = _HEADINGS[severity]
        out.append(paint(f"{label} ({len(items)})", f"1;{code}") + f" · {hint}")
        groups: Dict[Tuple[str, str], List[Finding]] = {}
        for finding in items:
            groups.setdefault((finding.code, finding.title), []).append(finding)
        for (_, title), group in groups.items():
            out.append("")
            out.append(f"  {paint(title, '1')}")
            locations = [loc for loc in (_location(f) for f in group) if loc]
            for location in locations[:MAX_LOCATIONS]:
                out.append(f"    {location}")
            if len(locations) > MAX_LOCATIONS:
                out.append(f"    … y {len(locations) - MAX_LOCATIONS} más")
            out.append(f"    Por qué: {group[0].why}")
            out.append(f"    Arreglo: {group[0].fix}")
        out.append("")

    if not result.is_git:
        out += ["Aviso: esta carpeta no es la raíz de un repo de git. Se han mirado sus archivos sin tener en "
                "cuenta .gitignore (menos node_modules, dist, build y similares), pero no el historial.", ""]
    for reason in result.incomplete:
        out += [f"Aviso: {_clean(reason)}", ""]
    if result.files_ignored:
        out += [f"Ignorados por .shipcheckignore: {_plural(result.files_ignored, 'archivo', 'archivos')}.", ""]
    if result.history_ignored:
        out += ["Ignorados por .shipcheckignore en el historial: "
                f"{_plural(result.history_ignored, 'archivo', 'archivos')}.", ""]
    if result.files_skipped:
        out += [f"Sin mirar por dentro: {_plural(result.files_skipped, 'archivo binario', 'archivos binarios')} "
                "(imágenes, PDF, bases de datos…).", ""]

    blocks, reviews, improves = (result.count(s) for s in SEVERITIES)
    if blocks:
        verdict = paint(f"✖ No lo publiques todavía: {_plural(blocks, 'cosa lo bloquea', 'cosas lo bloquean')}.", "1;31")
    elif result.incomplete:
        verdict = paint("✖ Revisión incompleta: no lo des por bueno todavía.", "1;31")
    elif reviews:
        verdict = paint(f"● Nada lo bloquea. Revisa {_plural(reviews, 'aviso', 'avisos')} antes de publicarlo.", "1;33")
    elif result.history_unchecked:
        verdict = paint("✔ Nada que corregir en los archivos. Falta mirar el historial de git.", "1;32")
    else:
        verdict = paint("✔ Listo para publicar.", "1;32")
    if improves and not blocks:
        verdict += f" ({_plural(improves, 'mejora opcional', 'mejoras opcionales')})"
    out.append(verdict)
    return "\n".join(out)


def render_json(result: Result) -> str:
    return json.dumps(
        {
            "version": __version__,
            "path": redact_path(os.path.basename(os.path.abspath(result.root))),
            "is_git": result.is_git,
            "summary": {
                **{severity: result.count(severity) for severity in SEVERITIES},
                "files_scanned": result.files_scanned,
                "files_skipped": result.files_skipped,
                "files_ignored": result.files_ignored,
                "history_ignored": result.history_ignored,
                "history_unchecked": result.history_unchecked,
                "commits": result.commits,
            },
            "incomplete": result.incomplete,
            "findings": [finding.to_dict() for finding in result.findings],
        },
        indent=2,
    )
