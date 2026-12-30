# Cómo contribuir a shipcheck

Gracias por querer mejorarlo. Lo que más ayuda:

1. **Falsos avisos**: algo que shipcheck marca y no debería.
2. **Fugas que se le escapan**: un formato de clave o un archivo que no detecta.
3. **Explicaciones más claras**: si un «por qué» o un «arreglo» no se entiende, es un fallo.

## Antes de abrir un issue

- **No pegues claves ni datos reales**, ni siquiera en un issue. Inventa un valor con la misma forma.
- Di qué línea lo provocó (con el dato cambiado), qué salió y qué esperabas.

## Preparar el entorno

No hay nada que instalar: solo Python 3.9 o posterior y `git`.

```bash
git clone https://github.com/mateoma3008/shipcheck.git
cd shipcheck
python3 -m unittest discover -s tests -t .
```

## Añadir una regla

1. Añade un `Rule` en `shipcheck/rules.py`. Lleva código, gravedad, título, expresión regular, **por qué importa** y **cómo se arregla**, escritos para alguien que no sabe de seguridad. Si es la clave de un servicio con prefijo propio, basta con una línea en `_SERVICES`. Si no, ponla antes de `clave-generica` (las reglas se aplican en orden). En `needs` van, en minúsculas, los textos sin los que la regla no puede saltar. Si es un dato personal, márcala con `kind="personal"`: esas no se buscan en el historial.
2. Añade un valor falso en `tests/fakes.py`, **montado por trozos** (`"sk_" + "live_" + "..."`), para que este repo no contenga nada con forma de clave real.
3. Añade el caso en `tests/test_rules.py`: uno que salte y, si puede confundirse con algo normal, uno que no.
4. Pasa los tests y ejecuta `python3 -m shipcheck .` sobre el propio repo: no debe salir nada en «bloquea».

## Criterios

- **Sin dependencias.** Solo la librería estándar de Python.
- **Antes pocos falsos avisos que cobertura total.** Una regla que salta en repos normales hace que la gente deje de leer la salida.
- **Nunca se enseña el dato entero**, ni en texto ni en JSON.
- **Solo lectura.** shipcheck no modifica archivos ni toca el historial.
- Compatible con Python 3.9.
- Los mensajes, en español; el código (nombres de funciones y variables), en inglés.

## Pull requests

- Haz un fork, crea una rama (`git checkout -b mi-cambio`), sube el cambio y abre el pull request desde GitHub.
- Un cambio por pull request, con su test. Si arreglas un fallo, añade el caso a `tests/test_regressions.py`.
- La CI ejecuta los tests en Linux, macOS y Windows, entre Python 3.9 y 3.15, y comprueba que Claude Code y Codex aceptan el plugin.
- Si cambias la versión, cámbiala en `shipcheck/__init__.py`, `pyproject.toml` y los dos `plugin.json`: hay un test que lo comprueba.

## Fallos de seguridad

Si encuentras una forma de que shipcheck ejecute código de un repo que está revisando o de que enseñe un dato sin tapar, no lo publiques en un issue: usa [«Report a vulnerability»](https://github.com/mateoma3008/shipcheck/security/advisories/new) en la pestaña Security del repo.
