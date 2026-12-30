# shipcheck

**Revisa tu repo antes de hacerlo público.** Un comando te dice qué se va a ver que no debería verse: claves, archivos `.env`, teléfonos y correos de clientes, rutas con tu nombre de usuario y, en el historial de git (todas las versiones guardadas del proyecto), claves que ya borraste y tu correo personal. Cada aviso viene con el porqué y con cómo arreglarlo, en español y sin jerga.

Funciona dentro de **Claude Code** y de **Codex**, o solo, desde la terminal. Sin dependencias: Python 3.9 o posterior y `git` 2.31 o posterior. No modifica nada y no se conecta a internet. Probado en macOS, Linux y Windows.

## Úsalo con Claude Code o con Codex

Se instala como plugin y trae el programa dentro: no hay que instalar nada más. Después, pregunta «¿puedo publicar este repo?» y el agente pasa la revisión, te explica lo que sale y te ayuda a arreglarlo. No reescribe el historial ni borra nada sin preguntarte.

**Claude Code** (en la terminal):

```bash
claude plugin marketplace add mateoma3008/shipcheck
claude plugin install shipcheck@shipcheck
```

O, dentro de una sesión, en un paso: `/plugin install shipcheck --marketplace mateoma3008/shipcheck`. Para lanzarlo a mano: `/shipcheck:revisar-repo-antes-de-publicar`.

**Codex** (en la terminal; luego abre una sesión nueva):

```bash
codex plugin marketplace add mateoma3008/shipcheck
codex plugin add shipcheck@shipcheck
```

Para lanzarlo a mano, escribe `$` y elige `revisar-repo-antes-de-publicar`.

## Úsalo sin ningún agente

```bash
git clone https://github.com/mateoma3008/shipcheck.git
cd shipcheck
python3 -m shipcheck /ruta/a/tu/proyecto
```

En Windows, escribe `python` o `py` en vez de `python3`. Verás algo así (recortado: debajo salen también las mejoras opcionales):

```text
shipcheck · mi-proyecto · 3 archivos · 1 commit

✖ BLOQUEA (2) · no lo publiques así

  Archivo .env (o .dev.vars)
    .env
    Por qué: Ahí viven tus claves. Si se sube, se suben todas a la vez.
    Arreglo: Añade «.env» a .gitignore y, si ya estaba añadido, quítalo con «git rm --cached .env». Para enseñar qué variables hacen falta, sube un .env.example sin valores.

  Clave secreta de Stripe (modo real)
    src/pagos.js:2   sk_liv… (32 caracteres)
    Por qué: Permite ver a tus clientes, devolver pagos y mover dinero en tu cuenta.
    Arreglo: Revócala en el panel de Stripe → Desarrolladores → Claves de API y crea otra.

● REVISA (2) · puede estar bien, pero decide tú

  Correo personal en los commits
    m***@gmail.com · en 1 commit
    Por qué: Cada commit lleva el correo de quien lo hizo, y al publicar el repo lo puede ver cualquiera.
    Arreglo: Para los próximos commits: en GitHub → Settings → Emails, activa «Keep my email addresses private» y pon ese correo con «git config user.email». Para los commits ya hechos hay que reescribir el historial o publicar desde un repo nuevo.

  Número de teléfono
    README.md:4   …78
    Por qué: Un teléfono en un repo público acaba en listas de spam y de estafas.
    Arreglo: Quítalo. Si es de un cliente o de otra persona, no debería estar en un repo público.

✖ No lo publiques todavía: 2 cosas lo bloquean.
```

Las claves y los datos personales salen siempre tapados, también si están en el nombre de un archivo. El resto de nombres de archivo sí se ve: tenlo en cuenta antes de pegar la salida en un sitio público.

Para escribir `shipcheck` desde cualquier carpeta, instálalo con [pipx](https://pipx.pypa.io) (un instalador de programas hechos en Python):

```bash
pipx install git+https://github.com/mateoma3008/shipcheck.git
```

**Ojo:** el paquete `shipcheck` de PyPI y el de npm son de otras personas. No uses `pipx install shipcheck` a secas.

## Qué mira

| Gravedad | Qué significa | Qué busca |
|---|---|---|
| **Bloquea** | No lo publiques así | Claves de Anthropic, OpenAI, OpenRouter, Google, Groq, xAI, Perplexity, ElevenLabs, Replicate, Hugging Face, Supabase, Vercel, Cloudflare, AWS, Stripe, GitHub, GitLab, npm, PyPI, Resend, SendGrid, Slack, Discord, Telegram, Notion y Linear; claves privadas y de carteras de criptomonedas; direcciones y cadenas de conexión con la contraseña dentro (`postgres://usuario:contraseña@servidor`, `Server=…;Password=…`), salvo las de `localhost`, que solo avisan, y las de ejemplo; archivos `.env`, certificados y credenciales; todo lo anterior también en el **historial de git**, en los mensajes de commits y etiquetas y en los nombres de las ramas, aunque ya lo hayas borrado |
| **Revisa** | Puede estar bien, pero decide tú | Correos, teléfonos, DNI y NIE, IBAN, rutas tipo `/Users/tu-nombre`, correos personales en los commits, bases de datos, historiales de comandos o de agentes, contraseñas y claves escritas en el código o en algunas órdenes de terminal (`export X=…`, `docker run -e X=…`, `--token …`, `curl -u`), contraseñas de `localhost`, tokens JWT, claves de prueba de Stripe, archivos de texto de más de 5 MB (solo mira el principio) y archivos de más de 50 MB |
| **Mejora** | No es peligroso, pero el repo queda mejor | Falta el README, la licencia o el `.gitignore` |

Solo mira lo que se publicaría: si la carpeta es la raíz de un repo de git, respeta tu `.gitignore` y mira todas las ramas y etiquetas del historial. Si no lo es (una carpeta suelta o una subcarpeta de un repo), mira los archivos sin tener en cuenta `.gitignore` (menos `node_modules`, `dist`, `build` y similares), y te lo avisa.

Si no puede mirarlo todo (un clon sin el historial entero, un worktree, un repo dañado, un archivo sin permiso de lectura), no lo da por bueno: sale «Revisión incompleta» y te dice qué hacer.

## Opciones

```text
shipcheck [carpeta] [--json] [--no-history] [--strict] [--no-color]
```

| Opción | Para qué |
|---|---|
| `--json` | Salida en JSON, para usarla desde un script |
| `--no-history` | No mirar el historial de git (más rápido en repos enormes) |
| `--strict` | Fallar también con los avisos de «revisa» |
| `--no-color` | Sin colores (también respeta la variable `NO_COLOR`) |

Código de salida: `0` si nada lo bloquea, `1` si hay algo que bloquea y `2` si no se ha podido revisar entero, la carpeta no existe o el comando está mal escrito.

## Ignorar falsos avisos

Crea un archivo `.shipcheckignore` en la raíz, con un patrón por línea:

```text
# datos de prueba
tests/
*.snap
docs/ejemplo.md
```

Se aplica a los archivos y al historial. Ignora archivos enteros, no líneas sueltas, y no es un `.gitignore`: no admite `!`. La salida dice siempre cuántos archivos se han ignorado, para que un `*` puesto por error (o a propósito, en un pull request ajeno) no pase desapercibido.

## Usarlo en GitHub Actions

Para que falle un pull request que meta una clave, crea el archivo `.github/workflows/shipcheck.yml`:

```yaml
name: shipcheck
on: [pull_request]
permissions:
  contents: read
jobs:
  shipcheck:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0 # para que vea el historial entero
          persist-credentials: false
      - uses: actions/setup-python@v7
        with:
          python-version: "3.13"
      - run: pip install git+https://github.com/mateoma3008/shipcheck.git
      - run: shipcheck .
```

Mientras quede una clave en el historial, fallará en todos los pull requests: hay que limpiarlo primero.

## Lo que no hace

- **No sustituye a [gitleaks](https://github.com/gitleaks/gitleaks) ni a [trufflehog](https://github.com/trufflesecurity/trufflehog).** Conoce unas decenas de formatos de clave, no cientos, y no comprueba si una clave sigue activa. Es el repaso de antes de publicar, no una auditoría.
- **«Listo para publicar» no es una garantía**: quiere decir que no ha encontrado nada de lo que sabe buscar. Una clave sin un formato conocido solo se detecta por el nombre que lleva al lado (`password`, `token`, `secret`, `api_key`…) y por la pinta del valor. La misma clave en `x = "..."` no avisa.
- No arregla nada por ti ni reescribe el historial: te dice cómo hacerlo.
- El DNI y el IBAN son los españoles; los teléfonos, españoles o con prefijo internacional.
- **Solo ve tu copia.** Si el repo ya está en GitHub en privado, allí puede haber ramas, pull requests o commits viejos que tu carpeta no tiene.
- No lee dentro de imágenes, PDF ni otros binarios, ni los archivos de bloqueo de dependencias (`package-lock.json`, `poetry.lock` y similares).
- En el historial busca claves, archivos sensibles y el correo de quien hizo cada commit; no teléfonos ni correos de clientes, ni los de un `Co-authored-by`. No mira el stash ni las notas de git, que un push normal no sube.
- Las contraseñas genéricas (`password = "..."`) solo saltan si tienen 12 caracteres o más, mezclan letras y números y parecen aleatorias: `perrito23` no avisa. Si contienen `123456`, `fake` o `your`, se toman por un ejemplo.
- No ve claves codificadas en base64, partidas en trozos ni con el nombre en una línea y el valor en otra. Tampoco una contraseña pegada a la opción, como en `mysql -pCONTRASEÑA`.
- Está pensado para revisar **tu** repo. Lee repos ajenos sin ejecutar nada de su configuración (hay tests de ello), pero no es una caja fuerte: para analizar código que no es tuyo, hazlo en un contenedor. Y no lances `python3 -m shipcheck` desde dentro de un repo ajeno: Python podría ejecutar código que hubiera allí. Usa el plugin o el comando instalado.

## Cómo está hecho

Está explicado en [ARQUITECTURA.md](ARQUITECTURA.md). Para proponer una regla nueva o arreglar un falso aviso, mira [CONTRIBUTING.md](CONTRIBUTING.md).

## Licencia

[MIT](LICENSE). Hecho por Mateo Martínez.
