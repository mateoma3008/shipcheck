# Arquitectura de shipcheck

## Qué hace

Revisa una carpeta de código justo antes de hacerla pública y dice, en español llano, qué hay que arreglar. Responde a una pregunta: **«si pulso "Make public" ahora, ¿qué se va a ver que no debería verse?»**

## Principios

1. **Sin dependencias.** Solo Python (3.9 o posterior) y, si la carpeta es un repo, `git`. Nada que instalar ni que se rompa.
2. **Solo lee.** No modifica archivos, no toca el historial y no se conecta a internet.
3. **Nunca enseña el dato entero.** Lo que encuentra se muestra tapado: la salida puede acabar en un log público de CI.
4. **Cada aviso trae el porqué y el arreglo.** Quien lo usa no tiene que saber de seguridad.
5. **Pocos falsos avisos antes que cobertura total.** Para una auditoría a fondo ya existen gitleaks y trufflehog; esto es el repaso de antes de salir de casa.

## Flujo

```
cli.main()
  └─ checks.run(ruta)
       ├─ checks.list_files()      qué archivos se publicarían
       ├─ check_filenames()        archivos que no deberían estar (.env, claves…)
       ├─ check_contents()         línea a línea, con rules.scan_line()
       ├─ check_basics()           README, licencia, .gitignore, archivos enormes
       └─ check_history()          correos de los commits, claves y archivos borrados
  └─ report.render_text() o render_json()
  └─ código de salida: 0 limpio · 1 hay algo que bloquea · 2 revisión incompleta o error de uso
```

## Módulos

| Archivo | Responsabilidad |
|---|---|
| `shipcheck/rules.py` | Las reglas (expresión regular, gravedad, porqué y arreglo), los validadores (DNI, IBAN, entropía, valores de ejemplo) y cómo se tapa cada dato |
| `shipcheck/gitutil.py` | Todas las llamadas a `git`, en un solo sitio y con opciones seguras |
| `shipcheck/checks.py` | Las cuatro comprobaciones y `run()`, que las junta |
| `shipcheck/report.py` | Salida en texto y en JSON |
| `shipcheck/cli.py` | Argumentos y código de salida |
| `skills/revisar-repo-antes-de-publicar/` | La skill que usan Claude Code y Codex, y `run.py`, que lanza el paquete incluido en el plugin |
| `.claude-plugin/`, `plugin.json`, `.agents/plugins/` | Los manifiestos: la carpeta `.claude-plugin` es de Claude Code; lo demás, de Codex |

El repo entero es el plugin, así que hay una sola copia del código y de la skill para los dos agentes. La skill usa `run.py` y no `python3 -m shipcheck` porque `-m` busca primero en la carpeta actual, que es la del repo que se revisa. Se llama `revisar-repo-antes-de-publicar` porque Codex enseña al modelo el nombre de las skills, no su descripción.

## Qué archivos se miran

- **Si es la raíz de un repo de git** (tiene su propia carpeta `.git`): lo que devuelve `git ls-files --cached --others --exclude-standard`, es decir, lo ya añadido más lo nuevo que no está en `.gitignore`. Es lo que subiría un `git add .`. El historial se mira en todas las ramas (`--all`), porque al publicar se suelen subir todas.
- **Si no lo es** (carpeta suelta, subcarpeta de un repo, worktree o un archivo `.git` que apunta a otro sitio): sus archivos, saltando `.git`, `node_modules`, entornos virtuales y carpetas de compilación, sin tener en cuenta `.gitignore` y sin historial. Se avisa en la salida y, si había un `.git`, la revisión cuenta como incompleta. Es deliberado: seguir un `.git` ajeno haría leer y enseñar un repo distinto del que se pidió revisar.
- **Lo que git tiene guardado** también se mira si no coincide con el disco: una clave añadida con `git add` y borrada después del archivo se publicaría en el siguiente commit.
- Se saltan los binarios, los enlaces simbólicos (también los archivos que cuelgan de una carpeta enlazada hacia fuera) y los archivos de bloqueo de dependencias (`package-lock.json` y similares), que solo dan falsos avisos. Los archivos UTF-16 (lo que guarda PowerShell) sí se leen, también sin su marca inicial: un archivo con nulos solo cuenta como binario si además lleva muchos caracteres de control.
- De un archivo de texto se miran los primeros 5 MB. Si hay más, sale un aviso con su nombre.
- `.shipcheckignore` (un patrón por línea, estilo `*.md` o `tests/`) excluye rutas tanto de los archivos como del historial. La salida dice siempre cuántos archivos ha excluido.

## Las tres gravedades

| Gravedad | Significa | Ejemplos |
|---|---|---|
| **bloquea** | No lo publiques así | Clave real, `.env`, clave privada, clave en el historial |
| **revisa** | Puede estar bien, pero decide tú | Correos, teléfonos, DNI, rutas con tu usuario, tu correo en los commits |
| **mejora** | No es peligroso, pero el repo queda mejor | Falta README, licencia o `.gitignore` |

Solo **bloquea** hace que salga `1` (con `--strict`, también **revisa**).

Si algo impide mirarlo todo (git falla, el clon es superficial, el `.git` es prestado, falta permiso para leer un archivo o `.shipcheckignore` lo excluye todo), la salida dice «Revisión incompleta» y el código es `2`. Nunca «Listo para publicar».

## Reglas de contenido

Cada regla es un `Rule` con: código, gravedad, título, expresión regular, grupo que contiene el dato, validador opcional, porqué y arreglo.

- **Claves con formato conocido** (`_SERVICES` y las reglas con nombre propio): se reconocen por su prefijo, con muy pocos falsos avisos.
- **Cadenas de conexión** (`Server=…;Password=…`, `AccountKey=…`, `jdbc:…&password=…`): bloquean, igual que una URL con contraseña. Si el servidor de esa conexión es `localhost`, solo es un aviso de «revisa»; otro `localhost` en la misma línea no cuenta.
- **Tokens de Supabase**: se lee el rol que llevan dentro. `service_role` bloquea; `anon` es pública por diseño y no avisa. Tampoco `sb_publishable_`, `pk_live_` y `pk_test_` (Stripe, Clerk), `phc_` (PostHog) ni lo que se llame `SITE_KEY` o `PUBLIC_KEY`.
- **Clave genérica** (`password = "..."`, `API_KEY=...`, `docker run -e API_KEY=...`, `process.env.API_KEY || "..."`): un nombre que contiene `password`, `pass`, `secret`, `token`, `api_key`, `_key`… y, justo al lado, un valor con pinta de clave. Son dos patrones, con comillas y sin ellas. Solo salta si el valor mezcla letras y números con entropía alta (parece aleatorio), no es una ristra de palabras (`color-brand-500`) y no es un valor de ejemplo ni una referencia (`process.env…`).
- **Valores de ejemplo**: en la regla genérica se descarta lo que contenga `example`, `your`, `xxxx`, `changeme`, `fake`, `dummy`, `123456`, `<...>` o `${...}`, entre otros. En las claves con formato conocido, solo los ejemplos evidentes (`EXAMPLE`, `xxxxxx`) y lo que no parece aleatorio. En las URL y cadenas de conexión, las contraseñas de tutorial (`postgres:postgres`, `[YOUR-PASSWORD]`, `$VARIABLE`) y los servidores que acaban en `example` o `ejemplo` más una terminación (`db.example.com`, `ejemplo.es`). Una contraseña como `Password2024!` solo cuenta como ejemplo si el servidor es local o no tiene dominio.
- **Datos personales**: correos (se excluyen `noreply` y dominios de ejemplo), teléfonos españoles o con prefijo internacional, DNI y NIE (con la letra comprobada), IBAN español (con el dígito de control comprobado) y rutas tipo `/Users/nombre`.

Las reglas se aplican en orden y cada trozo de línea es de la primera que lo reclama: una clave de Stripe dentro de `api_key = "..."` da un solo aviso, y la contraseña de una URL no se confunde con un correo.

## El historial

Borrar una clave en un commit nuevo no la quita: sigue en el historial. Por eso se mira:

1. **Mensajes de commits y etiquetas, y nombres de ramas y etiquetas**: solo las reglas de claves.
2. **Correos de autor, de quien hizo el commit y de quien creó cada etiqueta**: si no son `noreply`, se avisa con el número de commits.
3. **Claves en líneas añadidas** (`git log -p --unified=0`, incluidas las que entran al resolver un merge): se leen en streaming, sin cargar el historial en memoria. La ruta de cada archivo se toma solo de la cabecera del diff, nunca del contenido, para que una línea que empiece por `++` no esconda lo que viene detrás. Solo se aplican las reglas de claves, no las de datos personales, para no llenar la salida de ruido. Una clave que ya se avisó en los archivos actuales no se repite.
4. **Archivos sensibles que existieron** (`git log --diff-filter=A --name-only --no-renames`): un `.env` o una base de datos borrados siguen siendo descargables.

No se miran el stash ni las notas, que un push normal no sube.

Si `git` falla a mitad, se conserva lo encontrado hasta ahí y la revisión sale como incompleta.

## Seguridad de la propia herramienta

- `git` se llama siempre con lista de argumentos, nunca a través de una shell.
- Se desactivan `core.fsmonitor`, los diffs externos, `textconv`, la verificación de firmas (`log.showSignature`), los diffs de submódulos y la descarga perezosa de clones parciales: son las formas conocidas en que el `.git/config` de un repo ajeno puede ejecutar programas al leerlo. Hay tests que lo comprueban con repos trampa.
- Tampoco pueden esconder historial: se ignoran `git replace`, los «grafts», el `commit-graph`, `log.showRoot` y los atributos `binary` y `-diff`. Las variables `GIT_*` heredadas se quitan.
- `git` se busca en las rutas absolutas del `PATH`, nunca en la carpeta que se revisa, y se corta si pasa 10 minutos sin dar ninguna respuesta. El tiempo que shipcheck tarda en revisar lo leído no cuenta.
- No se siguen enlaces simbólicos ni un `.git` que lea de otro sitio (redirigido, con enlaces dentro, `commondir` o `alternates`): se acabaría enseñando otro repo.
- Cada regla de claves lleva en `needs` los textos sin los que no puede saltar (`akia`, `://`, `token`…). Buscarlos cuesta mucho menos que la expresión regular, y es lo que hace soportable un historial con JavaScript minificado en cada despliegue.
- Las líneas de más de 20.000 caracteres se miran por trozos y hasta 5 MB (si hay más, se avisa), y se saltan los tramos de base64 seguido (las imágenes de un notebook), para que un archivo minificado o una línea de cientos de megas no disparen el tiempo ni la memoria.
- La salida (texto y JSON) solo contiene el dato tapado: de una clave con prefijo conocido, el principio y la longitud (`sk_liv… (32 caracteres)`); de una contraseña, solo la primera letra. Es así también cuando está en el nombre de un archivo. Del JSON se quita la ruta de la carpeta. La huella que se usa para no repetir avisos es un hash y no sale del proceso.
- En la salida de texto, los caracteres de control e invisibles se sustituyen por `?`, y se separan `::` y `##[`: un archivo con un salto de línea en el nombre no puede pintar un «✔ Listo para publicar» falso ni órdenes para GitHub Actions.

## Límites conocidos

- No sustituye a gitleaks ni a trufflehog: tiene unas decenas de formatos de clave, no cientos, y no comprueba si una clave sigue activa.
- El DNI y el IBAN son solo los españoles; los teléfonos, españoles o con prefijo internacional.
- El tiempo de mirar el historial crece con su tamaño: un historial hostil de gigas tardará minutos.
- No lee dentro de binarios, PDF ni imágenes, ni los archivos de bloqueo.
- En repos con decenas de miles de commits, mirar el historial tarda (el de Homebrew, con 54.000, algo más de 1 minuto); `--no-history` lo salta.
- `.shipcheckignore` funciona por ruta, no por línea.

## Tests

`python3 -m unittest discover -s tests -t .`. Sin dependencias. Los tests de integración crean repos de git temporales. Las claves falsas se montan por trozos en tiempo de ejecución, para que el propio repo no contenga nada con forma de clave. `tests/test_regressions.py` guarda un caso por cada fallo que encontraron las revisiones de seguridad y de calidad.
