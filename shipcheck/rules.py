"""Reglas: qué se busca en cada línea, por qué importa y cómo se tapa al enseñarlo."""
from __future__ import annotations

import base64
import hashlib
import json
import math
import re
from dataclasses import dataclass
from typing import Callable, Iterator, List, Optional, Sequence, Tuple

BLOCK, REVIEW, IMPROVE = "bloquea", "revisa", "mejora"
SEVERITIES = (BLOCK, REVIEW, IMPROVE)

# Las líneas más largas se miran por trozos (en los archivos) o se recortan (en el historial),
# para que un archivo minificado no dispare las expresiones regulares.
MAX_LINE = 5000

ROTATE = (
    "Dala por perdida: revócala en el panel del servicio, crea otra y léela de una "
    "variable de entorno (por ejemplo, de un archivo .env que esté en .gitignore)."
)


@dataclass(frozen=True)
class Rule:
    code: str
    severity: str
    title: str
    pattern: "re.Pattern[str]"
    why: str
    fix: str
    kind: str = "secret"  # "secret" o "personal"
    group: int = 0  # grupo de la expresión regular que contiene el dato
    validate: Optional[Callable[["re.Match[str]"], bool]] = None


@dataclass(frozen=True)
class Hit:
    rule: Rule
    raw: str

    @property
    def redacted(self) -> str:
        return redact(self.rule, self.raw)

    @property
    def key(self) -> str:
        """Huella para no repetir el mismo dato. No sale nunca del proceso."""
        return hashlib.sha256(f"{self.rule.code}\0{self.raw}".encode()).hexdigest()


# --- validadores -----------------------------------------------------------
# Cada validador recibe la coincidencia entera y dice si es un dato de verdad.

_PLACEHOLDER = re.compile(
    r"(?i)example|ejemplo|placeholder|change[_-]?me|your|tu[_-]|xxxx|\*{4}|\.{3}|[<>]|\$\{|\{\{"
    r"|dummy|fake|000000|123456|a-z"
)
_OBVIOUS_EXAMPLE = re.compile(r"(?i)example|ejemplo|x{6,}|0{8,}")
_PLACEHOLDER_WORDS = {"password", "pass", "passwd", "pwd", "secret", "contraseña", "token", "user"}


def looks_like_placeholder(value: str) -> bool:
    """Valores de ejemplo de la documentación: no son una fuga."""
    if value.lower() in _PLACEHOLDER_WORDS or len(set(value)) <= 2:
        return True
    return bool(_PLACEHOLDER.search(value))


def entropy(value: str) -> float:
    """Entropía de Shannon por carácter: alta en cadenas aleatorias, baja en palabras."""
    if not value:
        return 0.0
    counts = {c: value.count(c) for c in set(value)}
    return -sum(n / len(value) * math.log2(n / len(value)) for n in counts.values())


_WORD_PART = re.compile(r"[A-Z]?[a-zá-ú]*\d{0,4}|[A-Z]*\d{0,4}")


def _only_words(value: str) -> bool:
    return all(_WORD_PART.fullmatch(part) for part in re.split(r"[-_.:/]", value))


def looks_random(value: str, min_entropy: float = 3.5) -> bool:
    """Mezcla letras y números y no es una ristra de palabras («color-brand-500»)."""
    if "://" in value or _only_words(value):
        return False
    mixed = any(c.isdigit() for c in value) and any(c.isalpha() for c in value)
    return mixed and entropy(value) >= min_entropy


def _known_key(match: "re.Match[str]") -> bool:
    """Claves con prefijo propio: solo se descartan los ejemplos evidentes."""
    return not _OBVIOUS_EXAMPLE.search(match.group(0))


def _openai_key(match: "re.Match[str]") -> bool:
    # «sk-spinner-wave-bounce-…» es una clase de CSS, no una clave.
    return _known_key(match) and looks_random(match.group(0))


def _service_key(match: "re.Match[str]") -> bool:
    # El prefijo ya dice mucho: basta con que el resto no sea «tu-clave-aqui».
    # No se exige un número: los tokens de Hugging Face son solo letras.
    value = match.group(0)
    return _known_key(match) and not _only_words(value) and entropy(value) >= 3.0


# Referencias al entorno, rutas y direcciones de contratos (0x + 40): no son el secreto.
_NOT_A_VALUE = re.compile(r"(?i)env\(|process\.env|import\.meta|os\.|~?/|0x[a-f0-9]{40}$")


def _generic_key(match: "re.Match[str]") -> bool:
    value = match.group(1)
    return not _NOT_A_VALUE.match(value) and not looks_like_placeholder(value) and looks_random(value)


_EXAMPLE_PASSWORD = re.compile(
    r"(?i)[$<\[{]|#\{|%[sd(]|\d{2,5}[,;)]"  # una variable, un hueco por rellenar, o un puerto y no una contraseña
    r"|.*(?:example|ejemplo|change[_-]?me|your|xxxx|\*{3}|dummy|fake|passwo|passwd|contrase)|tu[_-]|clave$"
)
_EXAMPLE_HOST = re.compile(r"(?i)(?:.*\.)?(?:example|ejemplo)(?:\.\w+)?$")


def _url_password(match: "re.Match[str]") -> bool:
    user, password = match.group(1), match.group(2)
    if password == user or password.lower() in _PLACEHOLDER_WORDS:
        return False  # postgres:postgres, root:root, user:password: lo de los tutoriales
    return not (_EXAMPLE_PASSWORD.match(password) or _EXAMPLE_HOST.match(match.group(3)))


def _connection_password(match: "re.Match[str]") -> bool:
    password = match.group(1)
    before = match.group(0)[: match.start(1) - match.start()].lower()
    return not (
        password.lower() in before  # «User Id=postgres;Password=postgres»
        or "devstoreaccount" in before  # la clave pública del emulador de Azure
        or password.lower() in _PLACEHOLDER_WORDS
        or _EXAMPLE_PASSWORD.match(password)
        or re.search(r"[()]|^[A-Za-z_]+\.[A-Za-z_.]+$", password)  # código: «pwd=process.cwd()», «this.pass»
    )


def _aws_secret(match: "re.Match[str]") -> bool:
    return _known_key(match) and looks_random(match.group(1))


def _jwt_payload(match: "re.Match[str]") -> dict:
    part = match.group(0).split(".")[1]
    try:
        payload = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    except (ValueError, RecursionError):
        return {}
    return payload if isinstance(payload, dict) else {}


def _service_role(match: "re.Match[str]") -> bool:
    payload = _jwt_payload(match)
    return payload.get("role") == "service_role" and payload.get("iss") != "supabase-demo"


def _private_jwt(match: "re.Match[str]") -> bool:
    # La clave «anon» de Supabase es pública por diseño, y las de «supabase-demo» son las de su documentación.
    payload = _jwt_payload(match)
    return _known_key(match) and payload.get("role") != "anon" and payload.get("iss") != "supabase-demo"


_DNI_LETTERS = "TRWAGMYFPDXBNJZSQVHLCKE"


def valid_dni(value: str) -> bool:
    """DNI o NIE con la letra de control correcta."""
    value = value.upper()
    number = value[:-1]
    if number[0] in "XYZ":
        number = str("XYZ".index(number[0])) + number[1:]
    return number.isdigit() and _DNI_LETTERS[int(number) % 23] == value[-1]


def valid_iban(value: str) -> bool:
    """IBAN con los dígitos de control correctos (módulo 97)."""
    compact = re.sub(r"\s", "", value).upper()
    rearranged = compact[4:] + compact[:4]
    digits = "".join(str(int(c, 36)) for c in rearranged)
    return int(digits) % 97 == 1


def _phone(match: "re.Match[str]") -> bool:
    if re.search(r"555[ -]?01\d\d$", match.group(0)):
        return False  # los números de las películas: reservados para ejemplos
    # «600 300 300» suele ser una medida de CSS, no un teléfono.
    groups = match.group(0).lstrip("+").split()
    return not (len(groups) == 3 and all(group.endswith("0") for group in groups))


_GENERIC_USERS = {
    "shared", "user", "username", "usuario", "you", "yourname", "tu-usuario", "tu_usuario",
    "tu-nombre", "tu_nombre", "runner", "me", "name", "nombre", "public", "default", "ubuntu",
    "root", "admin", "app", "node", "vscode", "codespace", "xxx", "pi", "vagrant", "git", "www",
    "deploy", "docker", "ec2-user", "deno", "nextjs", "coder", "hello", "linuxbrew", "foo", "test", "myuser", "...",
}


def _real_user(match: "re.Match[str]") -> bool:
    return match.group(1).lower() not in _GENERIC_USERS


_NOT_EMAIL_TLDS = {
    "png", "jpg", "jpeg", "gif", "svg", "webp", "avif", "ico", "pdf", "css", "js", "ts", "json",
    "md", "py", "html", "woff", "woff2", "ttf",
}
_EXAMPLE_DOMAINS = (
    "example.com", "example.org", "example.net", "ejemplo.com", "ejemplo.es", "test.com", "email.com",
    "dominio.com", "tudominio.com", "yourdomain.com", "domain.com",
    "example", "test", "invalid", "localhost",  # terminaciones reservadas para ejemplos
)
_COMMON_PROVIDERS = {
    "gmail.com", "googlemail.com", "outlook.com", "outlook.es", "hotmail.com", "hotmail.es", "live.com",
    "yahoo.com", "yahoo.es", "icloud.com", "me.com", "proton.me", "protonmail.com",
}


def is_public_email(email: str) -> bool:
    """Correos que no identifican a nadie: noreply, de ejemplo o técnicos."""
    local, _, domain = email.lower().partition("@")
    return (
        "noreply" in email.lower()
        or "no-reply" in local
        or local == "git"
        or any(domain == d or domain.endswith("." + d) for d in _EXAMPLE_DOMAINS)
        or domain.rsplit(".", 1)[-1] in _NOT_EMAIL_TLDS
        or bool(re.match(r"\d+x\.", domain))  # logo@2x.algo
    )


def _personal_email(match: "re.Match[str]") -> bool:
    return not is_public_email(match.group(0))


def redact_email(email: str) -> str:
    local, _, domain = email.partition("@")
    if domain.lower() not in _COMMON_PROVIDERS:  # un dominio propio también dice quién es
        domain = "***" + (f".{domain.rsplit('.', 1)[-1]}" if "." in domain else "")
    return f"{local[:1] if len(local) > 3 else ''}***@{domain}"


# --- reglas ----------------------------------------------------------------

def _r(pattern: str) -> "re.Pattern[str]":
    return re.compile(pattern)


_JWT = _r(r"(?<![A-Za-z0-9])eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")
# «ñ» puede venir como «n» con tilde aparte (macOS) o ilegible (un archivo en Windows-1252).
_CONTRASENA = "contrase(?:ñ|n\u0303?|\ufffd)a"
_SECRET_NAME = (
    rf"[\w.-]{{0,40}}(?:password|passwd|{_CONTRASENA}|secret|token(?!iz)|api[_-]?key|access[_-]?key|private[_-]?key)\w{{0,40}}"
)
_GENERIC_WHY = "Parece un valor secreto real, no uno de ejemplo."
_GENERIC_FIX = (
    "Si lo es, cámbialo y léelo de una variable de entorno. Si no, añade el archivo a .shipcheckignore."
)
_PHONE_WHY = "Un teléfono en un repo público acaba en listas de spam y de estafas."
_PHONE_FIX = "Quítalo. Si es de un cliente o de otra persona, no debería estar en un repo público."

# (servicio, patrón). Los formatos salen de la documentación de cada servicio o, si no los publica,
# de las reglas de gitleaks y trufflehog.
_SERVICES = (
    ("Supabase", r"sb_secret_[\w-]{20,}|sbp_[a-f0-9]{40}"),
    ("Vercel", r"vc[pikar]_[A-Za-z0-9]{24,}"),
    ("Cloudflare", r"cf(?:k|ut|at|ast)_[A-Za-z0-9]{40,}"),
    ("Resend", r"re_[A-Za-z0-9]{8}_[A-Za-z0-9]{24}"),
    ("Groq", r"gsk_[A-Za-z0-9]{52}"),
    ("Hugging Face", r"hf_[A-Za-z0-9]{34}"),
    ("Replicate", r"r8_[\w-]{37}"),
    ("ElevenLabs", r"sk_[a-f0-9]{48}"),
    ("OpenRouter", r"sk-or-(?:v1-)?[A-Za-z0-9]{32,}"),
    ("Google (Gemini u OAuth)", r"AQ\.Ab[\w-]{30,}|GOCSPX-[\w-]{28}"),
    ("xAI", r"xai-\w{80}"),
    ("Perplexity", r"pplx-[A-Za-z0-9]{48}"),
    ("npm", r"npm_[A-Za-z0-9]{36}"),
    ("PyPI", r"pypi-[\w-]{85,}"),
    ("SendGrid", r"SG\.[\w-]{20,24}\.[\w-]{39,50}"),
    ("GitLab", r"glpat-[\w-]{20,}"),
    ("Notion", r"ntn_[A-Za-z0-9]{40,}"),
    ("Linear", r"lin_api_[A-Za-z0-9]{40}"),
    ("Discord (bot)", r"(?<![_.-])[MNO][\w-]{23,27}\.[\w-]{6}\.[\w-]{27,}"),
)
_SERVICE_RULES = tuple(
    Rule(
        "clave-servicio", BLOCK, f"Clave de {name}",
        _r(rf"(?<![A-Za-z0-9])(?:{pattern})(?![A-Za-z0-9])"),
        "Quien la tenga puede usar tu cuenta, gastar tu saldo o leer tus datos.",
        ROTATE, validate=_service_key,
    )
    for name, pattern in _SERVICES
)

RULES: Sequence[Rule] = (
    Rule(
        "clave-privada", BLOCK, "Clave privada",
        # Seguida de fin de línea, de «\n» (como en un JSON de cuenta de servicio) o de la propia clave en
        # base64, no solo de unas comillas: así no salta con el código que solo busca esa cabecera.
        _r(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY(?: BLOCK)?-----"
           r"(?=\s*$|\\+[nr]|[\s\"',]{0,9}(?:M[A-P]|b3Bl)[A-Za-z0-9+/]{12})"),
        "Con ella se puede entrar en tus servidores o firmar como si fueras tú.",
        "Saca el archivo del repo, genera un par de claves nuevo y cambia la clave pública donde la uses.",
    ),
    Rule(
        "clave-aws", BLOCK, "Clave de acceso de AWS",
        _r(r"(?<![A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9])"),
        "Hay bots que rastrean GitHub buscándolas y montan servidores a tu cargo en minutos.",
        ROTATE, validate=_known_key,
    ),
    Rule(
        "clave-aws", BLOCK, "Clave secreta de AWS",
        _r(r"(?i)(?:aws_?secret\w{0,20}|secret_?access_?key)\\?[\"']?\s{0,9}(?:=>|[:=])\s{0,9}\\?[\"']?"
           r"([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])"),
        "Hay bots que rastrean GitHub buscándolas y montan servidores a tu cargo en minutos.",
        ROTATE, group=1, validate=_aws_secret,
    ),
    Rule(
        "token-github", BLOCK, "Token de GitHub",
        _r(r"(?<![A-Za-z0-9])(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})(?![A-Za-z0-9])"),
        "Da acceso a tus repos, también a los privados.",
        "Revócalo en GitHub → Settings → Developer settings → Personal access tokens y crea otro.",
        validate=_known_key,
    ),
    Rule(
        "clave-anthropic", BLOCK, "Clave de API de Anthropic",
        _r(r"(?<![A-Za-z0-9])sk-ant-[A-Za-z0-9_-]{20,}"),
        "Cualquiera puede gastar tu saldo de la API con ella.",
        ROTATE, validate=_service_key,
    ),
    *_SERVICE_RULES,
    Rule(
        "clave-openai", BLOCK, "Clave de API de OpenAI",
        _r(r"(?<![A-Za-z0-9])sk-(?!ant-|or-)(?:proj-)?[A-Za-z0-9_-]{32,}"),
        "Cualquiera puede gastar tu saldo de la API con ella.",
        ROTATE, validate=_openai_key,
    ),
    Rule(
        "clave-stripe", BLOCK, "Clave secreta de Stripe (modo real)",
        _r(r"(?<![A-Za-z0-9])(?:sk|rk)_live_[A-Za-z0-9]{16,}"),
        "Permite ver a tus clientes, devolver pagos y mover dinero en tu cuenta.",
        "Revócala en el panel de Stripe → Desarrolladores → Claves de API y crea otra.",
        validate=_known_key,
    ),
    Rule(
        "webhook-stripe", BLOCK, "Secreto de webhook de Stripe",
        _r(r"(?<![A-Za-z0-9])whsec_[A-Za-z0-9]{24,}"),
        "Con él se pueden falsificar avisos de pago hacia tu servidor.",
        "Regenera el secreto del webhook en el panel de Stripe.",
        validate=_known_key,
    ),
    Rule(
        "clave-stripe-test", REVIEW, "Clave de Stripe (modo de pruebas)",
        _r(r"(?<![A-Za-z0-9])(?:sk|rk)_test_[A-Za-z0-9]{16,}"),
        "No mueve dinero real, pero deja ver y tocar tus datos de prueba.",
        "Mejor fuera del código: léela de una variable de entorno.",
        validate=_known_key,
    ),
    Rule(
        "clave-google", BLOCK, "Clave de API de Google",
        _r(r"(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{35}(?![\w-])"),
        "Si no está restringida, otros pueden usar servicios de Google a tu cargo.",
        "Si es de Firebase para la web, es pública por diseño: restringe su uso en la consola "
        "de Google Cloud. Si es de otro servicio, bórrala y crea otra.",
        validate=_known_key,
    ),
    Rule(
        "token-slack", BLOCK, "Token de Slack",
        _r(r"(?<![A-Za-z0-9])(?:xox[a-eprs]|xapp)-[A-Za-z0-9-]{10,}"),
        "Permite leer y escribir mensajes en tu espacio de Slack.",
        ROTATE, validate=_service_key,
    ),
    Rule(
        "webhook-chat", BLOCK, "Webhook de Discord o de Slack",
        _r(r"https://(?:discord(?:app)?\.com/api/webhooks/\d{17,20}/[\w-]{60,}"
           r"|hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9+/]{40,})"),
        "Cualquiera que tenga la dirección puede publicar mensajes en tu canal.",
        "Borra el webhook, crea otro y guarda la dirección en una variable de entorno.",
        validate=_known_key,
    ),
    Rule(
        "clave-cartera", BLOCK, "Clave privada de una cartera de criptomonedas",
        _r(r"(?i)private_?key[\"']?\s{0,9}[:=]\s{0,9}[\"']?((?:0x)?[a-f0-9]{64})\b"),
        "Quien la tenga puede vaciar la cartera, y no se puede revocar.",
        "Pasa los fondos a una cartera nueva y no vuelvas a usar esta.",
        group=1, validate=_known_key,
    ),
    Rule(
        "token-registro", BLOCK, "Token de un registro de paquetes",
        _r(r"^\s*(?://\S{1,200}:)?(?:_authToken|_password|_auth)\s{0,9}=\s{0,9}[\"']?([\w+/=.-]{8,})[\"']?\s*$"),
        "Permite publicar paquetes en tu nombre.",
        "Revócalo en el registro (en npm: Access Tokens) y usa «${NPM_TOKEN}» en el .npmrc.",
        group=1, validate=lambda match: not looks_like_placeholder(match.group(1)) and looks_random(match.group(1), 2.5),
    ),
    Rule(
        "token-telegram", BLOCK, "Token de bot de Telegram",
        _r(r"(?:(?<![\w:])|(?<=bot))\d{8,10}:[A-Za-z0-9_-]{35}(?![\w-])"),
        "Quien lo tenga controla tu bot y lee lo que le escriben.",
        "Habla con @BotFather, usa /revoke y guarda el token nuevo en una variable de entorno.",
        validate=_known_key,
    ),
    Rule(
        "url-con-clave", BLOCK, "Dirección con usuario y contraseña",
        _r(r"\b[a-z][a-z0-9+.-]{1,15}://([^\s/:@\"']{0,64}):([^\s/\"']{3,})@([\w.-]+|[\[$%{])"),
        "Es la dirección de tu base de datos o servicio, con la contraseña dentro.",
        "Cambia la contraseña y guarda la dirección en una variable de entorno.",
        group=2, validate=_url_password,
    ),
    Rule(
        "cadena-conexion", BLOCK, "Cadena de conexión con contraseña",
        # «Server=…;User Id=…;Password=…» (.NET, ODBC), «AccountName=…;AccountKey=…» (Azure),
        # «jdbc:…?user=…&password=…» y «host=… user=… password=…» (PostgreSQL).
        _r(r"(?i)\b(?:server|data source|host|accountname|endpoint|user id|uid|user)\s?=(?:[^\"',]|,\d){1,200}?"
           r"[;&\s](?:password|pwd|accountkey|sharedaccesskey)\s?=\s?([^;&\"'`»\s,]{3,})"),
        "Es la dirección de tu base de datos o servicio, con la contraseña dentro.",
        "Cambia la contraseña y guarda la cadena entera en una variable de entorno.",
        group=1, validate=_connection_password,
    ),
    Rule(
        "clave-supabase", BLOCK, "Clave «service_role» de Supabase",
        _JWT,
        "Se salta todas las reglas de seguridad (RLS): con ella se lee y se borra tu base de datos entera.",
        "Cámbiala en Supabase → Project Settings → API Keys y úsala solo en el servidor, "
        "desde una variable de entorno.",
        validate=_service_role,
    ),
    Rule(
        "token-jwt", REVIEW, "Token JWT",
        _JWT,
        "Puede ser una sesión abierta o una clave de servicio.",
        "Si no es de ejemplo, anúlalo y sácalo del código.",
        validate=_private_jwt,
    ),
    Rule(
        "token-peticion", REVIEW, "Token en una cabecera o en una dirección",
        _r(r"(?i)(?:\b(?:bearer|basic)\s{1,9}|[?&](?:api_?key|access_token|token|key)=)([\w.~+/-]{20,}=*)"),
        "Es frecuente en .mcp.json, en ejemplos de curl y en llamadas copiadas del navegador.",
        "Si es real, revócalo y léelo de una variable de entorno.",
        group=1, validate=_generic_key,
    ),
    # Va la última de las claves: las reglas de arriba tienen prioridad sobre el mismo trozo de línea.
    Rule(
        "clave-generica", REVIEW, "Posible contraseña o clave escrita en el código",
        # «\\?» delante de las comillas: así guardan el código los notebooks de Jupyter.
        _r(
            rf"(?i)\b[\w.-]{{0,40}}(?:password|passwd|pwd|{_CONTRASENA}|clave|secret|api[_-]?key|access[_-]?key|token(?!iz))"
            # «: string =» es de TypeScript; «=>» y «define('X', '…')», de PHP; «:=», de Go.
            r"[\w.-]{0,40}\\?[\"']?\s*(?::\s*str(?:ing)?\s*(?==))?(?:=>|:=|[:=]|(?<=[\"']),)\s*\\?[\"'`]([^\"'`\s\\]{12,})\\?[\"'`]"
        ),
        _GENERIC_WHY, _GENERIC_FIX, group=1, validate=_generic_key,
    ),
    # Sin comillas: .env.example, YAML, Dockerfile, scripts de shell. Si acaba en «;» o «,», es código.
    Rule(
        "clave-generica", REVIEW, "Posible contraseña o clave escrita en el código",
        _r(
            rf"(?i)^\s*(?:(?:export\s+|ENV\s+|-\s+)?{_SECRET_NAME}\s{{0,9}}[:=]|ENV\s+{_SECRET_NAME}\s)"
            r"\s{0,9}([^\s\"'#$<{(]{12,})(?<![;,])\s*(?:#.*)?$"
        ),
        _GENERIC_WHY, _GENERIC_FIX, group=1, validate=_generic_key,
    ),
    Rule(
        "correo", REVIEW, "Dirección de correo",
        _r(
            r"(?<![A-Za-z0-9.+-])[A-Za-z0-9][A-Za-z0-9._%+-]{0,63}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*"
            r"\.[A-Za-z]{2,}(?![\w(])"
        ),
        "Al ser público lo recogerán los bots de spam. Si es de otra persona, además no es tuyo para publicarlo.",
        "Quítalo o cámbialo por uno de contacto que no te importe que sea público.",
        kind="personal", validate=_personal_email,
    ),
    Rule(
        "telefono", REVIEW, "Número de teléfono",
        _r(
            r"(?<![\w.+-])(?<!\d )(?:\+34[ -]?[6789]\d{8}"
            r"|(?:\+34[ -]?)?[6789]\d{2}(?:[ -]\d{3}){2}"
            r"|(?:\+34[ -]?)?[6789]\d{2}(?:[ -]\d{2}){3}"
            r"|\+(?!34)\d{1,3}(?:[ -]\d{2,4}){2,4})(?![\w-])(?! \d)"
        ),
        _PHONE_WHY, _PHONE_FIX, kind="personal", validate=_phone,
    ),
    Rule(
        "telefono", REVIEW, "Número de teléfono",
        _r(r"(?i)\b(?:tel|tlf|phone|m[oó]vil|whatsapp)\w{0,8}\W{1,5}([6789]\d{8})(?!\d)"),
        _PHONE_WHY, _PHONE_FIX, kind="personal", group=1,
    ),
    Rule(
        "dni", REVIEW, "DNI o NIE",
        _r(r"(?<![\w-])(?:\d{8}|[XYZxyz]\d{7})[A-Za-z](?![\w-])"),
        "Con un DNI y un nombre se pueden suplantar identidades.",
        "Quítalo del repo.",
        kind="personal", validate=lambda match: valid_dni(match.group(0)),
    ),
    # ponytail: solo IBAN español; para otros países, ampliar el patrón (la validación ya sirve).
    Rule(
        "iban", REVIEW, "Número de cuenta (IBAN)",
        _r(r"\bES\d{2}(?: ?\d{4}){5}\b"),
        "Es un número de cuenta real: sirve para domiciliar recibos a tu nombre.",
        "Quítalo del repo.",
        kind="personal", validate=lambda match: valid_iban(match.group(0)),
    ),
    Rule(
        "ruta-local", REVIEW, "Ruta de tu ordenador",
        _r(r"(?<![\w.])(?:/Users/|/home/|[A-Za-z]:\\{1,2}Users\\{1,2})([A-Za-z0-9._-]+)(?=[/\\])"),
        "Enseña tu nombre de usuario y, además, el código no funcionará en otro ordenador.",
        "Usa rutas relativas o una variable de entorno.",
        kind="personal", group=1, validate=_real_user,
    ),
)


def redact(rule: Rule, raw: str) -> str:
    """Versión que se puede enseñar: lo justo para reconocer el dato, nunca entero."""
    if rule.code == "clave-privada":
        return raw  # la cabecera no es secreta
    if rule.code == "correo":
        return redact_email(raw)
    if rule.code == "ruta-local":
        return f"{raw[:1]}… (nombre de usuario)"
    if rule.kind == "personal":
        return f"…{raw[-2:]}"
    return f"{raw[: min(6, len(raw) // 4)]}… ({len(raw)} caracteres)"


def scan_line(line: str, kinds: Sequence[str] = ("secret", "personal")) -> Iterator[Hit]:
    """Devuelve lo que una línea tiene de publicable por error."""
    line = line[:MAX_LINE]
    taken: List[Tuple[int, int]] = []  # trozos de la línea que ya son de otra regla
    for rule in RULES:
        if rule.kind not in kinds and rule.kind != "secret":
            continue
        for match in rule.pattern.finditer(line):
            start, end = match.span()
            if any(start < other_end and other_start < end for other_start, other_end in taken):
                continue  # p. ej. una clave de Stripe dentro de «api_key = "..."»: un solo aviso
            valid = rule.validate is None or rule.validate(match)
            if valid or rule.code in ("url-con-clave", "token-jwt"):
                # Un ejemplo descartado también reserva su trozo: «pass@example.com» no es un correo.
                taken.append((start, end))
            if valid and rule.kind in kinds:
                yield Hit(rule, match.group(rule.group))


def redact_path(path: str) -> str:
    """Una ruta también puede llevar un dato dentro: «copias/ana@ejemplo.com/.env»."""
    for hit in scan_line(path):
        path = path.replace(hit.raw, hit.redacted)
    return path
