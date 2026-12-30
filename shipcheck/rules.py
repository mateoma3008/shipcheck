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

# Las líneas más largas se miran por trozos de este tamaño, para que un archivo minificado no dispare
# las expresiones regulares.
MAX_LINE = 20_000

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
    # Si la línea (en minúsculas) no lleva ninguno de estos textos, la regla no puede saltar. Buscarlos
    # cuesta mucho menos que la expresión regular: sin ellos, un historial con el JavaScript minificado
    # de cada despliegue tarda cinco veces más.
    needs: Tuple[str, ...] = ()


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
    r"(?i)example|ejemplo|placeholder|change[_-]?me|your|tu[_-]|xxxx|\*{4}|\.{3}|[<>]|[$#]\{|\{\{"
    r"|dummy|fake|000000|123456|a-z"
)
_OBVIOUS_EXAMPLE = re.compile(r"(?i)example|ejemplo|x{6,}|0{8,}")
_PLACEHOLDER_WORDS = {
    "password", "pass", "passwd", "pwd", "secret", "contraseña", "token", "user", "null", "none", "undefined",
    "true", "false",
}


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
    # Una cadena corta no llega a 3,5 aunque sea aleatoria: con 12 caracteres, basta con que se repita uno.
    return mixed and entropy(value) >= min(min_entropy, 0.88 * math.log2(len(value)))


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


# Referencias al entorno, rutas, direcciones de contratos (0x + 40), «data[0].x» y reglas de validación de Laravel.
_NOT_A_VALUE = re.compile(
    r"(?i)env\(|&&|:|sha\d{3}-|process\.env|import\.meta|os\.|~?/|0x[a-f0-9]{40}$|\w+\[\d*\]"
    r"|(?:required|nullable|sometimes)\b|(?:exists|unique|same|different|min|max|size):"
    r"|[A-Za-z_.]+\[[^\]]*\]"  # «tokens[idx1]»
    r"|(?:pk_test|pk_live|sb_publishable|phc)_"  # públicas por diseño: Stripe, Clerk, Supabase y PostHog
)


def _generic_key(match: "re.Match[str]") -> bool:
    value = match.group(1)
    return not _NOT_A_VALUE.match(value) and not looks_like_placeholder(value) and looks_random(value)


# «config.apiKeyV2», «a.b1=c.d2»: nombres de código, con los números solo al final de cada palabra.
_CODE = re.compile(
    r"[A-Za-z_]+\d{0,4}(?:[.=+/:-][A-Za-z_]+\d{0,4})*$|[A-Za-z_][\w.]*\("
    r"|.*(?:&&|\|\||==|=>|!=|\?\.|::|\$\d{1,3}$|\{$)"  # «CancelToken$1» es de los empaquetadores
)


def _bare_key(match: "re.Match[str]") -> bool:
    """Sin comillas podría ser código: se descartan las llamadas y los nombres largos («tokens_1.ServiceTokensV4»)."""
    value = match.group(1)
    called = match.string[match.end():match.end() + 1] == "("
    long_name = len(re.findall("[a-z]{5,}", value)) > 1 and sum(c.isdigit() for c in value) * 6 < len(value)
    if called or long_name or _CODE.match(value) or not _generic_key(match):
        return False
    # Con solo un espacio en medio, únicamente en «--token X», «setx API_KEY X» y «ENV API_KEY X».
    before, middle = match.string[:match.start()], match.string[match.start():match.start(1)]
    return bool(re.search(r"[:=|>]|\s(?:es|is)\s", middle) or re.search(r"(?i)(?:--|\b(?:setx?|env)\s)[\w-]{0,40}$", before))


_EXAMPLE_PASSWORD = re.compile(
    r"(?i)[$<\[{]|#\{|%[sd(]|\d{2,5}[,;)]"  # una variable, un hueco por rellenar, o un puerto y no una contraseña
    r"|.*(?:example|ejemplo|change[_-]?me|your|xxxx|\*{3}|dummy|fake)|tu[_-]|clave$"
    r"|(?:my|mi|the|la|db|user|root|admin|test|some)?[_-]?(?:password|passwd|contrase\S{1,2}a)$"
)
_EXAMPLE_HOST = re.compile(r"(?i)(?:.*\.)?(?:example|ejemplo)(?:\.\w+)?$")
_LOCAL = ("localhost", "127.0.0.1", "0.0.0.0", "::1", "(localdb)")


def _url_password(match: "re.Match[str]") -> bool:
    user, password, host = match.groups()
    if password == user or password.lower() in _PLACEHOLDER_WORDS:
        return False  # postgres:postgres, root:root, user:password: lo de los tutoriales
    if "." not in host and re.search("(?i)passwo|passwd|contrase", password):
        return False  # «mypassword1@localhost», «password123@db»: también
    return not (_EXAMPLE_PASSWORD.match(password) or _EXAMPLE_HOST.match(host))


_HOST_KEY = re.compile(r"(?i)\b(?:server|data source|host|endpoint)\s?=\s?(?:\w+:)?(?://)?([^\s;,&\"'`]+)")


def _servers(match: "re.Match[str]") -> List[str]:
    """Los servidores de esa misma conexión, no los de otra que esté en la misma línea."""
    if match.re.groups == 3:  # postgres://usuario:contraseña@servidor
        return [match.string[match.start(3):match.start(3) + 100]]
    # Lo que sigue a la conexión hasta que se cierran las comillas: «…;Password=…;Server=…».
    after = re.match(r"[^\"'`]{0,200}", match.string[match.end():]).group(0)
    found = _HOST_KEY.findall(match.group(0) + after)
    # «jdbc:mysql://servidor/app?user=…&password=…»: va delante, sin espacios en medio.
    url = re.search(r"://([^\s\"'`]*)$", match.string[max(0, match.start() - 300):match.start()])
    return found + ([url.group(1)] if url else [])


def _all_servers(match: "re.Match[str]", pattern: str) -> bool:
    """True si se sabe cuál es el servidor y encaja con `pattern`. Con que haya otro distinto, False."""
    servers = _servers(match)
    return bool(servers) and all(re.match(rf"(?i)(?:{pattern})(?![\w.-])", server) for server in servers)


def _connection_password(match: "re.Match[str]") -> bool:
    password = match.group(1)
    same_user = rf"(?i)\b(?:user id|uid|user|username)\s?=\s?{re.escape(password)}(?![^;&\s\"'])"
    return not (
        re.search(same_user, match.group(0))  # «User Id=postgres;Password=postgres»
        or "devstoreaccount" in match.group(0)  # la clave pública del emulador de Azure
        or password.lower() in _PLACEHOLDER_WORDS
        or _EXAMPLE_PASSWORD.match(password)
        or _all_servers(match, r"(?:[\w-]+\.)*(?:example|ejemplo)\.\w+")
        # Código y no una contraseña: «pwd=process.cwd()», «password=leer(1)», «password=this.pass», «= :password».
        or re.search(r"^[:@]\w+$|\(\)|\)\.|^[^(]*\)|^[A-Za-z_][\w.]*\((?:[^)]*|.*\))$|^[A-Za-z_]+\.[A-Za-z_.]+$", password)
    )


def _on_this_computer(match: "re.Match[str]") -> bool:
    """La conexión es a localhost: la contraseña no abre nada desde fuera."""
    return _all_servers(match, rf"\[?(?:{'|'.join(map(re.escape, _LOCAL))})\]?")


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
# «pass» y «key» sueltos sí («DB_PASS», «STRIPE_KEY»), pero no «passenger», «bypass»,
# «keyboard» ni las que ya dicen que son públicas («RECAPTCHA_SITE_KEY», «VAPID_PUBLIC_KEY»).
_SECRET_WORD = (
    rf"(?:passw(?:or)?d|(?<!by)(?<!com)pass(?![a-z])|pwd|{_CONTRASENA}|clave|secret"
    r"|(?:api|access|private)[_-]?key|(?<!site)(?<!public)_key(?![a-z])|token(?!iz))"
)
_SECRET_NEEDS = ("pass", "pwd", "contrase", "clave", "secret", "key", "token")
_GENERIC_WHY = "Parece un valor secreto real, no uno de ejemplo."
_GENERIC_FIX = (
    "Si lo es, cámbialo y léelo de una variable de entorno. Si no, añade el archivo a .shipcheckignore."
)
_PHONE_WHY = "Un teléfono en un repo público acaba en listas de spam y de estafas."
_PHONE_FIX = "Quítalo. Si es de un cliente o de otra persona, no debería estar en un repo público."

# (servicio, patrón, textos que lleva siempre, en minúsculas). Los formatos salen de la documentación
# de cada servicio o, si no los publica, de las reglas de gitleaks y trufflehog.
_SERVICES = (
    ("Supabase", r"sb_secret_[\w-]{20,}|sbp_[a-f0-9]{40}", ("sb_secret_", "sbp_")),
    ("Vercel", r"vc[pikar]_[A-Za-z0-9]{24,}", ("vcp_", "vci_", "vck_", "vca_", "vcr_")),
    ("Cloudflare", r"cf(?:k|ut|at|ast)_[A-Za-z0-9]{40,}", ("cfk_", "cfut_", "cfat_", "cfast_")),
    ("Resend", r"re_[A-Za-z0-9]{8}_[A-Za-z0-9]{24}", ("re_",)),
    ("Groq", r"gsk_[A-Za-z0-9]{52}", ("gsk_",)),
    ("Hugging Face", r"hf_[A-Za-z0-9]{34}", ("hf_",)),
    ("Replicate", r"r8_[\w-]{37}", ("r8_",)),
    ("ElevenLabs", r"sk_[a-f0-9]{48}", ("sk_",)),
    ("OpenRouter", r"sk-or-(?:v1-)?[A-Za-z0-9]{32,}", ("sk-or-",)),
    ("Google (Gemini u OAuth)", r"AQ\.Ab[\w-]{30,}|GOCSPX-[\w-]{28}", ("aq.ab", "gocspx-")),
    ("xAI", r"xai-\w{80}", ("xai-",)),
    ("Perplexity", r"pplx-[A-Za-z0-9]{48}", ("pplx-",)),
    ("npm", r"npm_[A-Za-z0-9]{36}", ("npm_",)),
    ("PyPI", r"pypi-[\w-]{85,}", ("pypi-",)),
    ("SendGrid", r"SG\.[\w-]{20,24}\.[\w-]{39,50}", ("sg.",)),
    ("GitLab", r"glpat-[\w-]{20,}", ("glpat-",)),
    ("Notion", r"ntn_[A-Za-z0-9]{40,}", ("ntn_",)),
    ("Linear", r"lin_api_[A-Za-z0-9]{40}", ("lin_api_",)),
    ("Discord (bot)", r"(?<![_.-])[MNO][\w-]{23,27}\.[\w-]{6}\.[\w-]{27,}", (".",)),
)
_SERVICE_RULES = tuple(
    Rule(
        "clave-servicio", BLOCK, f"Clave de {name}",
        _r(rf"(?<![A-Za-z0-9])(?:{pattern})(?![A-Za-z0-9])"),
        "Quien la tenga puede usar tu cuenta, gastar tu saldo o leer tus datos.",
        ROTATE, validate=_service_key, needs=needs,
    )
    for name, pattern, needs in _SERVICES
)

_SERVER_KEY = r"(?:server|data source|host|accountname|endpoint|user id|uid|user)"
_PASSWORD_KEY = r"(?:password|pwd|accountkey|sharedaccesskey)"
_PASSWORD_VALUE = r"\s?=\s?([^;&\"'`»\s,]{3,200})"
_ADDRESSES = (
    (
        "url-con-clave", "Dirección con usuario y contraseña",
        _r(r"\b[a-z][a-z0-9+.-]{1,15}://([^\s/:@\"']{0,64}):([^\s/\"']{3,200})@([\w.-]+|[\[$%{])"),
        2, _url_password, ("://",),
    ),
    (
        "cadena-conexion", "Cadena de conexión con contraseña",
        # «Server=…;User Id=…;Password=…» (.NET, ODBC), «AccountName=…;AccountKey=…» (Azure),
        # «jdbc:…?user=…&password=…» y «host=… user=… password=…» (PostgreSQL).
        _r(rf"(?i)\b{_SERVER_KEY}\s?=(?:[^\"',]|,\d){{1,200}}?[;&\s]{_PASSWORD_KEY}{_PASSWORD_VALUE}"),
        1, _connection_password, ("password", "pwd", "accountkey", "sharedaccesskey"),
    ),
    (
        "cadena-conexion", "Cadena de conexión con contraseña",
        # Lo mismo con la contraseña delante: «Password=…;Server=…».
        _r(rf"(?i)\b{_PASSWORD_KEY}{_PASSWORD_VALUE};\s?(?:[\w ]{{1,30}}=[^;\"']{{0,80}};\s?){{0,6}}{_SERVER_KEY}\s?=[^;\"']+"),
        1, _connection_password, ("password", "pwd", "accountkey", "sharedaccesskey"),
    ),
)
_ADDRESS_RULES = (
    # Las de localhost van delante: con ellas avisa, pero no bloquea.
    *(
        Rule(
            "clave-local", REVIEW, f"{title} (de tu ordenador)", pattern,
            "Con localhost no sirve desde fuera, pero si usas la misma contraseña en otro sitio, sí.",
            "Si es de verdad, cámbiala y guárdala en una variable de entorno.", group=group, needs=_LOCAL,
            validate=lambda match, check=check: _on_this_computer(match) and check(match),
        )
        for _, title, pattern, group, check, _ in _ADDRESSES
    ),
    *(
        Rule(
            code, BLOCK, title, pattern,
            "Es la dirección de tu base de datos o servicio, con la contraseña dentro.",
            "Cambia la contraseña y guarda la dirección entera en una variable de entorno.",
            group=group, validate=check, needs=needs,
        )
        for code, title, pattern, group, check, needs in _ADDRESSES
    ),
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
        needs=("private key",),
    ),
    Rule(
        "clave-aws", BLOCK, "Clave de acceso de AWS",
        _r(r"(?<![A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9])"),
        "Hay bots que rastrean GitHub buscándolas y montan servidores a tu cargo en minutos.",
        ROTATE, validate=_known_key, needs=("akia", "asia"),
    ),
    Rule(
        "clave-aws", BLOCK, "Clave secreta de AWS",
        _r(r"(?i)(?:aws_?secret\w{0,20}|secret_?access_?key)\\?[\"']?\s{0,9}(?:=>|[:=])\s{0,9}\\?[\"']?"
           r"([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])"),
        "Hay bots que rastrean GitHub buscándolas y montan servidores a tu cargo en minutos.",
        ROTATE, group=1, validate=_aws_secret, needs=("secret",),
    ),
    Rule(
        "token-github", BLOCK, "Token de GitHub",
        _r(r"(?<![A-Za-z0-9])(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})(?![A-Za-z0-9])"),
        "Da acceso a tus repos, también a los privados.",
        "Revócalo en GitHub → Settings → Developer settings → Personal access tokens y crea otro.",
        validate=_known_key,
        needs=("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"),
    ),
    Rule(
        "clave-anthropic", BLOCK, "Clave de API de Anthropic",
        _r(r"(?<![A-Za-z0-9])sk-ant-[A-Za-z0-9_-]{20,}"),
        "Cualquiera puede gastar tu saldo de la API con ella.",
        ROTATE, validate=_service_key,
        needs=("sk-ant-",),
    ),
    *_SERVICE_RULES,
    Rule(
        "clave-openai", BLOCK, "Clave de API de OpenAI",
        _r(r"(?<![A-Za-z0-9])sk-(?!ant-|or-)(?:proj-)?[A-Za-z0-9_-]{32,}"),
        "Cualquiera puede gastar tu saldo de la API con ella.",
        ROTATE, validate=_openai_key,
        needs=("sk-",),
    ),
    Rule(
        "clave-stripe", BLOCK, "Clave secreta de Stripe (modo real)",
        _r(r"(?<![A-Za-z0-9])(?:sk|rk)_live_[A-Za-z0-9]{16,}"),
        "Permite ver a tus clientes, devolver pagos y mover dinero en tu cuenta.",
        "Revócala en el panel de Stripe → Desarrolladores → Claves de API y crea otra.",
        validate=_known_key,
        needs=("k_live_",),
    ),
    Rule(
        "webhook-stripe", BLOCK, "Secreto de webhook de Stripe",
        _r(r"(?<![A-Za-z0-9])whsec_[A-Za-z0-9]{24,}"),
        "Con él se pueden falsificar avisos de pago hacia tu servidor.",
        "Regenera el secreto del webhook en el panel de Stripe.",
        validate=_known_key,
        needs=("whsec_",),
    ),
    Rule(
        "clave-stripe-test", REVIEW, "Clave de Stripe (modo de pruebas)",
        _r(r"(?<![A-Za-z0-9])(?:sk|rk)_test_[A-Za-z0-9]{16,}"),
        "No mueve dinero real, pero deja ver y tocar tus datos de prueba.",
        "Mejor fuera del código: léela de una variable de entorno.",
        validate=_known_key,
        needs=("k_test_",),
    ),
    Rule(
        "clave-google", BLOCK, "Clave de API de Google",
        _r(r"(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{35}(?![\w-])"),
        "Si no está restringida, otros pueden usar servicios de Google a tu cargo.",
        "Si es de Firebase para la web, es pública por diseño: restringe su uso en la consola "
        "de Google Cloud. Si es de otro servicio, bórrala y crea otra.",
        validate=_known_key,
        needs=("aiza",),
    ),
    Rule(
        "token-slack", BLOCK, "Token de Slack",
        _r(r"(?<![A-Za-z0-9])(?:xox[a-eprs]|xapp)-[A-Za-z0-9-]{10,}"),
        "Permite leer y escribir mensajes en tu espacio de Slack.",
        ROTATE, validate=_service_key,
        needs=("xox", "xapp-"),
    ),
    Rule(
        "webhook-chat", BLOCK, "Webhook de Discord o de Slack",
        _r(r"https://(?:(?:(?:canary|ptb)\.)?discord(?:app)?\.com/api/(?:v\d{1,2}/)?webhooks/\d{17,20}/[\w-]{60,}"
           r"|hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9+/]{40,})"),
        "Cualquiera que tenga la dirección puede publicar mensajes en tu canal.",
        "Borra el webhook, crea otro y guarda la dirección en una variable de entorno.",
        validate=_known_key,
        needs=("discord", "hooks.slack"),
    ),
    Rule(
        "clave-cartera", BLOCK, "Clave privada de una cartera de criptomonedas",
        _r(r"(?i)private_?key[\"']?\s{0,9}[:=]\s{0,9}[\"']?((?:0x)?[a-f0-9]{64})\b"),
        "Quien la tenga puede vaciar la cartera, y no se puede revocar.",
        "Pasa los fondos a una cartera nueva y no vuelvas a usar esta.",
        group=1, validate=_known_key,
        needs=("private",),
    ),
    Rule(
        "token-registro", BLOCK, "Token de un registro de paquetes",
        _r(r"^\s*(?://\S{1,200}:)?(?:_authToken|_password|_auth)\s{0,9}=\s{0,9}[\"']?([\w+/=.-]{8,})[\"']?\s*$"),
        "Permite publicar paquetes en tu nombre.",
        "Revócalo en el registro (en npm: Access Tokens) y usa «${NPM_TOKEN}» en el .npmrc.",
        group=1, validate=lambda match: not looks_like_placeholder(match.group(1)) and looks_random(match.group(1), 2.5),
        needs=("_auth", "_password"),
    ),
    Rule(
        "token-telegram", BLOCK, "Token de bot de Telegram",
        _r(r"(?:(?<![\w:])|(?<=bot))\d{8,10}:[A-Za-z0-9_-]{35}(?![\w-])"),
        "Quien lo tenga controla tu bot y lee lo que le escriben.",
        "Habla con @BotFather, usa /revoke y guarda el token nuevo en una variable de entorno.",
        validate=_known_key,
        needs=(":",),
    ),
    *_ADDRESS_RULES,
    Rule(
        "clave-supabase", BLOCK, "Clave «service_role» de Supabase",
        _JWT,
        "Se salta todas las reglas de seguridad (RLS): con ella se lee y se borra tu base de datos entera.",
        "Cámbiala en Supabase → Project Settings → API Keys y úsala solo en el servidor, "
        "desde una variable de entorno.",
        validate=_service_role,
        needs=("eyj",),
    ),
    Rule(
        "token-jwt", REVIEW, "Token JWT",
        _JWT,
        "Puede ser una sesión abierta o una clave de servicio.",
        "Si no es de ejemplo, anúlalo y sácalo del código.",
        validate=_private_jwt,
        needs=("eyj",),
    ),
    Rule(
        "token-peticion", REVIEW, "Token en una cabecera o en una dirección",
        _r(r"(?i)(?:\b(?:bearer|basic)\s{1,9}|[?&](?:api_?key|access_token|token|key)=)([\w.~+/-]{20,}=*)"),
        "Es frecuente en .mcp.json, en ejemplos de curl y en llamadas copiadas del navegador.",
        "Si es real, revócalo y léelo de una variable de entorno.",
        group=1, validate=_generic_key,
        needs=("bearer", "basic", "key=", "token="),
    ),
    Rule(
        "token-peticion", REVIEW, "Usuario y contraseña en una orden de curl",
        _r(r"\bcurl\s(?:[^\n]{0,200}?\s)?(?:-u|--user)[\s=]{0,3}[\"']?([^\s:\"']{1,64}):([^\s\"']{4,})()"),
        "Es frecuente en los ejemplos de un README, copiados tal cual del terminal.",
        "Si es real, cambia la contraseña y pon «$USUARIO:$CLAVE» en el ejemplo.",
        group=2, validate=_url_password, needs=("curl",),
    ),
    # Van las últimas de las claves: las reglas de arriba tienen prioridad sobre el mismo trozo de línea.
    # Un nombre que lleva «key», «token», «secret», «pass»… y, al lado, un valor con pinta de clave.
    Rule(
        "clave-generica", REVIEW, "Posible contraseña o clave escrita en el código",
        # Entre comillas. En medio cabe: «: string =» y «: &str =» (TypeScript, Rust), «'] =>» (PHP), «[] =» (C),
        # «|| "…"» (JavaScript), «", "…"» (getenv), «" value="…"» (XML) y «\"» (los notebooks de Jupyter).
        _r(
            rf"(?i){_SECRET_WORD}[\w.-]{{0,40}}(?:\s?:\s?[\w&\[\]| ]{{1,30}}(?==))?"
            r"[\s\\\"'`\]\[:=>|?,]{1,12}(?:value=|b)?\\?[\"'`]{1,3}([^\"'`\s\\]{12,})\\?[\"'`]"
        ),
        _GENERIC_WHY, _GENERIC_FIX, group=1, validate=_generic_key, needs=_SECRET_NEEDS,
    ),
    Rule(
        "clave-generica", REVIEW, "Posible contraseña o clave escrita en el código",
        # «NOMBRE=valor» que ocupa la línea entera (.env, YAML): el valor llega hasta el final, con sus «,» y «;».
        _r(
            rf"(?i)^\s*(?:(?:export|set|env)\s+|-\s+)?[\w.-]{{0,40}}{_SECRET_WORD}[\w-]{{0,40}}\s{{0,9}}[:=]\s{{0,9}}"
            r"([^\s\"'#$<{(][^\s\"'`]{11,}?)[;,]?\s*(?:#.*)?$"
        ),
        _GENERIC_WHY, _GENERIC_FIX, group=1, validate=_bare_key, needs=_SECRET_NEEDS,
    ),
    Rule(
        "clave-generica", REVIEW, "Posible contraseña o clave escrita en el código",
        # Sin comillas en cualquier otro sitio: Dockerfile, órdenes de terminal, tablas y frases de un README.
        _r(
            rf"(?i){_SECRET_WORD}[\w-]{{0,40}}[\"'`*)\]}}]{{0,4}}(?:\s{{0,9}}(?::-|=>|[:=|>]|\s(?:es|is)\s)[\s*]{{0,9}}|\s)"
            r"([^\s\"'`#$<{(\[,;|)}\]\\]{12,})"
        ),
        _GENERIC_WHY, _GENERIC_FIX, group=1, validate=_bare_key, needs=_SECRET_NEEDS,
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
        needs=("@",),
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
        needs=("/users/", "/home/", "\\users\\"),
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
    if rule.group:  # sin un prefijo conocido, cada carácter (y la longitud) ayuda a adivinarla
        return f"{raw[:1]}… (tapada)"
    return f"{raw[: min(6, len(raw) // 4)]}… ({len(raw)} caracteres)"


def scan_line(line: str, kinds: Sequence[str] = ("secret", "personal")) -> Iterator[Hit]:
    """Devuelve lo que una línea tiene de publicable por error."""
    line = line[:MAX_LINE]
    lowered = line.lower()
    taken: List[Tuple[int, int]] = []  # trozos de la línea que ya son de otra regla
    for rule in RULES:
        if rule.kind not in kinds and rule.kind != "secret":
            continue
        for text in rule.needs:
            if text in lowered:
                break
        else:
            if rule.needs:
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
