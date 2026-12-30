"""Datos falsos para los tests.

Las claves se montan por trozos para que este repo no contenga nada con forma de
clave real: así no saltan ni shipcheck ni la protección de GitHub al subirlo.
"""
import base64
import json

STRIPE_LIVE = "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dc"
STRIPE_TEST = "sk_" + "test_" + "4eC39HqLyjWDarjtT1zdp7dc"
STRIPE_WEBHOOK = "whsec" + "_" + "Zk9Qw2Lr8Tn4Vb6Xc1Md3Fg5Hj7Kp0Sa"
AWS = "AKIA" + "Q7ZP2MXW4LKD9RTB"
AWS_SECRET = "Zk9Qw2Lr/Tn4Vb6Xc1Md" + "3Fg5Hj7Kp0SaBq3+s5Ed"
GITHUB = "ghp" + "_" + "aB3dE6gH9jK2mN5pQ8sT1vW4yZ7cF0hJ3lM6"
ANTHROPIC = "sk-" + "ant-" + "api03-Zk9Qw2Lr8Tn4Vb6Xc1Md3Fg5Hj7Kp0Sa"
OPENAI = "sk-" + "proj-" + "Zk9Qw2Lr8Tn4Vb6Xc1Md3Fg5Hj7Kp0SaQw2Lr8Tn"
GOOGLE = "AIza" + "SyD3kL9mQ2xR7vB4nT8wZ1cF6hJ0pY5sA2e"
SLACK = "xox" + "b-" + "2817364950-Zk9Qw2Lr8Tn4Vb6Xc1Md"
TELEGRAM = "7391846205" + ":" + "AAH" + "k9Qw2Lr8Tn4Vb6Xc1Md3Fg5Hj7Kp0SaQ"
RANDOM = "Zk9Qw2Lr8Tn4Vb6Xc1Md3Fg5Hj7Kp0SaBq3Ws5Ed7Rf9Tg1Yh2Uj4Ik6Ol8Pz0Xm"
HEX = "9f3c1a7e5b2d8046ac19e7f3d05b68c2417fae93b60d5c82e19a4f7703bd6e58"
SERVICES = {
    "Supabase": "sb_" + "secret_" + RANDOM[:22] + "_" + RANDOM[:8],
    "Vercel": "vc" + "p_" + RANDOM[:24],
    "Cloudflare": "cf" + "ut_" + RANDOM[:40],
    "Resend": "re" + "_" + RANDOM[:8] + "_" + RANDOM[8:32],
    "Groq": "gs" + "k_" + RANDOM[:52],
    "Hugging Face": "h" + "f_" + RANDOM[:34],
    "Replicate": "r" + "8_" + RANDOM[:37],
    "ElevenLabs": "sk" + "_" + HEX[:48],
    "OpenRouter": "sk-" + "or-v1-" + HEX,
    "Google (Gemini u OAuth)": "GOC" + "SPX-" + RANDOM[:28],
    "xAI": "xa" + "i-" + (RANDOM * 2)[:80],
    "Perplexity": "pp" + "lx-" + RANDOM[:48],
    "npm": "np" + "m_" + RANDOM[:36],
    "PyPI": "py" + "pi-" + (RANDOM * 2)[:90],
    "SendGrid": "S" + "G." + RANDOM[:22] + "." + RANDOM[:43],
    "GitLab": "gl" + "pat-" + RANDOM[:20],
    "Notion": "nt" + "n_" + RANDOM[:43],
    "Linear": "lin" + "_api_" + RANDOM[:40],
    "Discord (bot)": "M" + RANDOM[:23] + "." + RANDOM[:6] + "." + RANDOM[:27],
}


def supabase_jwt(role, issuer="supabase"):
    """Un token con la forma de los de Supabase; la firma es inventada."""
    def part(data):
        return base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip("=")
    return ".".join((part({"alg": "HS256", "typ": "JWT"}), part({"iss": issuer, "role": role}), RANDOM[:43]))


JWT = "eyJ" + "hbGciOiJIUzI1NiJ9" + ".eyJ" + "zdWIiOiJ4OTIifQkw" + "." + "Zk9Qw2Lr8Tn4Vb6Xc1Md3Fg5"
PRIVATE_KEY = "-----BEGIN " + "RSA PRIVATE KEY-----"
DB_URL = "postgres://admin:" + "Zk9Qw2Lr8Tn4" + "@db.internal.io:5432/app"
GENERIC = 'api_key = "' + "Zk9Qw2Lr8Tn4Vb6Xc1Md" + '"'

EMAIL = "cliente.real" + "@" + "restaurante-demo.es"
PHONE = "612 345 678"
DNI = "12345678Z"  # el DNI de ejemplo de toda la vida: la letra es correcta
IBAN = "ES91 2100 0418 4502 0005 1332"  # el IBAN de ejemplo del Banco de España
LOCAL_PATH = "/Users/" + "marta" + "/proyectos/app/config.json"
