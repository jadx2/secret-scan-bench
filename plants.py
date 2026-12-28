"""Synthetic secrets in each vendor's published format, generated at run time so none is ever stored in Git."""
import base64
import hashlib
import hmac
import json
import secrets
import string
import subprocess
import uuid
import zlib

REPEATS = 4
ALNUM = string.ascii_letters + string.digits
BASE62 = string.digits + string.ascii_uppercase + string.ascii_lowercase
HEX = "0123456789abcdef"
URLSAFE = ALNUM + "-_"


def pick(alphabet, size):
    return "".join(secrets.choice(alphabet) for _ in range(size))


def with_crc(prefix):
    body = pick(ALNUM, 30)
    number, check = zlib.crc32(body.encode()), ""
    while number:
        number, digit = divmod(number, 62)
        check = BASE62[digit] + check
    return prefix + body + check.rjust(6, "0")


def jwt():
    encode = lambda raw: base64.urlsafe_b64encode(raw).decode().rstrip("=")
    head = encode(b'{"alg":"HS256","typ":"JWT"}')
    body = encode(json.dumps({"sub": str(uuid.uuid4()), "iat": 1790000000, "role": "admin"}).encode())
    return f"{head}.{body}." + encode(hmac.new(secrets.token_bytes(32), f"{head}.{body}".encode(), hashlib.sha256).digest())


def openssl(*args, data=None):
    return subprocess.run(["openssl", *args], input=data, capture_output=True, check=True).stdout


def private_key():
    return openssl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048").decode()


def keystore():
    key = private_key().encode()
    cert = openssl("req", "-new", "-x509", "-key", "/dev/stdin", "-subj", "/CN=release", "-days", "1", data=key)
    return openssl("pkcs12", "-export", "-passout", "pass:" + pick(ALNUM, 16), data=key + cert)


def service_account():
    return json.dumps({"type": "service_account", "project_id": "payments-prod", "private_key_id": pick(HEX, 40),
                       "private_key": private_key(), "client_id": pick(string.digits, 21),
                       "client_email": "deploy@payments-prod.iam.gserviceaccount.com",
                       "token_uri": "https://oauth2.googleapis.com/token"}, indent=2)


def human_password():
    word = lambda: secrets.choice(["Harbor", "Winter", "Copper", "Falcon", "Meadow", "Garnet", "Violet", "Summit"])
    return f"{word()}-{word()}{secrets.randbelow(900) + 100}!"


# Single-value secrets: (setting name, generator). Provider tokens have a recognisable shape; generic ones do not.
PROVIDER = {
    "github classic token": ("github_token", lambda: with_crc("ghp_")),
    "github fine-grained token": ("github_token", lambda: f"github_pat_{pick(ALNUM, 22)}_{pick(ALNUM, 59)}"),
    "gitlab token": ("gitlab_token", lambda: "glpat-" + pick(URLSAFE, 20)),
    "slack bot token": ("slack_token", lambda: f"xoxb-{pick('123456789', 12)}-{pick('123456789', 13)}-{pick(ALNUM, 24)}"),
    "slack webhook": ("slack_url", lambda: f"https://hooks.slack.com/services/T{pick(BASE62[:36], 10)}/B{pick(BASE62[:36], 10)}/{pick(ALNUM, 24)}"),
    "stripe live key": ("stripe_key", lambda: "sk_live_51" + pick(ALNUM, 97)),
    "google api key": ("maps_key", lambda: "AIza" + "Sy" + pick(URLSAFE, 32) + pick(ALNUM, 1)),
    "openai key": ("openai_key", lambda: f"sk-proj-{pick(URLSAFE, 74)}T3BlbkFJ{pick(URLSAFE, 73)}{pick(ALNUM, 1)}"),
    "anthropic key": ("anthropic_key", lambda: f"sk-ant-api03-{pick(URLSAFE, 93)}AA"),
    "npm token": ("npm_token", lambda: with_crc("npm_")),
    "sendgrid key": ("sendgrid_key", lambda: f"SG.{pick(URLSAFE, 22)}.{pick(URLSAFE, 42)}{pick(ALNUM, 1)}"),
    "new relic mobile token": ("newrelic_token", lambda: f"AA{pick(HEX, 40)}-NRMA"),
    "jwt": ("session", jwt),
}
GENERIC = {
    "random api key": ("internal_api_key", lambda: pick(ALNUM, 40)),
    "random client secret": ("client_secret", lambda: pick(HEX, 32)),
    "human password": ("db_password", human_password),
    "database url": ("database_url", lambda: f"postgresql://svc_app:{pick(ALNUM, 18)}@db.payments.internal:5432/core"),
}
CONTEXTS = {
    "env": (".env", lambda n, v: f"LOG_LEVEL=info\n{n.upper()}={v}\nREGION=us-east-1\n"),
    "yaml": (".yaml", lambda n, v: f"service:\n  replicas: 2\n  {n}: {v}\n  region: us-east-1\n"),
    "json": (".json", lambda n, v: json.dumps({"timeout": 30, n: v, "retries": 3}, indent=2) + "\n"),
    "source": (None, lambda n, v: f'timeout = 30\n{n} = "{v}"\nretries = 3\n'),
    "escaped": (None, lambda n, v: f'define("timeout", "30")\ndefine("{n}", "\\"{v}\\"")\ndefine("retries", "3")\n'),
}
DECOYS = {
    "uuid": ("request_token", lambda: str(uuid.uuid4())),
    "sha256 checksum": ("sha256", lambda: pick(HEX, 64)),
    "npm integrity": ("integrity", lambda: "sha512-" + base64.b64encode(secrets.token_bytes(64)).decode()),
    "commit id": ("revision_key", lambda: pick(HEX, 40)),
    "placeholder": ("api_key", lambda: "YOUR_API_KEY_HERE"),
    "env reference": ("client_secret", lambda: "${CLIENT_SECRET}"),
    "vault path": ("password", lambda: "vault:secret/data/payments#password"),
    "label text": ("password_label", lambda: "Enter your current password"),
    "resource id": ("token_name", lambda: "forgot_password_screen_title"),
    "aws doc example": ("aws_key", lambda: "AKIAIOSFODNN7EXAMPLE"),
}


def files(source_extension):
    """Yield (path, content bytes, group, kind, context). One file per case, so scoring needs only the path."""
    cases = []
    for group, kinds in (("provider", PROVIDER), ("generic", GENERIC), ("decoy", DECOYS)):
        for kind, (name, make) in kinds.items():
            for context, (extension, render) in CONTEXTS.items():
                for _ in range(REPEATS):
                    cases.append((extension or source_extension, render(name, make()).encode(), group, kind, context))
    aws = lambda: f"[default]\naws_access_key_id = AKIA{pick(string.ascii_uppercase + '234567', 16)}\naws_secret_access_key = {pick(ALNUM + '+/', 40)}\n"
    k8s = lambda: ("apiVersion: v1\nkind: Secret\ndata:\n  token: "
                   + base64.b64encode(with_crc("ghp_").encode()).decode() + "\n")
    for _ in range(5 * REPEATS):
        cases += [(".ini", aws().encode(), "provider", "aws key pair", "file"),
                  (".pem", private_key().encode(), "provider", "private key (PEM)", "file"),
                  (".json", service_account().encode(), "provider", "gcp service account", "file"),
                  (".yaml", k8s().encode(), "provider", "token inside base64", "file"),
                  (".p12", keystore(), "binary", "binary keystore", "file")]
    for number, (extension, content, *labels) in enumerate(cases):
        yield (f"bench_plants/c{number:04d}{extension}", content, *labels)
