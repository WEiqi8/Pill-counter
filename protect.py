# Usage:  python protect.py index.html pill-counter.html
#   index.html        = your current page that contains the model
#   pill-counter.html = the newest page code (from Claude)
# Creates index_protected.html: the model is encrypted with your password.
import re, sys, os, json, base64, getpass
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

old, new = sys.argv[1], sys.argv[2]
html_old = open(old, encoding="utf-8").read()
m = re.search(r'window\.EMBEDDED_MODEL="([A-Za-z0-9+/=]+)"', html_old)
if not m: sys.exit("No embedded model found in " + old)
model = base64.b64decode(m.group(1))

pw = os.environ.get("PILL_PASSWORD")
if not pw:
    pw = getpass.getpass("Choose a password: ")
    if pw != getpass.getpass("Type it again: "): sys.exit("Passwords did not match")
if len(pw) < 8: sys.exit("Use at least 8 characters")

ITER = 300000
salt, iv = os.urandom(16), os.urandom(12)
key = PBKDF2HMAC(hashes.SHA256(), 32, salt, ITER).derive(pw.encode())
ct = AESGCM(key).encrypt(iv, model, None)
enc = {"salt": base64.b64encode(salt).decode(), "iv": base64.b64encode(iv).decode(), "iter": ITER, "ct": base64.b64encode(ct).decode()}

page = open(new, encoding="utf-8").read()
page = page.replace("</head>", "<script>window.ENC_MODEL=" + json.dumps(enc) + "</script></head>", 1)
open("index_protected.html", "w", encoding="utf-8").write(page)
print("Saved index_protected.html (", round(len(page) / 1e6, 1), "MB ). Keep your password safe: it cannot be recovered.")
