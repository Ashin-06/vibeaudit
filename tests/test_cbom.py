"""CBOM: what each language's crypto calls are recorded as, certificates, and that no key material is written."""
import base64
import json
import re

import pytest

from helpers import FIXTURES, fake_values
from test_sbom import CDX
from vibeaudit import cbom, cli
from vibeaudit.files import Project


def assets(root):
    doc = json.loads(cbom.Cbom(Project(root)).run().render())
    assert [e.message for e in CDX.iter_errors(doc)] == []
    refs = {c["bom-ref"] for c in doc["components"]}
    assert len(refs) == len(doc["components"])
    for c in doc["components"]:
        cert = c.get("cryptoProperties", {}).get("certificateProperties", {})
        assert {v for k, v in cert.items() if k.endswith("Ref")} <= refs
    return {c["name"]: c for c in doc["components"]}


def status(c):
    return next(p["value"] for p in c["properties"] if p["name"] == "vibeaudit:crypto:status")


LANGS = {
    "a.py": ("""import hashlib, hmac, ssl, jwt
# hashlib.md4(x)  AES.new(key, AES.MODE_ECB)
DOC = "call hashlib.sha224() here"
hashlib.md5(x); hashlib.new("sha1", x); hmac.new(k, m, hashlib.sha256)
rsa.generate_private_key(public_exponent=65537, key_size=1024)
rsa.generate_private_key(65537, 3072)
ec.generate_private_key(ec.SECP256R1())
AESGCM(key); AES.new(key, AES.MODE_ECB); Fernet(k)
ssl.SSLContext(ssl.PROTOCOL_TLSv1_1); c.minimum_version = ssl.TLSVersion.TLSv1_2
jwt.encode(d, k, algorithm="RS256"); PBKDF2HMAC(algorithm=hashes.SHA512())
oqs.KeyEncapsulation("ML-KEM-768")
""", {"MD5": "weak", "SHA-1": "weak", "HMAC-SHA-256": "ok", "SHA-256": "ok", "RSA-1024": "weak", "RSA-3072": "quantum-vulnerable", "ECC-P-256": "quantum-vulnerable",
      "AES-GCM": "ok", "AES-ECB": "weak", "Fernet": "ok", "TLSv1.1": "weak", "TLSv1.2": "ok", "RSA-SHA-256": "quantum-vulnerable", "PBKDF2": "ok", "SHA-512": "ok",
      "ML-KEM-768": "ok"}),
    "a.ts": ("""// crypto.createHash('md5')
const note = "crypto.createHash('md4') is old";
crypto.createHash("sha256"); crypto.createHmac('sha512', k); crypto.createCipheriv("aes-256-cbc", k, iv);
crypto.generateKeyPairSync("rsa", { modulusLength: 2048 }); tls.connect({ minVersion: "TLSv1" });
subtle.generateKey({ name: "ECDH", namedCurve: "P-384" }, true, []); subtle.encrypt({ name: "AES-GCM", length: 256 }, k, d);
jwt.sign(p, s, { algorithm: "HS256" }); bcrypt.hash(p, 10);
""", {"SHA-256": "ok", "HMAC-SHA-512": "ok", "AES-256-CBC": "ok", "RSA-2048": "quantum-vulnerable", "TLSv1.0": "weak", "ECDH-P-384": "quantum-vulnerable",
      "AES-256-GCM": "ok", "HMAC-SHA-256": "ok", "bcrypt": "ok"}),
    "a.go": ("""package a
// md5.Sum(b)
func f() { sha1.New(); des.NewTripleDESCipher(k); rsa.GenerateKey(rand.Reader, 4096); elliptic.P256(); cipher.NewGCM(b)
cfg := &tls.Config{MinVersion: tls.VersionTLS13} }
""", {"SHA-1": "weak", "3DES": "weak", "RSA-4096": "quantum-vulnerable", "ECC-P-256": "quantum-vulnerable", "AES-GCM": "ok", "TLSv1.3": "ok"}),
    "A.java": ("""class A { void f() { Cipher.getInstance("DES/ECB/PKCS5Padding"); MessageDigest.getInstance("SHA-256"); Mac.getInstance("HmacSHA1");
KeyPairGenerator g = KeyPairGenerator.getInstance("RSA"); Signature.getInstance("SHA256withECDSA"); SSLContext.getInstance("TLSv1.3"); } }
""", {"DES-ECB": "weak", "SHA-256": "ok", "HMAC-SHA-1": "weak", "RSA": "quantum-vulnerable", "ECDSA-SHA-256": "quantum-vulnerable", "TLSv1.3": "ok"}),
    "A.cs": ("""class A { void F() { MD5.Create(); RSA.Create(2048); Aes.Create(); new HMACSHA256(k); var p = SslProtocols.Tls12 | SslProtocols.Tls; } }
""", {"MD5": "weak", "RSA-2048": "quantum-vulnerable", "AES": "ok", "HMAC-SHA-256": "ok", "TLSv1.2": "ok", "TLSv1.0": "weak"}),
    "a.php": ("""<?php # md5($x)
$a = md5($x); $h = hash('sha256', $x); openssl_encrypt($d, 'aes-128-gcm', $k); password_hash($p, PASSWORD_ARGON2ID);
""", {"MD5": "weak", "SHA-256": "ok", "AES-128-GCM": "ok", "Argon2": "ok"}),
    "a.rb": ("Digest::MD5.hexdigest(x)\nOpenSSL::PKey::RSA.new(2048)\n", {"MD5": "weak", "RSA-2048": "quantum-vulnerable"}),
    "a.rs": ("fn f() { let h = Sha256::digest(b); let c = Aes256Gcm::new(k); RsaPrivateKey::new(&mut rng, 2048); }\n", {"SHA-256": "ok", "AES-256-GCM": "ok", "RSA-2048": "quantum-vulnerable"}),
    "nginx.conf": ("server {\n  ssl_protocols TLSv1 TLSv1.2;\n  # ssl_protocols SSLv3;\n}\n", {"TLSv1.0": "weak", "TLSv1.2": "ok"}),
}


@pytest.mark.parametrize("name", LANGS)
def test_language(name, tmp_path):
    source, want = LANGS[name]
    (tmp_path / name).write_text(source)
    assert {n: status(c) for n, c in assets(tmp_path).items()} == want


def test_asset_details(tmp_path):
    (tmp_path / "a.py").write_text('x = 1\ncipher = "aes-256-gcm"\ny = "aes-256-gcm"\n')
    a = assets(tmp_path)["AES-256-GCM"]
    assert a["cryptoProperties"]["algorithmProperties"] == {"primitive": "ae", "parameterSetIdentifier": "256", "mode": "gcm", "nistQuantumSecurityLevel": 5,
                                                            "cryptoFunctions": ["decrypt", "encrypt"]}
    assert a["evidence"]["occurrences"] == [{"location": "a.py", "line": 2}, {"location": "a.py", "line": 3}]


def test_certificates(tmp_path):
    for n in ("rsa.pem", "ec.pem"):
        (tmp_path / n).write_text((FIXTURES / "certs" / n).read_text())
    (tmp_path / "broken.pem").write_text("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n")
    got = assets(tmp_path)
    rsa = got["certificate (rsa.pem)"]["cryptoProperties"]["certificateProperties"]
    assert (rsa["subjectName"], rsa["notValidBefore"], rsa["notValidAfter"]) == ("CN=test.example, O=Example", "2026-12-15T08:26:41Z", "2036-12-12T08:26:41Z")
    assert status(got["RSA-1024"]) == "weak" and status(got["RSA-SHA-1"]) == "weak"
    ec = got["certificate (ec.pem)"]["cryptoProperties"]["certificateProperties"]
    assert ec["subjectPublicKeyRef"].endswith("ecc-p-256") and ec["signatureAlgorithmRef"].endswith("ecdsa-sha-256")
    assert got["certificate (broken.pem)"]["cryptoProperties"] == {"assetType": "certificate", "certificateProperties": {"certificateFormat": "X.509"}}


def test_hostile_der_is_refused_not_crashed_on():
    der = base64.b64decode("".join(re.findall(r"(?m)^[A-Za-z0-9+/=]+$", (FIXTURES / "certs" / "rsa.pem").read_text())))
    for i in range(0, len(der), 3):
        for bad in (der[:i], der[:i] + b"\xff" + der[i + 1:], der[:i] + b"\x84\xff\xff\xff\xff" + der[i:]):
            try:
                cbom.certificate(bad)
            except ValueError:
                pass


def test_no_key_material_in_the_output(tmp_path, capsys):
    secret = fake_values()["FAKE_PRIVATE_KEY"]
    (tmp_path / "server.key").write_text(secret)
    (tmp_path / "app.py").write_text(f'import hashlib, jwt\nKEY = """{secret}"""\nSECRET_KEY = "Zq8wX2vR7nP4tL9kq1"\njwt.encode({{}}, "Zq8wX2vR7nP4tL9kq1", algorithm="HS256")\nhashlib.md5(password).hexdigest()\n')
    (tmp_path / "store.p12").write_bytes(b"\x30\x00secret-bytes")
    for fmt in ("cyclonedx", "text"):
        assert cli.main(["cbom", str(tmp_path), "--format", fmt]) == 0
        out = capsys.readouterr().out
        body = [ln for ln in secret.splitlines() if ln and not ln.startswith("-----")]
        assert not [s for s in [*body, "Zq8wX2vR7nP4tL9kq1", "secret-bytes"] if s in out]
        assert "private key (server.key)" in out and "key store (store.p12)" in out


def test_existing_findings_are_referenced_not_repeated(tmp_path, capsys):
    (tmp_path / "app.py").write_text("import hashlib, requests\ndef store(password):\n    return hashlib.md5(password.encode()).hexdigest()\n\nrequests.get('https://x.example', verify=False)\n")
    assert cli.main(["cbom", str(tmp_path)]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert {"name": "vibeaudit:finding", "value": "BE014 app.py:3"} in next(c for c in doc["components"] if c["name"] == "MD5")["properties"]
    assert doc["metadata"]["properties"] == [{"name": "vibeaudit:finding", "value": "BE013 app.py:5"}]


def test_libraries_come_from_the_manifests(tmp_path):
    (tmp_path / "requirements.txt").write_text("cryptography==46.0.0\nflask==3.0.0\nPyJWT>=2\n")
    got = assets(tmp_path)
    assert set(got) == {"cryptography", "PyJWT"} and got["cryptography"]["purl"] == "pkg:pypi/cryptography@46.0.0"


def test_empty_project_and_bad_path(tmp_path, capsys):
    assert assets(tmp_path) == {}
    assert cli.main(["cbom", str(tmp_path / "missing")]) == 2 and cli.main(["sbom", str(tmp_path / "missing")]) == 2
