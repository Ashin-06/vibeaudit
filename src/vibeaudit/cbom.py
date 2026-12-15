"""`vibeaudit cbom`: the project's cryptography as a CycloneDX 1.6 CBOM (cryptographic-asset components).

Algorithms with key size, mode and curve, TLS versions, certificates, key files and crypto libraries, each with the file
and line it is used at. Weak and quantum-vulnerable assets are labelled for migration planning; that is inventory, not a
finding. What vibeaudit's own crypto rules report (BE013 to BE016, AUTH011, SEC002, SEC004) is referenced by rule id and
line instead of being reported twice. Key material never enters the output: a key file gives its type and location only.

The detection is lexical: it sees the names and constants in the code, not a key size or an algorithm computed at run time
(those are left out of the asset, never guessed), and not the cryptography inside dependencies beyond the library's name.
"""
from __future__ import annotations

import base64
import binascii
import json
import re
import sys
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterator, List, Optional, Set, Tuple

from . import sbom
from .files import Project, SourceFile
from .lexer import js_views, py_views

FINDING_RULES = ("SEC002", "SEC004", "BE013", "BE014", "BE015", "BE016", "AUTH011")
WEAK = {
    "MD2": "broken hash", "MD4": "broken hash", "MD5": "collisions are practical", "SHA-1": "collisions are practical",
    "DES": "56-bit key", "3DES": "64-bit block, withdrawn by NIST after 2023", "RC2": "broken cipher", "RC4": "biased keystream",
    "Blowfish": "64-bit block", "DSA": "withdrawn from FIPS 186-5",
}
QUANTUM = {"RSA", "DSA", "DH", "ECDH", "ECDSA", "ECC", "Ed25519", "Ed448", "X25519", "X448"}  # Shor's algorithm
# NIST post-quantum security category, where the primitive has one
CATEGORY = {"AES-128": 1, "AES-192": 3, "AES-256": 5, "SHA-256": 2, "SHA-384": 4, "SHA-512": 5, "SHA3-256": 2, "SHA3-384": 4, "SHA3-512": 5,
            "ML-KEM-512": 1, "ML-KEM-768": 3, "ML-KEM-1024": 5, "ML-DSA-44": 2, "ML-DSA-65": 3, "ML-DSA-87": 5}
PRIMITIVE = {
    "AES": "block-cipher", "DES": "block-cipher", "3DES": "block-cipher", "Blowfish": "block-cipher", "RC2": "block-cipher",
    "Camellia": "block-cipher", "SM4": "block-cipher", "RC4": "stream-cipher", "ChaCha20": "stream-cipher", "Salsa20": "stream-cipher",
    "ChaCha20-Poly1305": "ae", "Fernet": "ae", "HMAC": "mac", "RSA": "pke", "DSA": "signature", "ECDSA": "signature", "Ed25519": "signature",
    "Ed448": "signature", "ECC": "other", "DH": "key-agree", "ECDH": "key-agree", "X25519": "key-agree", "X448": "key-agree",
    "PBKDF2": "kdf", "scrypt": "kdf", "bcrypt": "kdf", "Argon2": "kdf", "HKDF": "kdf", "ML-KEM": "kem", "ML-DSA": "signature",
    "SLH-DSA": "signature", "SHAKE128": "xof", "SHAKE256": "xof",
}
KEYGEN, HASH, TAG, KDF = ("keygen",), ("digest",), ("tag",), ("keyderive",)
CRYPT, SIGN = ("decrypt", "encrypt"), ("sign", "verify")
LIBRARIES = {
    "PyPI": {"cryptography", "pycryptodome", "pycryptodomex", "pycrypto", "pynacl", "pyopenssl", "bcrypt", "argon2-cffi", "passlib", "pyjwt",
             "python-jose", "jwcrypto", "authlib", "ecdsa", "rsa", "paramiko", "certifi", "itsdangerous", "liboqs-python", "pwdlib"},
    "npm": {"crypto-js", "node-forge", "jsonwebtoken", "jose", "tweetnacl", "libsodium-wrappers", "bcrypt", "bcryptjs", "argon2", "elliptic",
            "sjcl", "jsrsasign", "node-rsa", "openpgp", "@noble/hashes", "@noble/curves", "@noble/ciphers", "@noble/post-quantum", "iron-session"},
    "Go": {"golang.org/x/crypto", "github.com/golang-jwt/jwt", "github.com/golang-jwt/jwt/v5", "github.com/cloudflare/circl"},
    "crates.io": {"ring", "rustls", "openssl", "sha2", "sha1", "md5", "md-5", "aes", "aes-gcm", "chacha20poly1305", "rsa", "ed25519-dalek",
                  "x25519-dalek", "p256", "argon2", "bcrypt", "jsonwebtoken", "hmac", "blake3"},
    "Maven": {"org.bouncycastle:bcprov-jdk18on", "org.bouncycastle:bcprov-jdk15on", "org.bouncycastle:bcpkix-jdk18on", "com.auth0:java-jwt",
              "io.jsonwebtoken:jjwt", "io.jsonwebtoken:jjwt-api", "com.nimbusds:nimbus-jose-jwt", "com.google.crypto.tink:tink"},
    "NuGet": {"bouncycastle.cryptography", "portable.bouncycastle", "bcrypt.net-next", "system.identitymodel.tokens.jwt", "nsec.cryptography"},
    "Packagist": {"firebase/php-jwt", "phpseclib/phpseclib", "paragonie/sodium_compat", "defuse/php-encryption", "lcobucci/jwt"},
    "RubyGems": {"bcrypt", "jwt", "rbnacl", "openssl", "argon2", "ed25519"},
    "Pub": {"crypto", "encrypt", "pointycastle", "cryptography"},
}


@dataclass
class Use:
    """One algorithm as the code names it."""
    family: str
    size: str = ""  # key or digest size, when it is written out
    mode: str = ""
    padding: str = ""
    curve: str = ""
    functions: Tuple[str, ...] = ()
    of: str = ""  # the hash inside a MAC or signature
    note: str = ""


@dataclass
class Asset:
    ref: str
    name: str
    crypto: Dict[str, Any]
    weak: str = ""
    quantum: bool = False
    functions: Set[str] = field(default_factory=set)
    places: Set[Tuple[str, int]] = field(default_factory=set)
    rules: Set[str] = field(default_factory=set)


# ------------------------------------------------------------------ names
def hash_name(raw: str) -> str:
    """"sha256", "SHA_256", "Sha256", "sha3-512" -> "SHA-256", "SHA3-512"; "" when it is no hash name."""
    s = re.sub(r"[\s_.-]", "", raw.lower())
    s = re.sub(r"(?:managed|cng|cryptoserviceprovider|hasher)$", "", s)
    m = re.fullmatch(r"sha3(224|256|384|512)", s)
    if m:
        return f"SHA3-{m.group(1)}"
    m = re.fullmatch(r"sha(?:2)?(224|256|384|512)", s)
    if m:
        return f"SHA-{m.group(1)}"
    return {"sha1": "SHA-1", "sha": "SHA-1", "md2": "MD2", "md4": "MD4", "md5": "MD5", "blake2b": "BLAKE2b", "blake2s": "BLAKE2s", "blake3": "BLAKE3",
            "ripemd160": "RIPEMD-160", "rmd160": "RIPEMD-160", "shake128": "SHAKE128", "shake256": "SHAKE256", "sm3": "SM3", "whirlpool": "Whirlpool"}.get(s, "")


def curve_name(raw: str) -> str:
    s = re.sub(r"[\s_.-]", "", raw.lower())
    m = re.fullmatch(r"(?:sec)?p(?:rime)?(192|224|256|384|521)(?:[rv]1)?", s)
    if m:
        return f"P-{m.group(1)}"
    return {"secp256k1": "secp256k1", "nistp256": "P-256", "nistp384": "P-384", "nistp521": "P-521", "ed25519": "Ed25519", "x25519": "X25519",
            "curve25519": "X25519", "brainpoolp256r1": "brainpoolP256r1"}.get(s, "")


CIPHERS = {"aes": "AES", "des": "DES", "desede": "3DES", "des3": "3DES", "desede3": "3DES", "tripledes": "3DES", "3des": "3DES", "rc2": "RC2", "rc4": "RC4", "arc4": "RC4",
           "arcfour": "RC4", "bf": "Blowfish", "blowfish": "Blowfish", "camellia": "Camellia", "sm4": "SM4", "chacha20": "ChaCha20", "salsa20": "Salsa20"}


def cipher(raw: str, size: str = "", mode: str = "", padding: str = "") -> Iterator[Use]:
    fam = CIPHERS.get(re.sub(r"[\s_-]", "", raw.lower()))
    if fam:
        pad = re.sub(r"[^a-z0-9]", "", padding.lower())
        yield Use(fam, size, mode.lower(), {"pkcs5padding": "pkcs5", "pkcs7padding": "pkcs7", "pkcs7": "pkcs7", "nopadding": "raw"}.get(pad, ""), functions=CRYPT)


def digest(raw: str) -> Iterator[Use]:
    name = hash_name(raw)
    if name:
        yield Use(name, functions=HASH)


def mac(raw: str) -> Iterator[Use]:
    yield Use("HMAC", of=hash_name(raw), functions=TAG)


def jose(raw: str) -> Iterator[Use]:
    """A JWT `alg` value."""
    sha = f"SHA-{raw[2:]}"
    if raw == "EdDSA":
        yield Use("Ed25519", functions=SIGN)
    elif raw.startswith("HS"):
        yield Use("HMAC", of=sha, functions=TAG)
    elif raw.startswith("ES"):
        yield Use("ECDSA", curve={"256": "P-256", "384": "P-384", "512": "P-521"}[raw[2:]], of=sha, functions=SIGN)
    else:
        yield Use("RSA", padding="pkcs1v15" if raw.startswith("RS") else "other", of=sha, functions=SIGN)


def kdf(raw: str) -> Iterator[Use]:
    low = raw.lower()
    for key, name in (("pbkdf2", "PBKDF2"), ("scrypt", "scrypt"), ("bcrypt", "bcrypt"), ("argon2", "Argon2"), ("hkdf", "HKDF")):
        if key in low:
            yield Use(name, functions=KDF)
            return


def rsa(size: str = "") -> Iterator[Use]:
    yield Use("RSA", size, functions=KEYGEN)


def curve(raw: str, family: str = "") -> Iterator[Use]:
    c = curve_name(raw)
    if c in ("Ed25519", "X25519"):
        yield Use(c, functions=KEYGEN)
    elif c:
        yield Use(family or "ECC", curve=c, functions=KEYGEN)


def simple(family: str, *functions: str) -> Callable[..., Iterator[Use]]:
    def use(*_groups: str) -> Iterator[Use]:
        yield Use(family, functions=functions)
    return use


def _key_size(after: str) -> str:
    """A key size among the arguments right after a key-generation call, when it is a literal."""
    m = re.search(r"\b(?:key_?size|modulusLength|bits|length)\b\s{0,3}[=:]\s{0,3}(\d{3,5})\b|[(,]\s{0,20}(512|768|1024|2048|3072|4096|8192)\s{0,20}[,)]", after)
    return (m.group(1) or m.group(2)) if m else ""


PY, JS, GO, JVM, CS, PHP, RB, RS = ((".py",), (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts", ".vue", ".svelte"), (".go",),
                                    (".java", ".kt", ".kts", ".scala", ".groovy"), (".cs",), (".php",), (".rb",), (".rs",))
CODE = PY + JS + GO + JVM + CS + PHP + RB + RS + (".swift", ".dart", ".ex", ".exs")
Row = Tuple[Tuple[str, ...], "re.Pattern[str]", Callable[..., Iterator[Use]]]
TABLE: List[Row] = [
    # names that mean the same in every language: OpenSSL and JCA cipher strings, JWT algorithms, post-quantum schemes
    (CODE, re.compile(r"""["'](aes|camellia|sm4|des|des-ede3?|bf|rc2)-?(128|192|256)?-(cbc|gcm|ctr|ecb|cfb|ofb|ccm)["']""", re.I),
     lambda a, b, c: cipher("3des" if a.lower().startswith("des-ede") else a, b, c)),
    (CODE, re.compile(r"""["'](rc4|arcfour)["']""", re.I), lambda a: cipher(a)),
    (CODE, re.compile(r"""["']chacha20(?:-ietf)?-poly1305["']""", re.I), simple("ChaCha20-Poly1305", *CRYPT)),
    (CODE, re.compile(r"""["'](AES|DES|DESede|Blowfish|RC2|RC4)/(\w{3,5})/(\w{5,20})["']"""), lambda a, b, c: cipher(a, "", b, c)),
    (CODE, re.compile(r"""["']RSA/\w{3,5}/\w{5,60}["']"""), simple("RSA", *CRYPT)),
    (CODE, re.compile(r"""["']((?:HS|RS|ES|PS)(?:256|384|512)|EdDSA)["']"""), jose),
    (CODE, re.compile(r"""["']?\b(?:ML[-_]?KEM[-_]?|Kyber[-_]?)(512|768|1024)\b""", re.I), lambda n: iter([Use("ML-KEM", n, functions=("encapsulate", "decapsulate"))])),
    (CODE, re.compile(r"""["']?\bML[-_]?DSA[-_]?(44|65|87)\b""", re.I), lambda n: iter([Use("ML-DSA", n, functions=SIGN)])),
    (CODE, re.compile(r"""["']?\b(?:SLH[-_]DSA|SPHINCS\+)"""), simple("SLH-DSA", *SIGN)),
    # Python
    (PY, re.compile(r"\bhashlib\.(md5|sha1|sha224|sha256|sha384|sha512|sha3_\d{3}|blake2[bs]|shake_\d{3})\b"), digest),
    (PY, re.compile(r"""\bhashlib\.new\(\s{0,20}["']([\w.-]{2,20})["']"""), digest),
    (PY, re.compile(r"\bhashes\.(MD5|SHA\w{1,8}|BLAKE2[bs]|SM3)\("), digest),
    (PY, re.compile(r"""\bhmac\.(?:new|digest)\([^\n]{0,200}?(?:hashlib\.|["'])(md5|sha\d{1,3}|sha3_\d{3})\b"""), mac),
    (PY, re.compile(r"\balgorithms\.(AES|TripleDES|Blowfish|ARC4|Camellia|ChaCha20|SM4)(128|256)?\("), lambda a, b: cipher(a, b)),
    (PY, re.compile(r"\bmodes\.(ECB)\("), lambda m: iter([Use("AES", mode=m.lower(), functions=CRYPT)])),
    (PY, re.compile(r"\b(AES|DES|DES3|ARC2|ARC4|Blowfish)\.new\((?:[^\n()]{0,120}?\bMODE_(\w{3}))?"), lambda a, b: cipher("rc2" if a == "ARC2" else a, "", b)),
    (PY, re.compile(r"\bAES(GCM|CCM)(?:\.generate_key\([^\n)]{0,40}?(128|192|256))?"), lambda m, n: cipher("aes", n, m)),
    (PY, re.compile(r"\bChaCha20Poly1305\("), simple("ChaCha20-Poly1305", *CRYPT)),
    (PY, re.compile(r"\bFernet\("), simple("Fernet", *CRYPT)),
    (PY, re.compile(r"\b(PBKDF2HMAC|pbkdf2_hmac|pbkdf2_sha256|Scrypt|hashlib\.scrypt|bcrypt\.(?:hashpw|checkpw)|argon2|PasswordHasher|HKDF)\b(?=\s{0,3}[(.])"),
     lambda a: kdf("argon2" if a == "PasswordHasher" else a)),
    (PY, re.compile(r"\bec\.(SEC[PT]\w{4,8})\b"), curve),
    (PY, re.compile(r"\bec\.(ECDH|ECDSA)\("), lambda a: iter([Use(a, functions=SIGN if a == "ECDSA" else ("keygen",))])),
    (PY, re.compile(r"\b(Ed25519|X25519|Ed448|X448)(?:Private|Public)Key\b"), lambda a: iter([Use(a, functions=KEYGEN)])),
    # JavaScript and TypeScript (node:crypto, WebCrypto, crypto-js)
    (JS, re.compile(r"""\bcreateHash\(\s{0,20}["']([\w-]{2,20})["']"""), digest),
    (JS, re.compile(r"""\bcreateHmac\(\s{0,20}["']([\w-]{2,20})["']"""), mac),
    (JS, re.compile(r"""\bsubtle\.digest\(\s{0,20}["']([\w-]{3,10})["']"""), digest),
    (JS, re.compile(r"""\bname\s{0,3}:\s{0,3}["']AES-(GCM|CBC|CTR)["'](?:\s{0,3},\s{0,3}length\s{0,3}:\s{0,3}(128|192|256))?"""), lambda m, n: cipher("aes", n, m)),
    (JS, re.compile(r"""\bname\s{0,3}:\s{0,3}["']HMAC["']"""), simple("HMAC", *TAG)),
    (JS, re.compile(r"""\bname\s{0,3}:\s{0,3}["']RSA(?:SSA-PKCS1-v1_5|-PSS|-OAEP)["'](?:[^{}]{0,120}?\bmodulusLength\s{0,3}:\s{0,3}(\d{3,5}))?"""), rsa),
    (JS, re.compile(r"""\b(?:name\s{0,3}:\s{0,3}["'](ECDSA|ECDH)["']\s{0,3},\s{0,3})?namedCurve\s{0,3}:\s{0,3}["']([\w-]{4,16})["']"""), lambda f, c: curve(c, f)),
    (JS, re.compile(r"\bCryptoJS\.(MD5|SHA\d{1,3}|SHA3)\("), lambda a: digest("sha3-512" if a == "SHA3" else a)),
    (JS, re.compile(r"\bCryptoJS\.(AES|DES|TripleDES|RC4)\."), lambda a: cipher(a)),
    (JS, re.compile(r"\bCryptoJS\.Hmac(MD5|SHA\d{1,3})\("), mac),
    (JS, re.compile(r"\b(pbkdf2(?:Sync)?|scrypt(?:Sync)?|hkdf(?:Sync)?|bcrypt(?:js)?\.(?:hash|compare)(?:Sync)?|argon2\.(?:hash|verify))\("), kdf),
    (JS, re.compile(r"""\bgenerateKeyPair(?:Sync)?\(\s{0,20}["'](ed25519|x25519)["']"""), curve),
    # Go
    (GO, re.compile(r"\b(md5|sha1|sha256|sha512|blake2b|blake2s)\.(?:New\w{0,12}|Sum\w{0,6})\("), digest),
    (GO, re.compile(r"\bhmac\.New\(\s{0,5}(md5|sha1|sha256|sha512)\."), mac),
    (GO, re.compile(r"\b(aes|des|rc4)\.New(TripleDES)?Cipher\("), lambda a, b: cipher("3des" if b else a)),
    (GO, re.compile(r"\bcipher\.New(GCM|CBC|CTR|CFB|OFB)\w{0,12}\("), lambda m: cipher("aes", "", m)),
    (GO, re.compile(r"\belliptic\.(P\d{3})\("), curve),
    (GO, re.compile(r"\b(ecdsa|ed25519)\.(?:GenerateKey|Sign\w{0,5}|Verify\w{0,5})\("), lambda a: iter([Use({"ecdsa": "ECDSA"}.get(a, "Ed25519"), functions=SIGN)])),
    (GO, re.compile(r"\b(pbkdf2|scrypt|argon2|hkdf)\.(?:Key|IDKey|New)\(|\b(bcrypt)\.(?:GenerateFromPassword|CompareHashAndPassword)\("), lambda a, b: kdf(a or b)),
    (GO, re.compile(r"\bchacha20poly1305\.New"), simple("ChaCha20-Poly1305", *CRYPT)),
    # Java, Kotlin, C#
    (JVM, re.compile(r"""\bMessageDigest\.getInstance\(\s{0,20}"([\w/-]{2,20})\""""), digest),
    (JVM, re.compile(r"""\bMac\.getInstance\(\s{0,20}"Hmac(\w{3,10})\""""), mac),
    (JVM, re.compile(r"""\bCipher\.getInstance\(\s{0,20}"(\w{3,10})\""""), lambda a: rsa() if a == "RSA" else cipher(a)),
    (JVM, re.compile(r"""\bSignature\.getInstance\(\s{0,20}"(\w{3,10})with(RSA|ECDSA|DSA)\""""), lambda h, f: iter([Use(f, of=hash_name(h), functions=SIGN)])),
    (JVM, re.compile(r"""\bSecretKeyFactory\.getInstance\(\s{0,20}"(PBKDF2)"""), kdf),
    (JVM, re.compile(r"""\bECGenParameterSpec\(\s{0,20}"(\w{5,20})\""""), curve),
    (JVM + CS, re.compile(r"\b(BCryptPasswordEncoder|Argon2PasswordEncoder|SCryptPasswordEncoder|Pbkdf2PasswordEncoder|Rfc2898DeriveBytes|BCrypt\.(?:Net\.BCrypt\.)?HashPassword)\b"),
     lambda a: kdf("pbkdf2" if a.startswith("Rfc") else a)),
    (CS, re.compile(r"\b(MD5|SHA1|SHA256|SHA384|SHA512)(?:Managed|Cng|CryptoServiceProvider)?\.(?:Create|HashData)\(|\bnew\s+(MD5|SHA\d{1,3})(?:Managed|Cng|CryptoServiceProvider)\("),
     lambda a, b: digest(a or b)),
    (CS, re.compile(r"\bnew\s+HMAC(MD5|SHA\d{1,3})\("), mac),
    (CS, re.compile(r"\b(Aes|DES|TripleDES|RC2)\.Create\("), lambda a: cipher(a)),
    (CS, re.compile(r"\bCipherMode\.(ECB)\b"), lambda m: cipher("aes", "", m)),
    (CS, re.compile(r"\bECCurve\.NamedCurves\.(nistP\d{3})\b"), curve),
    (CS, re.compile(r"\bnew\s+AesGcm\("), lambda: cipher("aes", "", "gcm")),
    # PHP, Ruby, Rust
    (PHP, re.compile(r"(?<![\w>$:])(md5|sha1)\("), digest),
    (PHP, re.compile(r"""(?<![\w>$:])hash\(\s{0,10}["']([\w-]{2,20})["']"""), digest),
    (PHP, re.compile(r"""\bhash_hmac\(\s{0,10}["']([\w-]{2,20})["']"""), mac),
    (PHP, re.compile(r"\bPASSWORD_(BCRYPT|ARGON2)"), kdf),
    (RB, re.compile(r"\bDigest::(MD5|SHA1|SHA256|SHA384|SHA512)\b"), digest),
    (RB, re.compile(r"\bOpenSSL::Cipher(?:::AES|\.new\(['\"]AES)-?(128|192|256)?", re.I), lambda n: cipher("aes", n)),
    (RB, re.compile(r"\b(BCrypt)::Password\b"), kdf),
    (RS, re.compile(r"\b(Sha1|Sha224|Sha256|Sha384|Sha512|Md5|Blake2b\w{0,4}|Sha3_\d{3})::(?:new|digest)\b"), lambda a: digest(re.sub(r"(?i)^blake2b.*", "blake2b", a))),
    (RS, re.compile(r"\bAes(128|256)(Gcm|Cbc|Ctr)?\b"), lambda n, m: cipher("aes", n, m)),
    (RS, re.compile(r"\bChaCha20Poly1305\b"), simple("ChaCha20-Poly1305", *CRYPT)),
    (RS, re.compile(r"\b(Argon2|Scrypt|Pbkdf2)\b|\b(bcrypt)::"), lambda a, b: kdf(a or b)),
]
# asymmetric key generation: the key size is among the arguments
KEYGEN_CALL = re.compile(
    r"""\brsa\.generate_private_key\(|\bRSA\.generate\(|\brsa\.GenerateKey\(|\bgenerateKeyPair(?:Sync)?\(\s{0,20}["']rsa["']|\bRsaPrivateKey::new\("""
    r"""|\bRSA\.Create\(|\bnew\s+RSACryptoServiceProvider\(|\bOpenSSL::PKey::RSA\.(?:new|generate)\(|\bKeyPairGenerator\.getInstance\(\s{0,20}"RSA\"""")
DSA_CALL = re.compile(r"""\bdsa\.generate_private_key\(|\bDSA\.(?:generate|Create)\(|\bKeyPairGenerator\.getInstance\(\s{0,20}"DSA\"""")
TLS = re.compile(
    r"""["']?\bTLSv?1[._]([0-3])\b|\bVersionTLS1([0-3])\b|\bPROTOCOL_TLSv1(?:_([12]))?\b|\bSslProtocols\.Tls(1[1-3])?\b|\bSecurityProtocolType\.Tls(1[1-3])?\b|["']?\b(SSLv[23])\b|["'](TLSv1)["']""")
TLS_CONF = re.compile(r"(?im)^[ \t]*(?:ssl_protocols|SSLProtocol|ssl-min-protocol-version|minTlsVersion|tlsMinVersion)\b[ \t:=]*([^\n;#]{1,120})")
PEM = re.compile(r"-----BEGIN ((?:[A-Z0-9]+ ){0,3})(CERTIFICATE|PRIVATE KEY|PUBLIC KEY)-----")
KEYSTORES = (".p12", ".pfx", ".jks", ".keystore", ".bks")
HINT = re.compile(r"(?i)crypt|hash|cipher|hmac|digest|sha-?[125]|md5|\brsa\b|ecdsa|ed25519|x25519|\btls|ssl|jwt|jose|\baes|kyber|ml[-_]?kem|ml[-_]?dsa|argon2|-----BEGIN |sphincs|[HREP]S(?:256|384|512)")


def _visible(sf: SourceFile) -> Tuple[str, str]:
    """The source with comments blanked, with and without its string contents: a commented-out call or one quoted in a
    message is no use of it, while "aes-256-gcm" is one."""
    src = sf.text or ""
    if sf.kind in ("py", "js"):
        views = sf.cache.get("views") or (py_views if sf.kind == "py" else js_views)(src)
        return views.code, views.bare
    out = re.sub(r"(?m)(?:^|(?<=\s))(?://|#(?!\[))[^\n]*|/\*[^*]{0,5000}\*/", lambda m: re.sub(r"[^\n]", " ", m.group(0)), src)
    return out, out


# ------------------------------------------------------------------ certificates
OID_SIG = {"1.2.840.113549.1.1.4": ("RSA", "MD5"), "1.2.840.113549.1.1.5": ("RSA", "SHA-1"), "1.2.840.113549.1.1.10": ("RSA", ""),
           "1.2.840.113549.1.1.11": ("RSA", "SHA-256"), "1.2.840.113549.1.1.12": ("RSA", "SHA-384"), "1.2.840.113549.1.1.13": ("RSA", "SHA-512"),
           "1.2.840.10045.4.1": ("ECDSA", "SHA-1"), "1.2.840.10045.4.3.2": ("ECDSA", "SHA-256"), "1.2.840.10045.4.3.3": ("ECDSA", "SHA-384"),
           "1.2.840.10045.4.3.4": ("ECDSA", "SHA-512"), "1.3.101.112": ("Ed25519", ""), "1.2.840.10040.4.3": ("DSA", "SHA-1")}
OID_CURVE = {"1.2.840.10045.3.1.7": "P-256", "1.3.132.0.34": "P-384", "1.3.132.0.35": "P-521", "1.3.132.0.10": "secp256k1"}
OID_NAME = {"2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST", "2.5.4.10": "O", "2.5.4.11": "OU"}


def _tlv(b: bytes, i: int, end: int) -> Tuple[int, int, int]:
    """(tag, content start, content end) of the DER element at i. Raises ValueError on anything malformed."""
    if i + 2 > end:
        raise ValueError("truncated")
    tag, n, i = b[i], b[i + 1], i + 2
    if n & 0x80:
        k = n & 0x7F
        if not 1 <= k <= 4 or i + k > end:
            raise ValueError("length")
        n, i = int.from_bytes(b[i:i + k], "big"), i + k
    if i + n > end:
        raise ValueError("truncated")
    return tag, i, i + n


def _children(b: bytes, span: Tuple[int, int, int]) -> List[Tuple[int, int, int]]:
    out: List[Tuple[int, int, int]] = []
    i = span[1]
    while i < span[2] and len(out) < 64:
        out.append(_tlv(b, i, span[2]))
        i = out[-1][2]
    return out


def _oid(b: bytes, span: Tuple[int, int, int]) -> str:
    raw = b[span[1]:span[2]]
    if not raw or len(raw) > 40:
        return ""
    parts, value = [min(raw[0] // 40, 2), raw[0] - 40 * min(raw[0] // 40, 2)], 0
    for x in raw[1:]:
        value = value << 7 | x & 0x7F
        if not x & 0x80:
            parts.append(value)
            value = 0
    return ".".join(map(str, parts))


def _name(b: bytes, span: Tuple[int, int, int]) -> str:
    out = []
    for rdn in _children(b, span):
        for pair in _children(b, rdn):
            oid, value = _children(b, pair)[:2]
            label = OID_NAME.get(_oid(b, oid))
            if label:
                text = b[value[1]:value[2]].decode("utf-8", "replace")
                out.append(f"{label}={''.join(ch if ch.isprintable() else '?' for ch in text)[:100]}")
    return ", ".join(out)


def _time(b: bytes, span: Tuple[int, int, int]) -> str:
    m = re.fullmatch(r"(\d{2}|\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)Z", b[span[1]:span[2]].decode("ascii", "replace"))
    if not m:
        raise ValueError("time")
    year = int(m.group(1)) + (0 if len(m.group(1)) == 4 else 1900 if int(m.group(1)) >= 50 else 2000)
    return f"{year}-{m.group(2)}-{m.group(3)}T{m.group(4)}:{m.group(5)}:{m.group(6)}Z"


def certificate(der: bytes) -> Dict[str, Any]:
    """Subject, issuer, validity, signature algorithm and public key type of an X.509 certificate. Raises ValueError."""
    try:
        tbs = _children(der, _tlv(der, 0, len(der)))[0]
        parts = _children(der, tbs)
        if parts[0][0] == 0xA0:  # the explicit version
            parts = parts[1:]
        _serial, sig, issuer, validity, subject, spki = parts[:6]
        before, after = _children(der, validity)[:2]
        alg, bits = _children(der, spki)[:2]
        alg_parts = _children(der, alg)
        key_oid = _oid(der, alg_parts[0])
        key: Optional[Use] = None
        if key_oid == "1.2.840.113549.1.1.1":
            n = _children(der, _tlv(der, bits[1] + 1, bits[2]))[0]
            key = Use("RSA", str(int.from_bytes(der[n[1]:n[2]], "big").bit_length()), functions=SIGN)
        elif key_oid == "1.2.840.10045.2.1":
            key = Use("ECC", curve=OID_CURVE.get(_oid(der, alg_parts[1]), "") if len(alg_parts) > 1 else "", functions=SIGN)
        elif key_oid in OID_SIG:
            key = Use(OID_SIG[key_oid][0], functions=SIGN)
        fam, sha = OID_SIG.get(_oid(der, _children(der, sig)[0]), ("", ""))
        return {"subject": _name(der, subject), "issuer": _name(der, issuer), "before": _time(der, before), "after": _time(der, after),
                "key": key, "signature": Use(fam, of=sha, functions=SIGN) if fam else None}
    except (IndexError, ValueError) as e:
        raise ValueError(f"not a certificate: {e}") from None


# ------------------------------------------------------------------ inventory
class Cbom:
    def __init__(self, project: Project):
        self.p = project
        self.assets: Dict[str, Asset] = {}
        self.loose: List[str] = []  # crypto findings at a line with no asset
        self.inv = sbom.collect(project)
        self.libs = {pid: c for pid, c in self.inv.components.items()
                     if c.name.lower() in LIBRARIES.get(c.ecosystem, ()) or re.sub(r"/v\d+$", "", c.name) in LIBRARIES.get(c.ecosystem, ())}

    def run(self) -> "Cbom":
        for sf in self.p.files:
            if sf.is_test:
                continue
            if sf.rel.lower().endswith(KEYSTORES):
                self.material("other", "key store", sf.rel, 1, sf.rel.rsplit(".", 1)[-1].upper())
            elif sf.text and HINT.search(sf.text):
                self.file(sf)
        return self

    def algorithm(self, u: Use, rel: str, line: int) -> str:
        """Record a use and return the asset's bom-ref."""
        label = [u.family]
        props: Dict[str, Any] = {"primitive": PRIMITIVE.get(u.family, "hash")}
        if u.functions == SIGN and u.family in ("RSA", "ECC"):
            props["primitive"] = "signature"
        if u.mode in ("gcm", "ccm"):
            props["primitive"] = "ae"
        size = u.size or (m.group(1) if (m := re.fullmatch(r"SHA3?-(\d{3})", u.family)) else "")
        if u.size:
            label.append(u.size)
        if size:
            props["parameterSetIdentifier"] = size
        if u.curve:
            label.append(u.curve)
            props["curve"] = u.curve
        if u.mode:
            label.append(u.mode.upper())
            props["mode"] = u.mode if u.mode in ("cbc", "ecb", "ccm", "gcm", "cfb", "ofb", "ctr") else "other"
        if u.padding:
            props["padding"] = u.padding
            if u.padding == "other":
                label.append("PSS")
        if u.of:
            label.append(u.of)
        name = "-".join(label)
        weak = WEAK.get(u.family) or (WEAK.get(u.of) and f"{u.of}: {WEAK[u.of]}") or ""
        if u.mode == "ecb":
            weak = weak or "ECB leaks equal plaintext blocks"
        if u.family == "RSA" and u.size and int(u.size) < 2048:
            weak = "key under 2048 bits"
        quantum = u.family in QUANTUM
        base = f"{u.family}-{u.size}" if u.size else u.family
        if quantum:
            props["nistQuantumSecurityLevel"] = 0
        elif base in CATEGORY and not weak:
            props["nistQuantumSecurityLevel"] = CATEGORY[base]
        ref = "crypto:algorithm:" + name.lower() + (f":{u.padding}" if u.padding and u.padding != "other" else "")
        a = self.assets.setdefault(ref, Asset(ref, name, {"assetType": "algorithm", "algorithmProperties": props}, weak, quantum))
        a.functions.update(u.functions)
        a.places.add((rel, line))
        return ref

    def protocol(self, version: str, rel: str, line: int) -> None:
        ssl = version.startswith("SSL")
        name = version if ssl else f"TLSv{version}"
        a = self.assets.setdefault(f"crypto:protocol:{name.lower()}", Asset(
            f"crypto:protocol:{name.lower()}", name, {"assetType": "protocol", "protocolProperties": {"type": "tls", "version": version[4:] if ssl else version}},
            "deprecated protocol version (RFC 8996)" if ssl or version in ("1.0", "1.1") else ""))
        a.places.add((rel, line))

    def material(self, kind: str, name: str, rel: str, line: int, fmt: str) -> None:
        ref = f"crypto:material:{urllib.parse.quote(rel)}:{line}"
        a = self.assets.setdefault(ref, Asset(ref, f"{name} ({rel})", {
            "assetType": "related-crypto-material", "relatedCryptoMaterialProperties": {"type": kind, "format": fmt}}))
        a.places.add((rel, line))

    def file(self, sf: SourceFile) -> None:
        text = sf.text or ""
        low = sf.rel.lower()
        for m in PEM.finditer(text):
            self.pem(sf, text, m)
        if not low.endswith(CODE):
            for m in TLS_CONF.finditer(text):
                for v in re.finditer(r"(?<![-!\w])\+?(?:TLS_?v?(1(?:[._][0-3])?)\b|(SSLv[23]))", m.group(1), re.I):
                    self.protocol(v.group(2) or {"1": "1.0"}.get(v.group(1), v.group(1).replace("_", ".")), sf.rel, sf.line_at(m.start(1)))
            return
        code, bare = _visible(sf)

        def uses_of(rx: "re.Pattern[str]") -> Iterator["re.Match[str]"]:
            return (m for m in rx.finditer(code) if bare[m.start()] == code[m.start()])

        for exts, rx, uses in TABLE:
            if low.endswith(exts):
                for m in uses_of(rx):
                    for u in uses(*(g or "" for g in m.groups())):
                        self.algorithm(u, sf.rel, sf.line_at(m.start()))
        for rx, fam in ((KEYGEN_CALL, "RSA"), (DSA_CALL, "DSA")):
            for m in uses_of(rx):
                self.algorithm(Use(fam, _key_size(code[m.end() - 1:m.end() + 200]), functions=KEYGEN), sf.rel, sf.line_at(m.start()))
        for m in uses_of(TLS):
            minor = next((g for g in m.groups() if g), "0")
            self.protocol(minor if minor.startswith("SSL") else "1.0" if minor == "TLSv1" else f"1.{minor[-1]}", sf.rel, sf.line_at(m.start()))

    def pem(self, sf: SourceFile, text: str, m: "re.Match[str]") -> None:
        line = sf.line_at(m.start())
        if m.group(2) != "CERTIFICATE":
            private = m.group(2) == "PRIVATE KEY"
            self.material("private-key" if private else "public-key", f"{m.group(1).strip() + ' ' if m.group(1) else ''}{'private' if private else 'public'} key",
                          sf.rel, line, "PEM")
            return
        props: Dict[str, Any] = {"certificateFormat": "X.509"}
        name = f"certificate ({sf.rel})"
        body = re.match(r"(?:\\n|[\sA-Za-z0-9+/=]){0,20000}", text[m.end():m.end() + 20000])
        try:
            der = base64.b64decode(re.sub(r"\\n|\s", "", body.group(0)) if body else "")
            c = certificate(der)
        except (ValueError, binascii.Error):
            c = None
        if c:
            props.update(subjectName=c["subject"], issuerName=c["issuer"], notValidBefore=c["before"], notValidAfter=c["after"])
            if c["signature"]:
                props["signatureAlgorithmRef"] = self.algorithm(c["signature"], sf.rel, line)
            if c["key"]:
                props["subjectPublicKeyRef"] = self.algorithm(c["key"], sf.rel, line)
        ref = f"crypto:certificate:{urllib.parse.quote(sf.rel)}:{line}"
        self.assets[ref] = Asset(ref, name, {"assetType": "certificate", "certificateProperties": props}, places={(sf.rel, line)})

    def link(self, findings: List[Any]) -> None:
        """Attach what vibeaudit's crypto rules report to the asset used on that line."""
        at: Dict[Tuple[str, int], List[Asset]] = {}
        for a in self.assets.values():
            for p in a.places:
                at.setdefault(p, []).append(a)
        for f in sorted(findings, key=lambda f: (f.rule_id, f.file, f.line)):
            if f.rule_id not in FINDING_RULES:
                continue
            where = f"{f.rule_id} {f.file}:{f.line}"
            for a in at.get((f.file, f.line), ()):
                a.rules.add(where)
            if (f.file, f.line) not in at:
                self.loose.append(where)

    # ---------------------------------------------------------------- output
    def render(self) -> str:
        comps: List[Dict[str, Any]] = []
        for a in sorted(self.assets.values(), key=lambda a: a.ref):
            if a.functions:
                a.crypto["algorithmProperties"]["cryptoFunctions"] = sorted(a.functions)
            props = [sbom.prop("crypto:status", status(a))]
            if a.weak:
                props.append(sbom.prop("crypto:weakness", a.weak))
            props += [sbom.prop("finding", r) for r in sorted(a.rules)]
            comps.append({"type": "cryptographic-asset", "bom-ref": a.ref, "name": a.name, "cryptoProperties": a.crypto, "properties": props,
                          "evidence": {"occurrences": [{"location": f, "line": n} for f, n in sorted(a.places)]}})
        for pid, c in self.libs.items():
            comps.append({"type": "library", "bom-ref": pid, "name": c.name, **({"version": c.version} if c.version else {}), "purl": pid,
                          "properties": [sbom.prop("direct", str(c.direct).lower()), *([] if c.version else [sbom.prop("unresolved", "true")])],
                          "evidence": {"occurrences": [{"location": f, "line": n} for f, n in sorted(c.places)]}})
        body = {"components": comps, "dependencies": [{"ref": "root", "dependsOn": [c["bom-ref"] for c in comps]}]}
        return sbom.envelope(self.inv.name, self.inv.timestamp, body, self.inv.version, [sbom.prop("finding", r) for r in self.loose])

    def text(self) -> str:
        out: List[str] = []
        for a in sorted(self.assets.values(), key=lambda a: (status(a) == "ok", a.crypto["assetType"], a.ref)):
            first = sorted(a.places)
            places = ", ".join(f"{f}:{n}" for f, n in first[:4]) + (f" and {len(first) - 4} more" if len(first) > 4 else "")
            out.append(f"{status(a):20} {a.name}{f' ({a.weak})' if a.weak else ''}: {places}" + (f" [{'; '.join(sorted(a.rules))}]" if a.rules else ""))
        out += [f"{'library':20} {c.name} {c.version or '(unresolved)'}" for c in self.libs.values()]
        out += [f"{'finding':20} {r}" for r in self.loose]
        return "\n".join([*out, "", self.summary()]) + "\n"

    def summary(self) -> str:
        n = {s: sum(status(a) == s for a in self.assets.values()) for s in ("weak", "quantum-vulnerable")}
        return (f"{len(self.assets)} cryptographic assets and {len(self.libs)} crypto libraries: {n['weak']} weak, {n['quantum-vulnerable']} "
                "quantum-vulnerable. For migration planning; not a list of vulnerabilities.")


def status(a: Asset) -> str:
    return "weak" if a.weak else "quantum-vulnerable" if a.quantum else "ok" if a.crypto["assetType"] in ("algorithm", "protocol") else "listed"


def cli(a: Any) -> int:
    import os

    from .config import project_options
    from .scanner import scan

    if not os.path.isdir(a.path):
        print(f"vibeaudit: not a directory: {a.path}", file=sys.stderr)
        return 2
    project = sbom.open_project(a.path, a.config, a.exclude)
    opts = project_options(a.path, a.config, offline=True, external="none")
    opts.excludes += a.exclude
    bom = Cbom(project).run()
    bom.link(scan(a.path, opts, project).findings)
    sbom.write(a.output, bom.text() if a.format == "text" else bom.render())
    if a.format != "text":
        print(f"vibeaudit: {bom.summary()}", file=sys.stderr)
    return 0


def demo(source: str, name: str = "app.py") -> List[str]:
    """The asset names found in one file's source (used by the tests)."""
    import tempfile
    from pathlib import Path

    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / name).write_text(source, encoding="utf-8")
        doc = json.loads(Cbom(Project(Path(tmp))).run().render())
    return [c["name"] for c in doc["components"]]
