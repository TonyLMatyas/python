#!/usr/bin/env python3
"""ssl_tool.py - decode certs/keys/CSRs and create self-signed SSL certificates.
Requires: pip install cryptography
"""
import argparse, datetime, getpass, os, re, sys
try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization as ser
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    from cryptography.x509.oid import NameOID
except ImportError:
    sys.exit("ERROR: missing dependency. Run: pip install cryptography")

OUT_DIR, KEY_BITS, VALID_DAYS = "ssl_folder", 2048, 365
HOST_RE = re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+$")
say = lambda msg: print(f"[*] {msg}", flush=True)

# --- Formatting helpers (openssl -text style) ---
def hexdump(data, indent, width=16):
    h = [f"{b:02x}" for b in data]
    rows = [":".join(h[i:i + width]) + (":" if i + width < len(h) else "") for i in range(0, len(h), width)]
    return "\n".join(" " * indent + r for r in rows)

num_hex = lambda n, i: hexdump(n.to_bytes((n.bit_length() + 7) // 8 or 1, "big"), i)
name_str = lambda name: ", ".join(f"{a.rfc4514_attribute_name}={a.value}" for a in name)
when = lambda dt: f"{dt:%b} {dt.day:2d} {dt:%H:%M:%S %Y} GMT"

def pubkey_text(pub, i=0):
    p = " " * i
    if isinstance(pub, rsa.RSAPublicKey):
        n = pub.public_numbers()
        return [f"{p}Subject Public Key Info:", f"{p}    Public Key Algorithm: rsaEncryption",
                f"{p}        Public-Key: ({pub.key_size} bit)", f"{p}        Modulus:",
                num_hex(n.n, i + 12), f"{p}        Exponent: {n.e} ({n.e:#x})"]
    if isinstance(pub, ec.EllipticCurvePublicKey):
        raw = pub.public_bytes(ser.Encoding.X962, ser.PublicFormat.UncompressedPoint)
        return [f"{p}Subject Public Key Info:", f"{p}    Public Key Algorithm: id-ecPublicKey",
                f"{p}        Public-Key: ({pub.key_size} bit)", f"{p}        pub:",
                hexdump(raw, i + 12), f"{p}        ASN1 OID: {pub.curve.name}"]
    return [f"{p}Subject Public Key Info: {type(pub).__name__}"]

# --- Decode helpers ---
def ext_text(exts, i):
    p, out = " " * i, []
    names = {"subjectAltName": "X509v3 Subject Alternative Name", "basicConstraints": "X509v3 Basic Constraints",
             "keyUsage": "X509v3 Key Usage", "extendedKeyUsage": "X509v3 Extended Key Usage",
             "subjectKeyIdentifier": "X509v3 Subject Key Identifier", "authorityKeyIdentifier": "X509v3 Authority Key Identifier"}
    for e in exts:
        v, out_name = e.value, names.get(e.oid._name, e.oid._name)
        out.append(f"{p}{out_name}: {'critical' if e.critical else ''}")
        if isinstance(v, x509.SubjectAlternativeName):
            gn = {x509.DNSName: "DNS", x509.IPAddress: "IP Address", x509.RFC822Name: "email", x509.UniformResourceIdentifier: "URI"}
            out.append(f"{p}    " + ", ".join(f"{gn.get(type(g), type(g).__name__)}:{g.value}" for g in v))
        elif isinstance(v, x509.BasicConstraints):
            out.append(f"{p}    CA:{str(v.ca).upper()}" + (f", pathlen:{v.path_length}" if v.path_length is not None else ""))
        elif isinstance(v, x509.KeyUsage):
            usages = ["digital_signature", "content_commitment", "key_encipherment", "data_encipherment", "key_agreement", "key_cert_sign", "crl_sign"]
            out.append(f"{p}    " + ", ".join(k for k in usages if getattr(v, k)))
        elif isinstance(v, x509.ExtendedKeyUsage): out.append(f"{p}    " + ", ".join(o._name for o in v))
        elif isinstance(v, x509.SubjectKeyIdentifier): out.append(f"{p}    {v.digest.hex(':').upper()}")
        elif isinstance(v, x509.AuthorityKeyIdentifier): out.append(f"{p}    keyid:{v.key_identifier.hex(':').upper()}")
        else: out.append(f"{p}    {v}")
    return out

def cert_text(c):
    serial = ":".join(f"{b:02x}" for b in c.serial_number.to_bytes((c.serial_number.bit_length() + 8) // 8, "big"))
    lines = ["Certificate:", "    Data:", f"        Version: {c.version.value + 1} ({c.version.value:#x})",
             "        Serial Number:", f"            {serial}", f"        Signature Algorithm: {c.signature_algorithm_oid._name}",
             f"        Issuer: {name_str(c.issuer)}", "        Validity", f"            Not Before: {when(c.not_valid_before_utc)}",
             f"            Not After : {when(c.not_valid_after_utc)}", f"        Subject: {name_str(c.subject)}"]
    lines += pubkey_text(c.public_key(), 8) + (["        X509v3 extensions:"] + ext_text(c.extensions, 12) if len(c.extensions) else [])
    return "\n".join(lines + [f"    Signature Algorithm: {c.signature_algorithm_oid._name}", "    Signature Value:", hexdump(c.signature, 8, 24)])

def csr_text(r):
    lines = ["Certificate Request:", "    Data:", "        Version: 1 (0x0)", f"        Subject: {name_str(r.subject)}"]
    lines += pubkey_text(r.public_key(), 8) + (["        Attributes:", "            Requested Extensions:"] + ext_text(r.extensions, 16) if len(r.extensions) else [])
    return "\n".join(lines + [f"    Signature Algorithm: {r.signature_algorithm_oid._name}", "    Signature Value:", hexdump(r.signature, 8, 24)])

def key_text(k):
    if isinstance(k, rsa.RSAPrivateKey):
        n = k.private_numbers(); e = n.public_numbers.e
        out = [f"Private-Key: ({k.key_size} bit, 2 primes)", "modulus:", num_hex(n.public_numbers.n, 4), f"publicExponent: {e} ({e:#x})"]
        for lbl, val in [("privateExponent", n.d), ("prime1", n.p), ("prime2", n.q), ("exponent1", n.dmp1), ("exponent2", n.dmq1), ("coefficient", n.iqmp)]:
            out += [f"{lbl}:", num_hex(val, 4)]
        return "\n".join(out)
    if isinstance(k, ec.EllipticCurvePrivateKey):
        raw = k.public_key().public_bytes(ser.Encoding.X962, ser.PublicFormat.UncompressedPoint)
        return "\n".join([f"Private-Key: ({k.key_size} bit)", "priv:", num_hex(k.private_numbers().private_value, 4), "pub:", hexdump(raw, 4), f"ASN1 OID: {k.curve.name}"])
    return f"Private-Key: {type(k).__name__} (text dump not supported)"

def decode(path):
    if not os.path.isfile(path): sys.exit(f"ERROR: file not found: {path}")
    say(f"Decoding {path}"); raw = open(path, "rb").read()
    blocks = list(re.finditer(rb"-----BEGIN ([A-Z ]+)-----.*?-----END \1-----", raw, re.S))
    if blocks:
        for m in blocks:
            lbl, data = m.group(1).decode(), m.group(0); print(f"\n--- {lbl} ---")
            try:
                if lbl == "CERTIFICATE": print(cert_text(x509.load_pem_x509_certificate(data)))
                elif lbl in ("CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST"): print(csr_text(x509.load_pem_x509_csr(data)))
                elif lbl == "PUBLIC KEY": print("\n".join(pubkey_text(ser.load_pem_public_key(data))))
                elif lbl.endswith("PRIVATE KEY"):
                    pw = getpass.getpass("Key is encrypted. Passphrase: ").encode() if (lbl == "ENCRYPTED PRIVATE KEY" or b"ENCRYPTED" in data) else None
                    print("WARNING: output below contains secret key material", file=sys.stderr)
                    print(key_text(ser.load_pem_private_key(data, pw)))
                else: print("(unsupported block type, skipped)")
            except Exception as e: print(f"ERROR: could not decode block: {e}")
        return
    for loader, show in ((x509.load_der_x509_certificate, cert_text), (x509.load_der_x509_csr, csr_text)):
        try: return print(show(loader(raw)))
        except ValueError: continue
    sys.exit("ERROR: unrecognised file format")

# --- Create self-signed certificate ---
def write_file(path, data, private=False):
    open(path, "wb").write(data)
    if private: os.chmod(path, 0o600)  # restrict private key permissions
    say(f"Wrote {path}")

def create(names, base):
    for n in names:
        if not HOST_RE.match(n[2:] if n.startswith("*.") else n): sys.exit(f"ERROR: invalid domain name: {n}")
    if os.path.exists(OUT_DIR): sys.exit(f"ERROR: directory '{OUT_DIR}' already exists. Move or remove it and retry.")
    while True:
        p1 = getpass.getpass("Passphrase for encrypted key: ")
        if p1 and p1 == getpass.getpass("Confirm passphrase: "): break
        print("Passphrase cannot be empty." if not p1 else "Passphrases do not match.")
    os.makedirs(OUT_DIR); say(f"Created directory ./{OUT_DIR}")
    out = lambda ext: os.path.join(OUT_DIR, f"{base}{ext}")

    # Generate RSA key (encrypted & plain)
    say(f"Generating {KEY_BITS}-bit RSA private key")
    key = rsa.generate_private_key(65537, KEY_BITS)
    enc_pem = key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.BestAvailableEncryption(p1.encode()))
    plain_pem = key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption())
    write_file(out(".key"), enc_pem, True); write_file(out(".nopass.key"), plain_pem, True)

    # Subject, SANs, CSR, and self-signed cert
    subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])])
    san = x509.SubjectAlternativeName([x509.DNSName(n) for n in names])
    say("Generating certificate signing request (CSR)")
    csr = x509.CertificateSigningRequestBuilder().subject_name(subj).add_extension(san, False).sign(key, hashes.SHA256())
    write_file(out(".csr"), csr.public_bytes(ser.Encoding.PEM))

    say(f"Generating self-signed certificate (valid {VALID_DAYS} days)")
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subj).issuer_name(subj).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(days=VALID_DAYS)).add_extension(san, False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), True).sign(key, hashes.SHA256()))
    cert_pem = cert.public_bytes(ser.Encoding.PEM)
    write_file(out(".crt"), cert_pem); write_file(out(".pem"), plain_pem + cert_pem, True); write_file(out("-chain.pem"), cert_pem)
    say(f"Done. Files are in ./{OUT_DIR}")

# --- CLI entry point ---
def main():
    p = argparse.ArgumentParser(description="Decode cert files and create self-signed SSL certificates.", add_help=False)
    p.add_argument("-h", "-help", "--help", action="help", help="show this help and exit")
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("-d", "--decode", metavar="FILE", help="decode a .key/.csr/.crt/.pem file")
    g.add_argument("-cs", "--create-single", metavar="DOMAIN", help="create cert for one domain")
    g.add_argument("-cm", "--create-multiple", metavar="DOMAIN", nargs="+", help="create cert for several domains")
    g.add_argument("-cw", "--create-wildcard", metavar="DOMAIN", help="create cert for *.DOMAIN and DOMAIN")
    a = p.parse_args()
    if a.decode: decode(a.decode)
    elif a.create_single: create([a.create_single], a.create_single)
    elif a.create_multiple: names = list(dict.fromkeys(a.create_multiple)); create(names, names[0])
    else: create([f"*.{a.create_wildcard}", a.create_wildcard], f"wildcard.{a.create_wildcard}")

if __name__ == "__main__":
    main()
