#!/usr/bin/env python3
"""
ncm_credential_extractor.py
============================

Extracts Spectrum NCM SSH credentials from DX NetOps
Spectrum / Spectrum OneClick via its REST API, decrypts the stored
password fields, and produces a deduplicated list of unique
(username, password, enable-password) triples - not a device/IP-to-
credential mapping, just the unique credential set.

How it works
------------
Spectrum stores NCM login credentials as model attributes, in two
places:

    0x12be8  USER_NAME             (plaintext)
    0x12be9  NCM_PASSWORD          (AES-256/ECB/PKCS7, OctetString)
    0x12bea  NCM_ENABLE_PASSWORD   (AES-256/ECB/PKCS7, OctetString)

1. On each device directly, when it has USE_LOCAL_AUTH_OVERRIDE set.
2. On its NCM "Device Family" (mtype 0x820006 - Cisco IOS, Juniper
   JUNOS, etc; confirmed live, 17 of them on a test instance), which
   carries the default credentials, but in the *list* attributes
   0x1336d/0x1336e/0x1336f (NCM_Username_List / NCM_Password_List /
   NCM_Enable_Password_List) rather than 0x12be8-0x12bea, used by any
   device in that family that doesn't locally override
   them. This script pulls both sets independently and folds them into
   the same pool before deduplicating - it does not resolve which
   device belongs to which family (HAS_DEVICE_FAMILY_REL), since that
   mapping isn't needed for a unique credential list.

The REST API serializes an OctetString attribute via its Java toString(),
which - for non-printable byte content such as ciphertext - renders as a
dot-separated string of decimal byte values, e.g. "18.244.6.201.9...".
That is the wire format this script expects to decrypt; if a value is
already printable (no dots / not all-numeric-dot-separated) it is treated
as already-plaintext and passed through unchanged.

REST flow
---------
1. POST {base}/spectrum/restful/models/getAllDevices - all devices.
2. POST {base}/spectrum/restful/models with an is-derived-from
   model-type=0x820006 filter - all NCM device families.
   Both list the requested-attribute ids above in the body and return
   a cursor; pagination is then just GET {base}/spectrum/restful/models
   following the server's own <link rel="next" href="..."/>.

Output
------
A single Voyence NCM importCredentials CSV (11 fields per row, after the "#" comment header line,
Account and Privilege rows) built from the deduplicated unique (username,
password, enable_password) triples seen across devices and device families -
no device name, IP, model handle, or per-triple usage count is kept in
the output (the run's stdout summary still reports aggregate counts).

This is still the single highest-value secret this tool produces, so
by default the CSV is never written to disk in the clear: you're
prompted for a passphrase (with confirmation), and the file is
AES-256-GCM encrypted (key via PBKDF2-HMAC-SHA256, random salt/nonce)
and written as "<path>.enc" at mode 600. Use --decrypt-output later to
read it back. Pass --no-output-encryption to opt out and get a plain
CSV instead (still forced to mode 600, but in the clear - only do this
if you understand the exposure).

First-time setup: the AES base key (one-time)
---------------------------------------------
Decrypting NCM passwords needs Spectrum's AES base key. It is NOT embedded in
the Java class; it is stored passphrase-wrapped in java/basekey.enc. Create
that file once, on the Spectrum server, from an interactive terminal:

    L=/usr/Spectrum/lib
    $SPECROOT/Java/bin/java -cp $L/util100.jar:$L/bcFIPS.jar:java \\
        NcmDecrypt --wrap java/basekey.enc

It prompts (no echo) for the base key, then a passphrase. Type your own
(you'll be asked to repeat it) or press Enter to have a random one generated;
a generated passphrase (XXXXX-XXXXX-XXXXX-XXXXX-XXXXX, uppercase, dashes
included) is shown once and cannot be recovered - save it in a password
manager and clear your terminal scrollback. If it is lost, re-run --wrap with
the base key. basekey.enc is written at mode 600; its salt and IV are stored
in the file header and are not secret.

On every run the script prompts for this passphrase and passes it to the Java
helper as the first stdin line (never argv or the environment). To skip the
prompt (e.g. automation), set NCM_DECRYPT_KEY to the raw base key instead; the
file is then not used. A wrong passphrase is detected at startup (3 attempts).

Usage
-----
Run directly on the Spectrum server itself - REST access is restricted to
loopback (see --host), since this script needs the local install's jars to
decrypt anything anyway (find_spectrum_jars()), so there's never a reason to
point it at a remote REST host.

    python3 ncm_credential_extractor.py --port 8443 --user admin \\
        --out Spectrum_NCM_unique_creds.csv
    # -> https://localhost:8443 by default; prompts for the base-key
    #    passphrase (see setup above), the OneClick admin password, then an
    #    output-encryption passphrase;
    #    writes Spectrum_NCM_unique_creds_<YYYYmmdd_HHMMSS>.csv.enc

    # If the SSL connector isn't enabled on this instance (check for a
    # commented-out 8443 Connector in tomcat/conf/server.xml):
    python3 ncm_credential_extractor.py --scheme http --port 8080 --user admin

    # Read an encrypted output file back later:
    python3 ncm_credential_extractor.py --decrypt-output Spectrum_NCM_unique_creds_20261208_190327.csv.enc > plain.csv

    # Sanity-check the crypto alone, no network call:
    python3 ncm_credential_extractor.py --decrypt-only "18.244.6.201..."
"""

import argparse
import getpass
import io
import os
import stat
import subprocess
import sys
try:
    import defusedxml.ElementTree as ET  # hardened against entity-expansion DoS, if available
except ImportError:
    import xml.etree.ElementTree as ET

import base64
import datetime
import ssl
import warnings

# Silence only cryptography's "Python 3.6 is no longer supported" notice
# (this script is routinely run on Spectrum hosts that ship Python 3.6).
# Must be registered before the first `cryptography` import below.
warnings.filterwarnings("ignore", message=r".*Python 3\.6 is no longer supported.*")
import urllib.request
import urllib.error

RS_NS = "http://www.ca.com/spectrum/restful/schema/request"
FILTER_NS = "http://www.ca.com/spectrum/restful/schema/filter"

ATTR_MODEL_NAME = 0x1006e
ATTR_USER_NAME = 0x12be8
ATTR_NCM_PASSWORD = 0x12be9
ATTR_NCM_ENABLE_PASSWORD = 0x12bea

# Device families do NOT use the single-value attributes above. Their
# credentials live in three parallel list attributes (the family view's
# Username / Password / Enable Password table - one row per credential set):
#     0x1336d  NCM_Username_List
#     0x1336e  NCM_Password_List         (encrypted, same format as 0x12be9)
#     0x1336f  NCM_Enable_Password_List  (encrypted, same format as 0x12bea)
ATTR_NCM_USERNAME_LIST = 0x1336d
ATTR_NCM_PASSWORD_LIST = 0x1336e
ATTR_NCM_ENABLE_PASSWORD_LIST = 0x1336f

# NCM "Device Family" model type (Cisco IOS, Juniper JUNOS, etc). A device
# whose own USE_LOCAL_AUTH_OVERRIDE attribute isn't set uses its family's
# credential lists (0x1336d/e/f, defined above) as the default credentials.
# NOTE: the single-value ids 0x12be8-0x12bea query cleanly against this
# mtype but are empty - that was the earlier "no creds" bug.
NCM_DEVICE_FAMILY_MTYPE = 0x820006

DECRYPT_FAILED_SENTINEL = "__DECRYPT_FAILED__"
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
JAVA_WRAPPER_DIR = os.path.join(SCRIPT_DIR, "java")


# --------------------------------------------------------------------------
# Crypto - delegated to CA's own com.aprisma.util.AESEncryption class via
# the java/NcmDecrypt.java wrapper, instead of reimplementing the cipher.
# --------------------------------------------------------------------------

def looks_like_dot_decimal_octets(value):
    """Mirrors OctetString.toString(): dot-separated decimal byte terms."""
    if not value:
        return False
    parts = value.split(".")
    if len(parts) < 2:
        return False
    for p in parts:
        if not p.isdigit():
            return False
        n = int(p)
        if n < 0 or n > 255:
            return False
    return True


SPECTRUM_ENV_FILE = "/opt/SPECTRUM/spectrum80.env"


def read_specroot(env_file=SPECTRUM_ENV_FILE):
    """
    Reads SPECROOT out of the Spectrum installer's own env file
    (/opt/SPECTRUM/spectrum80.env - plain KEY=value lines, not a shell
    script to source). This is the install's actual recorded root, so it
    takes priority over guessing /usr/Spectrum*. Returns None if the file
    or the key isn't present (e.g. a non-default install, or not on this
    host at all).
    """
    try:
        with open(env_file) as f:
            for line in f:
                line = line.strip()
                if line.startswith("SPECROOT="):
                    value = line.split("=", 1)[1].strip()
                    return value or None
    except OSError:
        pass
    return None


def warn_if_insecurely_writable(*paths, **kw):
    """
    Defense-in-depth: this script executes whatever SPECROOT (from
    SPECTRUM_ENV_FILE) resolves to - the java binary and
    util100.jar/bcFIPS.jar - with no integrity check beyond "the path
    exists". Checks, in order of how much trust each path carries:

      * root_owned=<path>: the env file that decides SPECROOT must be owned
        by root and not world-writable (group-writable is tolerated).
      * every other path, and its containing directory: must not be
        world-writable (group-writable and any owner are tolerated, since
        Spectrum is normally installed and owned by its service account).

    This only warns (doesn't block) since legitimate install layouts vary.
    """
    root_owned = kw.get("root_owned")
    problems = []

    def world_writable(path):
        try:
            return bool(os.stat(path).st_mode & stat.S_IWOTH)
        except OSError:
            return False

    if root_owned and os.path.isabs(root_owned):
        try:
            if os.stat(root_owned).st_uid != 0:
                problems.append("%s is not owned by root" % root_owned)
        except OSError:
            pass
        if world_writable(root_owned):
            problems.append("%s is world-writable" % root_owned)

    seen = set()
    for p in paths:
        if not p or not os.path.isabs(p):
            continue
        for c in (p, os.path.dirname(p)):
            if c and c not in seen:
                seen.add(c)
                if world_writable(c) and c != root_owned:
                    problems.append("%s is world-writable" % c)

    if problems:
        print(
            "WARNING: insecure permissions on files used to locate/run the "
            "Spectrum decryption jars (a writer could substitute a malicious "
            "jar or java binary this script would then execute):\n"
            + "\n".join("  " + x for x in problems),
            file=sys.stderr,
        )


def find_spectrum_jars():
    """
    Locate util100.jar and bcFIPS.jar, which contain the real
    com.aprisma.util.AESEncryption implementation and its crypto
    provider dependency, from a Spectrum installation.

    The only source of the install root is SPECROOT from the Spectrum
    installer's own env file (read_specroot()) - no override flag, no
    $SPECTRUM_HOME env var, no /usr/Spectrum* guessing. That file is the
    installer's own record of where Spectrum actually lives, so there's
    nothing more authoritative to fall back to; if it's missing or
    doesn't have SPECROOT, this script can't locate the jars at all.
    """
    home = read_specroot()
    if not home:
        return None, None
    util_jar = os.path.join(home, "lib", "util100.jar")
    bcfips_jar = os.path.join(home, "lib", "bcFIPS.jar")
    if os.path.isfile(util_jar) and os.path.isfile(bcfips_jar):
        return util_jar, bcfips_jar
    return None, None


def find_java_binary():
    """Same SPECROOT-only sourcing as find_spectrum_jars(); no override flag."""
    home = read_specroot()
    if home:
        c = os.path.join(home, "Java", "bin", "java")
        if os.path.isfile(c):
            return c
    return "java"  # fall back to PATH


class NcmJavaDecryptor:
    """
    Wraps a single long-lived `java NcmDecrypt` subprocess that decrypts
    one dot-decimal ciphertext value per stdin line, using CA's own
    AESEncryption class. Values that aren't ciphertext (empty, or
    already-plaintext) never get sent to the subprocess.

    The AES base key lives, passphrase-wrapped, in java/basekey.enc (create
    it once with `NcmDecrypt --wrap`). This class prompts for the passphrase
    (getpass, no echo) and sends it as the FIRST stdin line to the Java
    process, so it never appears in argv or the environment. If
    NCM_DECRYPT_KEY is set, Java uses that directly and no prompt happens.
    java_bin/util_jar/bcfips_jar are always auto-detected via SPECROOT
    (see find_java_binary()/find_spectrum_jars()) - there is no override.

    Requires a pre-compiled java/NcmDecrypt.class - this does NOT compile
    NcmDecrypt.java on demand. The customer-delivered package ships only
    the compiled .class (no javac/JDK is assumed to be present, and the
    .java source isn't included), so there's no on-the-fly compile path
    to fall back to. If you edit NcmDecrypt.java during development,
    recompile it yourself (see java/NcmDecrypt.java's own Usage comment)
    before running this script - it will not notice or do that for you.
    """

    def __init__(self):
        self.java_bin = find_java_binary()
        util_jar, bcfips_jar = find_spectrum_jars()
        if not util_jar or not bcfips_jar:
            raise RuntimeError(
                "Could not locate util100.jar/bcFIPS.jar via SPECROOT in %s."
                % SPECTRUM_ENV_FILE
            )
        if not os.path.isfile(os.path.join(JAVA_WRAPPER_DIR, "NcmDecrypt.class")):
            raise RuntimeError(
                "Missing %s - this script requires a pre-compiled NcmDecrypt.class "
                "(it does not compile NcmDecrypt.java on demand)." %
                os.path.join(JAVA_WRAPPER_DIR, "NcmDecrypt.class")
            )
        warn_if_insecurely_writable(
            SPECTRUM_ENV_FILE, util_jar, bcfips_jar,
            self.java_bin if os.path.isabs(self.java_bin) else None,
            root_owned=SPECTRUM_ENV_FILE,
        )

        use_env_key = bool(os.environ.get("NCM_DECRYPT_KEY"))
        keyfile = os.path.join(JAVA_WRAPPER_DIR, "basekey.enc")
        if not use_env_key and not os.path.isfile(keyfile):
            raise RuntimeError(
                "Missing %s - create it once with: java -cp "
                "util100.jar:bcFIPS.jar:%s NcmDecrypt --wrap %s"
                % (keyfile, JAVA_WRAPPER_DIR, keyfile)
            )

        classpath = os.pathsep.join([util_jar, bcfips_jar, JAVA_WRAPPER_DIR])
        cmd = [self.java_bin, "-Dncm.keyfile=" + keyfile,
               "-cp", classpath, "NcmDecrypt"]

        # Start the helper and confirm it accepted the passphrase (it replies
        # __READY__ once the base key is unwrapped) so a wrong passphrase
        # fails here, with a retry, not on the first decrypt after REST calls.
        attempts = 1 if use_env_key else 3
        for attempt in range(1, attempts + 1):
            passphrase = None
            if not use_env_key:
                passphrase = getpass.getpass("Base-key passphrase: ")
            self._proc = subprocess.Popen(
                cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, universal_newlines=True, bufsize=1,
            )
            if passphrase is not None:
                try:
                    self._proc.stdin.write(passphrase + "\n")
                    self._proc.stdin.flush()
                except (BrokenPipeError, OSError):
                    pass  # helper already exited; reported below
                passphrase = None
            ready = False
            while True:
                line = self._proc.stdout.readline()
                if not line:
                    break
                if line.rstrip("\n") == "__READY__":
                    ready = True
                    break
            if ready:
                return
            stderr = self._proc.stderr.read().strip()
            self._proc.wait()
            if use_env_key or attempt == attempts:
                raise RuntimeError(
                    "Could not unwrap the base key (wrong passphrase or bad "
                    "%s)%s" % (keyfile, (": " + stderr) if stderr else "")
                )
            print("Wrong passphrase - try again (%d of %d)." % (attempt, attempts),
                  file=sys.stderr)

    def decrypt(self, raw_value):
        """
        Decrypt a single REST-API-rendered NCM password/enable-password
        attribute value. Returns the plaintext string, or the original
        value unchanged if it isn't a dot-decimal ciphertext rendering
        (e.g. empty, or already-plaintext).
        """
        if raw_value is None or raw_value == "":
            return raw_value
        if not looks_like_dot_decimal_octets(raw_value):
            return raw_value

        self._proc.stdin.write(raw_value + "\n")
        self._proc.stdin.flush()
        line = self._proc.stdout.readline()
        if not line:
            stderr = self._proc.stderr.read()
            raise RuntimeError("NcmDecrypt subprocess closed unexpectedly: " + stderr)
        line = line.rstrip("\n")
        if line == DECRYPT_FAILED_SENTINEL:
            raise RuntimeError("Java AESEncryption failed to decrypt value")
        return line

    def close(self):
        try:
            self._proc.stdin.close()
        except Exception:
            pass
        self._proc.wait(timeout=5)


# --------------------------------------------------------------------------
# REST client
# --------------------------------------------------------------------------

class SpectrumRestClient:
    def __init__(self, base_url, user, password, verify=True, timeout=60):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        auth_token = base64.b64encode(
            ("%s:%s" % (user, password)).encode("utf-8")
        ).decode("ascii")
        self._auth_header = "Basic %s" % auth_token
        if verify:
            self._ssl_context = None
        else:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            self._ssl_context = ctx

    def _request(self, url, method="GET", data=None, content_type=None):
        headers = {"Accept": "application/xml", "Authorization": self._auth_header}
        if content_type:
            headers["Content-Type"] = content_type
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout, context=self._ssl_context) as resp:
                return resp.read().decode("utf-8")
        except urllib.error.HTTPError as e:
            body = e.read().decode("utf-8", errors="replace")
            raise RuntimeError(
                "HTTP %d from %s: %s" % (e.code, url, body)
            ) from e
        except urllib.error.URLError as e:
            if isinstance(e.reason, ssl.SSLError) and "WRONG_VERSION_NUMBER" in str(e.reason):
                raise RuntimeError(
                    "TLS handshake failed talking to %s (wrong version number) - this almost "
                    "always means that port is actually plain HTTP, not HTTPS. Either pass "
                    "--scheme http (if this Spectrum instance's SSL connector isn't enabled - "
                    "check for a commented-out 8443 Connector in tomcat/conf/server.xml), or "
                    "re-run with the correct HTTPS port for --scheme https." % url
                ) from e
            if isinstance(e.reason, ConnectionRefusedError):
                raise RuntimeError(
                    "Connection refused by %s - nothing is listening on that host/port/scheme "
                    "combination. Double-check --port and --scheme." % url
                ) from e
            raise RuntimeError("Could not reach %s: %s" % (url, e.reason)) from e

    def _paginated_models(self, url, body):
        """Shared POST-then-follow-next-link pagination for both model queries below."""
        xml_text = self._request(
            url, method="POST", data=body.encode("utf-8"),
            content_type="application/xml; charset=UTF-8",
        )
        while True:
            for model in self._parse_models(xml_text):
                yield model

            next_url = self._next_link(xml_text)
            if not next_url:
                return

            xml_text = self._request(next_url, method="GET")

    def get_all_devices(self, attr_ids, throttlesize=200):
        """
        Yields dicts of {attr_id_int: text_value} for every device model,
        following the server's <link rel="next" href="..."/> pagination.
        """
        attrs_xml = "".join(
            '<rs:requested-attribute id="0x%x"/>' % a for a in attr_ids
        )
        body = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<rs:model-request throttlesize="%d" xmlns:rs="%s">'
            "<rs:target-models/>"
            "%s"
            "</rs:model-request>"
        ) % (throttlesize, RS_NS, attrs_xml)

        url = "%s/spectrum/restful/models/getAllDevices" % self.base_url
        return self._paginated_models(url, body)

    def get_models_by_type(self, mtype, attr_ids, throttlesize=200):
        """
        Yields dicts of {attr_id_int: text_value} for every model whose type
        is (or derives from) mtype - e.g. NCM_DEVICE_FAMILY_MTYPE. Unlike
        get_all_devices, this goes through the generic /models search
        endpoint with an is-derived-from model-type filter.
        """
        attrs_xml = "".join(
            '<rs:requested-attribute id="0x%x"/>' % a for a in attr_ids
        )
        body = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<rs:model-request throttlesize="%d" xmlns:rs="%s" xmlns:filter="%s">'
            "<rs:target-models><rs:models-search><rs:search-criteria>"
            "<filter:filtered-models><filter:is-derived-from>"
            '<filter:model-type>0x%x</filter:model-type>'
            "</filter:is-derived-from></filter:filtered-models>"
            "</rs:search-criteria></rs:models-search></rs:target-models>"
            "%s"
            "</rs:model-request>"
        ) % (throttlesize, RS_NS, FILTER_NS, mtype, attrs_xml)

        url = "%s/spectrum/restful/models" % self.base_url
        return self._paginated_models(url, body)

    @staticmethod
    def _strip_ns(tag):
        return tag.split("}", 1)[-1] if "}" in tag else tag

    def _next_link(self, xml_text):
        root = ET.fromstring(xml_text)
        for el in root.iter():
            if self._strip_ns(el.tag) == "link" and el.get("rel") == "next":
                return el.get("href")
        return None

    def _parse_models(self, xml_text):
        root = ET.fromstring(xml_text)
        for model_el in root.iter():
            if self._strip_ns(model_el.tag) != "model":
                continue
            mh = model_el.get("mh") or model_el.get("model-handle")
            attrs = {}
            all_vals = {}  # attr id -> every value seen (list attributes repeat the element)
            for attr_el in model_el:
                tag = self._strip_ns(attr_el.tag)
                if tag == "attribute-list":
                    # List attribute: <attribute-list id=".."><instance oid="N" value=".."/>...
                    # Slots are positional (empty ones are kept) so parallel lists pair by oid.
                    lid = attr_el.get("id")
                    try:
                        lid_i = int(lid, 16) if lid.startswith("0x") else int(lid)
                    except (ValueError, AttributeError):
                        continue
                    inst = []
                    for i in attr_el:
                        if self._strip_ns(i.tag) != "instance":
                            continue
                        try:
                            oid = int(i.get("oid", "0"))
                        except (ValueError, TypeError):
                            continue  # malformed oid - skip this slot rather than crash the run
                        if oid < 0:
                            continue
                        inst.append((oid, (i.get("value") or "").strip()))
                    inst.sort(key=lambda t: t[0])
                    size = (inst[-1][0] + 1) if inst else 0
                    slots = [""] * size
                    for oid, v in inst:
                        slots[oid] = v
                    all_vals[lid_i] = slots
                    continue
                if tag != "attribute":
                    continue
                attr_id = attr_el.get("id")
                if attr_id is None:
                    continue
                try:
                    attr_id_i = int(attr_id, 16) if attr_id.startswith("0x") else int(attr_id)
                except ValueError:
                    continue
                val = (attr_el.text or "").strip()
                attrs[attr_id_i] = val
                all_vals.setdefault(attr_id_i, []).append(val)
            attrs["_all"] = all_vals
            attrs["_mh"] = mh
            yield attrs


# --------------------------------------------------------------------------
# Main extraction
# --------------------------------------------------------------------------

def _decrypt_row(model, decryptor, source, errors):
    """
    Shared per-model handling for both devices and device families: both
    carry the same USER_NAME/NCM_PASSWORD/NCM_ENABLE_PASSWORD attribute
    ids, so the decrypt logic is identical - only where the model came
    from (source: "device" or "family") differs.
    Returns a row dict, or None if the model has no NCM credentials set.
    """
    name = model.get(ATTR_MODEL_NAME, "")
    username = model.get(ATTR_USER_NAME, "")
    raw_pw = model.get(ATTR_NCM_PASSWORD, "")
    raw_enable = model.get(ATTR_NCM_ENABLE_PASSWORD, "")

    if not username and not raw_pw and not raw_enable:
        return None

    try:
        password = decryptor.decrypt(raw_pw)
    except Exception as e:
        password = ""
        errors.append((model.get("_mh"), name, "password", str(e)))

    try:
        enable_password = decryptor.decrypt(raw_enable)
    except Exception as e:
        enable_password = ""
        errors.append((model.get("_mh"), name, "enable_password", str(e)))

    return {
        "source": source,
        "model_handle": model.get("_mh", ""),
        "name": name,
        "username": username,
        "password": password,
        "enable_password": enable_password,
    }


def _decrypt_family_rows(model, decryptor, errors, debug=False):
    """
    Family models keep credentials in the parallel list attributes
    NCM_Username_List / NCM_Password_List / NCM_Enable_Password_List.
    Returns one row per index. Shorter lists are padded with "".
    """
    name = model.get(ATTR_MODEL_NAME, "")
    vals = model.get("_all", {})
    users = vals.get(ATTR_NCM_USERNAME_LIST, [])
    pws = vals.get(ATTR_NCM_PASSWORD_LIST, [])
    enables = vals.get(ATTR_NCM_ENABLE_PASSWORD_LIST, [])
    if debug:
        print("DEBUG family mh=%s name=%s users=%r pw_n=%d enable_n=%d" % (
            model.get("_mh"), name, users, len(pws), len(enables)), file=sys.stderr)
    n = max(len(users), len(pws), len(enables))
    if n and not (len(users) == len(pws) == len(enables)):
        errors.append((model.get("_mh"), name, "list-length",
                       "username/password/enable list lengths differ (%d/%d/%d); "
                       "padded, pairing may be misaligned" % (len(users), len(pws), len(enables))))
    rows = []
    for i in range(n):
        sub = {
            ATTR_MODEL_NAME: name,
            ATTR_USER_NAME: users[i] if i < len(users) else "",
            ATTR_NCM_PASSWORD: pws[i] if i < len(pws) else "",
            ATTR_NCM_ENABLE_PASSWORD: enables[i] if i < len(enables) else "",
            "_mh": model.get("_mh"),
        }
        row = _decrypt_row(sub, decryptor, "family", errors)
        if row:
            rows.append(row)
    return rows


def extract(client, decryptor, throttlesize, debug=False):
    """
    Pulls credentials from two independent places - no attempt is made to
    resolve which device belongs to which family; both sets just get
    decrypted and folded into the same pool of rows (and, from there, the
    deduplicated unique-credentials output):

    1. Devices with their own local USER_NAME/NCM_PASSWORD/NCM_ENABLE_PASSWORD
       (i.e. USE_LOCAL_AUTH_OVERRIDE set at the device level).
    2. NCM Device Families (Cisco IOS, Juniper JUNOS, etc.), which carry the
       default credentials in the NCM_*_List attributes (0x1336d/e/f),
       used by any device in that family that doesn't override them locally.
    """
    attr_ids = [ATTR_MODEL_NAME, ATTR_USER_NAME, ATTR_NCM_PASSWORD, ATTR_NCM_ENABLE_PASSWORD]
    rows = []
    errors = []
    stats = {"devices_scanned": 0, "families_scanned": 0}

    print("Scanning devices for local NCM credential overrides...", file=sys.stderr)
    for model in client.get_all_devices(attr_ids, throttlesize=throttlesize):
        stats["devices_scanned"] += 1
        row = _decrypt_row(model, decryptor, "device", errors)
        if row:
            rows.append(row)
    print("  %d device(s) scanned." % stats["devices_scanned"], file=sys.stderr)

    print("Scanning NCM device families for credentials...", file=sys.stderr)

    family_attr_ids = [ATTR_MODEL_NAME, ATTR_NCM_USERNAME_LIST,
                       ATTR_NCM_PASSWORD_LIST, ATTR_NCM_ENABLE_PASSWORD_LIST]
    for model in client.get_models_by_type(NCM_DEVICE_FAMILY_MTYPE, family_attr_ids, throttlesize=throttlesize):
        stats["families_scanned"] += 1
        rows.extend(_decrypt_family_rows(model, decryptor, errors, debug=debug))
    print("  %d device family(ies) scanned." % stats["families_scanned"], file=sys.stderr)

    return rows, errors, stats


def _csv_field(value, always_quote=False):
    value = "" if value is None else str(value)
    if always_quote or any(c in value for c in ',"\r\n'):
        return '"%s"' % value.replace('"', '""')
    return value


CREDENTIAL_CSV_HEADER = (
    "#CREDENTIAL_NAME,CREDENTIAL_TYPE,COMMUNITY_STRING:RO,COMMUNITY_STRING:RW,"
    "ACCOUNT:USERNAME,ACCOUNT:PASSWORD,ACCOUNT:EXTERNAL AUTHENTICATION,"
    "PRIVILEGE:PASSWORD,UNIQUE,LENGTH,SECURE(PrivPassOnly)")


def rows_to_voyence_csv_bytes(rows):
    """
    Voyence NCM bulk-import credentials format: "#" comment header line, then 11 fields per row:
      1 name (always double-quoted)  2 type (Account|Privilege)
      3 community RO  4 community RW (blank)
      5 ACCOUNT:USERNAME  6 ACCOUNT:PASSWORD  7 external auth (N)
      8 PRIVILEGE:PASSWORD  9 UNIQUE (N)  10 LENGTH (blank)
      11 SECURE (Y on Privilege rows)
    One Privilege row per unique enable password (listed first) and one
    Account row per unique (username, password). The format has no link
    between Account and Privilege credentials.
    """
    lines = [CREDENTIAL_CSV_HEADER]

    def emit(fields):
        lines.append(",".join(_csv_field(f, always_quote=(i == 0))
                              for i, f in enumerate(fields)))

    seen_priv = set()
    for r in rows:
        e = r["enable_password"]
        if e and e not in seen_priv:
            seen_priv.add(e)
            emit(["SPECTRUM_NCM_ENABLE_%03d" % len(seen_priv), "Privilege",
                  "", "", "", "", "", e, "N", "", "Y"])
    seen_acct = set()
    for r in rows:
        key = (r["username"], r["password"])
        if not (r["username"] or r["password"]) or key in seen_acct:
            continue  # enable-only entry, or duplicate account
        seen_acct.add(key)
        emit(["SPECTRUM_NCM_ACCOUNT_%03d" % len(seen_acct), "Account",
              "", "", r["username"], r["password"], "N", "", "N", "", ""])
    return ("\n".join(lines) + "\n").encode("utf-8")


# --------------------------------------------------------------------------
# Output encryption - the decrypted credentials are the single highest-value
# secret this tool produces, so by default they never touch disk in the
# clear. The CSV bytes are encrypted with a key derived (PBKDF2-HMAC-SHA256,
# 600k iterations, random 16-byte salt per file) from a passphrase chosen
# at run time, then sealed with AES-256-GCM (random 12-byte nonce per file,
# authenticated so tampering/corruption is detected on decrypt).
#
# On-disk format: MAGIC(4) | salt(16) | nonce(12) | ciphertext+tag
# --------------------------------------------------------------------------

ENC_MAGIC = b"NCM1"
PBKDF2_ITERATIONS = 600_000


def _derive_key(passphrase, salt):
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives import hashes
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(), length=32, salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    return kdf.derive(passphrase.encode("utf-8"))


def encrypt_bytes(plaintext, passphrase):
    import secrets
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    key = _derive_key(passphrase, salt)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, None)
    return ENC_MAGIC + salt + nonce + ciphertext


def decrypt_bytes(blob, passphrase):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    if blob[:4] != ENC_MAGIC:
        raise ValueError("Not an ncm_credential_extractor encrypted file (bad magic header).")
    salt, nonce, ciphertext = blob[4:20], blob[20:32], blob[32:]
    key = _derive_key(passphrase, salt)
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, None)
    except Exception:
        raise ValueError("Decryption failed - wrong passphrase, or the file is corrupted.")


def generate_passphrase():
    """A random, URL-safe passphrase with far more entropy than PBKDF2 needs."""
    import secrets
    return secrets.token_urlsafe(18)  # ~24 chars, ~144 bits


def prompt_new_passphrase(label):
    while True:
        p1 = getpass.getpass(
            "%s (press Enter with no input to auto-generate one instead): " % label
        )
        if not p1:
            generated = generate_passphrase()
            print(
                "Generated passphrase (shown once - save it now, it cannot be\n"
                "recovered or re-displayed; you'll need it to decrypt the output\n"
                "later with --decrypt-output):\n\n    %s\n" % generated,
                file=sys.stderr,
            )
            return generated

        p2 = getpass.getpass("Confirm %s: " % label.lower())
        if p1 == p2:
            return p1
        print("Passphrases did not match - try again.", file=sys.stderr)


def timestamped_path(path):
    """ncm_x.csv -> ncm_x_20261208_190327.csv (so runs never overwrite each other)."""
    stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    root, ext = os.path.splitext(path)
    return "%s_%s%s" % (root, stamp, ext)


def write_csv(path, rows, passphrase=None):
    """
    Writes rows as CSV. If passphrase is given, the CSV bytes are AES-GCM
    encrypted (see encrypt_bytes) and a ".enc" suffix is appended to path
    unless it's already there; otherwise, writes plain CSV (chmod 600
    regardless, since even an "unencrypted by choice" output shouldn't
    default to umask-determined group/world-readable permissions).
    Returns the actual path written.
    """
    data = rows_to_voyence_csv_bytes(rows)
    if passphrase:
        data = encrypt_bytes(data, passphrase)
        if not path.endswith(".enc"):
            path = path + ".enc"

    # O_EXCL: refuse to clobber an existing file (e.g. two runs in the same second).
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    return path


def unique_credentials(rows):
    """
    Deduplicates to unique (username, password, enable_password) triples
    across both devices and device families, sorted most-used first. Each
    dict carries a "count" of how many source models used that triple, used
    for the sort and the stdout summary - no device/IP/family identity is
    kept, since the goal is a unique credential list, not a device-to-
    credential map. "count" is NOT written to the output CSV (see write_csv
    in main(), which passes fieldnames without "count").
    """
    seen = {}
    for r in rows:
        key = (r["username"], r["password"], r["enable_password"])
        seen[key] = seen.get(key, 0) + 1
    return [
        {"username": u, "password": p, "enable_password": e, "count": c}
        for (u, p, e), c in sorted(seen.items(), key=lambda kv: -kv[1])
    ]


def print_banner(args):
    lines = [
        "",
        "=" * 72,
        " Spectrum NCM credential extractor",
        "=" * 72,
        " Collects the SSH logins that Spectrum NCM uses",
        " to reach your network devices, from the local OneClick server",
        " (REST access is restricted to loopback - see --help on --host):",
        "   - devices that have their own local credential override",
        "   - device families (Cisco IOS, Juniper JUNOS, ...) that define",
        "     credentials used by their devices",
        " Passwords are decrypted and merged into a list of UNIQUE",
        " (username, password, enable password) sets. Device names and IPs",
        " are not included in the output.",
        "",
    ]
    if args.scheme == "http":
        lines += [" WARNING: --scheme http is set; the REST login and every recovered",
                  " password will cross the loopback interface unencrypted.", ""]
    if args.no_output_encryption:
        lines += [" WARNING: --no-output-encryption is set; the output file will hold",
                  " every password in plain text.", ""]
    else:
        lines += [" Why a passphrase? The output holds every discovered SSH password, so",
                  " it is encrypted rather than saved in the clear. You will choose a",
                  " passphrase after entering your OneClick admin login; keep it, as you",
                  " will need it to read the file later (--decrypt-output).", ""]
    lines += [" You will be asked for (unless given on the command line): Spectrum",
              " OneClick admin username, admin password, REST port, and the output",
              " file passphrase.", "=" * 72, ""]
    print("\n".join(lines), file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--host", default="localhost", choices=["localhost", "127.0.0.1", "::1"],
                         help="Spectrum OneClick REST host. Restricted to loopback: this script "
                              "always needs util100.jar/bcFIPS.jar/java from a local Spectrum "
                              "install to decrypt anything (see find_spectrum_jars()), so the "
                              "only supported setup is running it directly on the Spectrum server "
                              "against its own REST API - never a remote one.")
    parser.add_argument("--port", type=int, default=None,
                         help="REST port (prompted if omitted; Enter accepts the scheme's default: "
                              "8443 for https, 8080 for http)")
    parser.add_argument("--scheme", default="https", choices=["https", "http"],
                         help="REST scheme (default: https). Pass --scheme http only if your "
                              "Spectrum instance's SSL connector isn't enabled (check for a "
                              "commented-out 8443 Connector in tomcat/conf/server.xml) - otherwise "
                              "REST credentials and every recovered device password would cross "
                              "the loopback interface in cleartext.")
    parser.add_argument("--user", help="Spectrum OneClick admin username (prompted if omitted)")
    parser.add_argument("--password", help="Spectrum OneClick admin password (prompted if omitted)")
    parser.add_argument("--insecure", action="store_true",
                         help="Skip TLS certificate verification. CAUTION: even against "
                              "loopback, this is the one check that would catch a rogue local "
                              "process impersonating the Spectrum REST port (e.g. bound before "
                              "the real one started) - with this set, such a listener could "
                              "capture your OneClick admin login undetected.")
    parser.add_argument("--throttlesize", type=int, default=200)
    parser.add_argument("--debug-families", action="store_true",
                         help="Print each family's raw username list and list lengths to stderr "
                              "(no passwords) to verify the list wire format.")
    parser.add_argument("--out", default="Spectrum_NCM_unique_creds.csv",
                         help="Unique credential CSV output path; a _YYYYmmdd_HHMMSS timestamp is added "
                              "before the extension so runs never overwrite each other. No per-device/IP mapping "
                              "is produced - just the deduplicated set of "
                              "(username, password, enable_password) triples seen across "
                              "both devices and NCM device families.")
    parser.add_argument("--decrypt-only", metavar="VALUE",
                         help="Skip the REST call; just decrypt a single dot-decimal "
                              "octet-string value for testing and exit.")
    parser.add_argument("--no-output-encryption", action="store_true",
                         help="CAUTION: write the output CSVs in plain text instead of "
                              "passphrase-encrypted. The files then hold every device's "
                              "SSH credentials in the clear, readable by anyone whose "
                              "permissions on this host allow reading the file (which "
                              "depends on umask, not something this script controls).")
    parser.add_argument("--output-passphrase",
                         help="Passphrase to encrypt the output CSVs with. CAUTION: a value "
                              "given here is visible to other local users via `ps`. Omit this "
                              "and you'll be prompted (with confirmation) instead.")
    parser.add_argument("--decrypt-output", metavar="ENC_FILE",
                         help="Decrypt a previously written *.csv.enc file and print its CSV "
                              "contents to stdout (prompts for the passphrase). No REST call "
                              "is made; all other options except --output-passphrase are ignored.")
    args = parser.parse_args()

    # Fail fast (before the slow REST scan) if output encryption is needed
    # but the 'cryptography' package is missing.
    if args.decrypt_output or (not args.decrypt_only and not args.no_output_encryption):
        try:
            import cryptography  # noqa: F401
        except ImportError:
            print("ERROR: the Python 'cryptography' package is required for output "
                  "encryption.\n"
                  "  Install it with:  python3 -m pip install --user cryptography\n"
                  "  (Rocky/RHEL 9:    sudo dnf install python3-cryptography)\n"
                  "  or re-run with --no-output-encryption to write a plaintext CSV.",
                  file=sys.stderr)
            sys.exit(2)

    if args.decrypt_output:
        passphrase = args.output_passphrase or getpass.getpass(
            "Passphrase for %s: " % args.decrypt_output)
        with open(args.decrypt_output, "rb") as f:
            blob = f.read()
        try:
            plaintext = decrypt_bytes(blob, passphrase)
        except ValueError as e:
            print("ERROR: %s" % e, file=sys.stderr)
            sys.exit(1)
        sys.stdout.write(plaintext.decode("utf-8"))
        return

    try:
        decryptor = NcmJavaDecryptor()
    except RuntimeError as e:
        print("ERROR: %s" % e, file=sys.stderr)
        sys.exit(2)

    try:
        if args.decrypt_only:
            print(decryptor.decrypt(args.decrypt_only))
            return

        if not args.host:
            print("ERROR: --host is required unless using --decrypt-only.", file=sys.stderr)
            sys.exit(2)

        print_banner(args)

        rest_user = args.user
        if not rest_user:
            rest_user = input("Spectrum OneClick admin username: ").strip()
            if not rest_user:
                print("ERROR: a REST API username is required.", file=sys.stderr)
                sys.exit(2)

        password = args.password or getpass.getpass("Spectrum OneClick admin password: ")

        port = args.port
        if port is None:
            default_port = 8443 if args.scheme == "https" else 8080
            while True:
                reply = input("Spectrum OneClick REST port [%d]: " % default_port).strip()
                if not reply:
                    port = default_port
                    break
                if reply.isdigit() and 0 < int(reply) < 65536:
                    port = int(reply)
                    break
                print("Please enter a port number between 1 and 65535.", file=sys.stderr)

        output_passphrase = None
        if not args.no_output_encryption:
            output_passphrase = args.output_passphrase or prompt_new_passphrase(
                "Output file passphrase")

        base_url = "%s://%s:%d" % (args.scheme, args.host, port)
        client = SpectrumRestClient(base_url, rest_user, password, verify=not args.insecure)

        try:
            rows, errors, stats = extract(client, decryptor, args.throttlesize, debug=args.debug_families)
        except RuntimeError as e:
            print("\nERROR: %s" % e, file=sys.stderr)
            sys.exit(1)
    finally:
        decryptor.close()

    uniq = unique_credentials(rows)
    out_path = write_csv(timestamped_path(args.out), uniq,
                          passphrase=output_passphrase)

    dev_rows = [r for r in rows if r["source"] == "device"]
    fam_rows = [r for r in rows if r["source"] == "family"]
    fam_with_creds = len({r["model_handle"] for r in fam_rows})
    print()
    print("Summary")
    print("-------")
    print("Devices scanned:                              %d" % stats["devices_scanned"])
    print("  with local credential overrides:            %d" % len(dev_rows))
    print("Device families scanned:                      %d" % stats["families_scanned"])
    print("  with credentials defined:                   %d" % fam_with_creds)
    print("  credential sets across those families:      %d" % len(fam_rows))
    print("Unique (username, password, enable_password): %d" % len(uniq))
    print("\nOutput written to: %s" % out_path)
    if output_passphrase:
        print("File is AES-256-GCM encrypted (chmod 600). Decrypt with:\n"
              "  python3 %s --decrypt-output %s > plaintext.csv" % (sys.argv[0], out_path))
    else:
        print("WARNING: output CSV is plain text (--no-output-encryption was set).",
              file=sys.stderr)
    if errors:
        print("\n%d decrypt error(s) occurred:" % len(errors), file=sys.stderr)
        for mh, name, field, msg in errors:
            print("  mh=%s device=%s field=%s: %s" % (mh, name, field, msg), file=sys.stderr)


if __name__ == "__main__":
    main()
