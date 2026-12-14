# NetOps NCM Credential Export

Extracts the SSH credentials that DX NetOps Spectrum NCM uses to log in to managed devices, decrypts them, and writes a **deduplicated list of unique `(username, password, enable_password)` triples**. It is not a device-to-credential mapping: no device name, IP, or model handle is kept in the output.

> **Warning:** the output is the most sensitive artifact this tool produces. By default it is encrypted (AES-256-GCM) and written at mode 600. Only use `--no-output-encryption` if you understand the exposure. Run this only on systems you are authorized to administer.

## Contents

| Path | Purpose |
|------|---------|
| `ncm_credential_extractor.py` | Main CLI. Queries the Spectrum OneClick REST API, decrypts, dedupes, and writes the output. |
| `java/NcmDecrypt.java` (+ `.class`) | Thin wrapper around Spectrum's own `com.aprisma.util.AESEncryption`, so decryption uses the product's real implementation. |
| `java/basekey.enc` | *Not in the repo.* Passphrase-wrapped AES base key, obtained from Broadcom support along with its passphrase (see setup). |

## How it works

Spectrum stores NCM credentials as model attributes (`USER_NAME` `0x12be8`, `NCM_PASSWORD` `0x12be9`, `NCM_ENABLE_PASSWORD` `0x12bea`) in two places:

1. **On devices** that have `USE_LOCAL_AUTH_OVERRIDE` set.
2. **On NCM Device Families** (mtype `0x820006`, such as Cisco IOS or Juniper JUNOS). These hold the default credentials in the list attributes `0x1336d`, `0x1336e` and `0x1336f`.

The script pulls both sets through the REST API (`getAllDevices` and a model query for device families, with cursor pagination). It decrypts each password with the Java helper, folds everything into one pool, and removes duplicates. It does not work out which device belongs to which family, because a unique list doesn't need that.

## Requirements

- Run **on Spectrum OneClick server directly**. `--host` is restricted to loopback because the script needs the local install's `util100.jar`, `bcFIPS.jar` and Java binary to decrypt.
- Python 3 with the [`cryptography`](https://pypi.org/project/cryptography/) package, used for the output encryption. Install with `sudo dnf install python3-cryptography` (Rocky/RHEL) or `python3 -m pip install --user cryptography`. If you can't install it, you can run with `--no-output-encryption` instead, but the output is then a plaintext CSV of every password (see [Usage](#usage)).
- A Spectrum OneClick admin account.
- `basekey.enc` and its passphrase, obtained through a Broadcom support case (see below).

## First-time setup: obtain the base key

The Spectrum AES base key is not embedded in the Java class. It is stored passphrase-wrapped in `java/basekey.enc`. **To obtain `basekey.enc` and its passphrase, create a Broadcom support case.** Support will provide both.

Once you have them:

1. Place `basekey.enc` at `java/basekey.enc` on the Spectrum server.
2. Keep the passphrase in a password manager.

On each run the script prompts for this passphrase and passes it to the Java helper on stdin, never through argv or the environment.

## Usage

```bash
python3 ncm_credential_extractor.py --port 8443 --user admin \
    --out Spectrum_NCM_unique_creds.csv
```

This connects to `https://localhost:8443`. It prompts for the base-key passphrase, the OneClick admin password, and an output-encryption passphrase (with confirmation). It then writes `Spectrum_NCM_unique_creds_<YYYYmmdd_HHMMSS>.csv.enc`.

If the SSL connector isn't enabled (look for a commented-out 8443 `Connector` in `tomcat/conf/server.xml`), use plain HTTP. Credentials then cross the loopback interface in cleartext:

```bash
python3 ncm_credential_extractor.py --scheme http --port 8080 --user admin
```

To skip output encryption (for example, if the `cryptography` package isn't installed), pass `--no-output-encryption`. The script then writes a plain `.csv` containing every discovered password in cleartext (still mode 600), so delete it when you're done:

```bash
python3 ncm_credential_extractor.py --port 8443 --user admin --no-output-encryption
```

Read an encrypted output file back:

```bash
python3 ncm_credential_extractor.py --decrypt-output Spectrum_NCM_unique_creds_20261208_190327.csv.enc > plain.csv
```

Sanity-check the crypto alone, with no network call:

```bash
python3 ncm_credential_extractor.py --decrypt-only "18.244.6.201..."
```

### Options

| Option | Description |
|--------|-------------|
| `--host` | REST host: `localhost`, `127.0.0.1` or `::1` (default `localhost`). |
| `--port` | REST port. Prompted if omitted (8443 for https, 8080 for http). |
| `--scheme` | `https` (default) or `http`. |
| `--user`, `--password` | OneClick admin credentials. Prompted if omitted. Avoid `--password` because it shows up in `ps`. |
| `--insecure` | Skip TLS certificate verification. Not recommended. |
| `--throttlesize` | REST page size (default 200). |
| `--debug-families` | Print raw per-family username lists and list lengths to stderr (no passwords). |
| `--out` | Output CSV path. A timestamp is inserted before the extension. |
| `--no-output-encryption` | Write a plain CSV (still mode 600). |
| `--output-passphrase` | Output-encryption passphrase. Avoid it because it shows up in `ps`. |
| `--decrypt-output ENC_FILE` | Decrypt a `.csv.enc` file to stdout and exit. |
| `--decrypt-only VALUE` | Decrypt one dot-decimal value and exit. |

## Output

A CSV with the template's `#CREDENTIAL_NAME,...` comment header line in the Voyence NCM `importCredentials` format (11 fields per row, matching the NCM bulk-import template), built from the unique triples:

- One `Privilege` row per unique enable password (`SPECTRUM_NCM_ENABLE_001`, ...), with the password in field 8.
- One `Account` row per unique username/password (`SPECTRUM_NCM_ACCOUNT_001`, ...), with the username in field 5 and the password in field 6. The format has no link between `Account` and `Privilege` credentials.
- Credential names are double-quoted. Other fields are quoted only when they contain a comma, quote or newline.

By default the file is stored as `<out>_<timestamp>.csv.enc`:

- Cipher: AES-256-GCM.
- Key derivation: PBKDF2-HMAC-SHA256 with a random salt and nonce.
- File mode: 600.

The run also prints aggregate counts to stdout.

## Importing credentials into NetOps NCM

Decrypt credential file:
python3 ncm_credential_extractor.py --decrypt-output Spectrum_NCM_unique_creds_20261208_190327.csv.enc > plaintext.csv

[root@server]# source /etc/voyence.conf
[root@server]# $VOYENCE_HOME/tools/build-import/runCmd.sh 
login as admin account, it will prompt for credentials...

cmd > importCredentials global plaintext.csv false

Expected example output:

Creating Privilege Password:SPECTRUM_NCM_ENABLE_001
Creating Account:SPECTRUM_NCM_ACCOUNT_001

Delete plaintext.csv after successful import.

## Wire format note

The REST API renders an encrypted `OctetString` attribute through Java's `toString()`, which gives dot-separated decimal byte values (for example `18.244.6.201.9...`). The script decrypts that format. A value that is already printable is passed through unchanged.
