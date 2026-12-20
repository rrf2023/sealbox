
# Sealbox

**Offline-first desktop encryption for private messages and files.**

Sealbox is an open-source desktop application for encrypting text messages and files using public-key cryptography, password-based encryption, or a combination of both.

It is designed for local operation. No Sealbox account, remote server, cloud storage or internet connection is required for encryption and decryption.

## Features

- **Private messaging:** encrypt messages for recipients using their public identities.
- **Digital signatures:** verify the sender and integrity of public-key signed messages.
- **Password encryption:** protect messages and files using strong passwords.
- **Combined encryption:** require both a password and recipient's private identity.
- **File encryption:** protect documents, archives, photographs, audio, video and other files.
- **Identity protection:** encrypted private identity vault protected by a master password.
- **Password generator:** generate strong random passwords locally.
- **Encrypted backups:** export and restore protected identity backups.

## Project status

**Current version: 1.3.0**

The current binary release targets 64-bit Linux Mint 22 and Ubuntu 24.04.

The application source is available for inspection and modification. Build instructions currently cover the 64-bit Linux Mint 22 and Ubuntu 24.04 package.

## Security

Sealbox uses established cryptographic primitives through libsodium and PyNaCl, including Argon2id, XChaCha20-Poly1305, X25519 and Ed25519.

The software has not undergone an independent professional security audit. It should not be treated as a certified or audited security product.

Read the security model and limitations in this manual before relying on Sealbox for sensitive information.

## Licence

Sealbox is distributed under the MIT Licence. See [LICENSE](LICENSE).


---

## Contents

1. [What Sealbox does](#what-sealbox-does)
2. [Installation](#installation)
3. [First launch and master password](#first-launch-and-master-password)
4. [The main window](#the-main-window)
5. [Set up a contact](#set-up-a-contact)
6. [Encrypt and decrypt text messages](#encrypt-and-decrypt-text-messages)
7. [Encrypt files](#encrypt-files)
8. [Decrypt files](#decrypt-files)
9. [Identity backups and recovery](#identity-backups-and-recovery)
10. [Change your master password](#change-your-master-password)
11. [Create a new identity](#create-a-new-identity)
12. [Keyboard shortcuts](#keyboard-shortcuts)
13. [Where Sealbox stores data](#where-sealbox-stores-data)
14. [Security model and limitations](#security-model-and-limitations)
15. [Troubleshooting](#troubleshooting)
16. [Uninstalling](#uninstalling)
17. [Build from source](#build-from-source)

---

## What Sealbox does

Sealbox has two main work areas:

- **Text messaging:** encrypt a text message for a contact. Public-key messages are signed by the sender, so the recipient can verify who created the message and detect changes. Password-only and combined messages use authenticated encryption but do not include a sender signature.
- **File encryption:** protect arbitrary files, including documents, archives, photographs, audio, video and other binary data. Choose one of three encryption modes.

### File encryption modes

| Mode | What is needed to decrypt | Typical use |
|---|---|---|
| **Password only** | The file password | Sending an encrypted file to someone without exchanging Sealbox identities |
| **Public key** | The recipient's Sealbox identity and private key | Sending a file to a known Sealbox contact without sharing a password |
| **Password + public key** | Both the file password and the recipient's Sealbox identity | Requiring two independent factors for access |

The combined mode is not an either/or choice. The password alone is insufficient, and the recipient's private identity alone is insufficient. Both are required.

Sealbox is designed to work locally. It does not need a Sealbox account, remote server, cloud storage or network connection for encryption and decryption. You can transfer encrypted messages, public identity files, backups and encrypted files using any channel you choose.

## Installation

The supplied package is for **64-bit Linux Mint 22 / Ubuntu 24.04** systems.

1. Download `sealbox_1.3.0_amd64.deb`.
2. Open a terminal in the directory where the package was downloaded. For the usual Downloads directory:

   ```bash
   cd ~/Downloads
   ```

3. Install it:

   ```bash
   sudo apt install ./sealbox_1.3.0_amd64.deb
   ```

   APT will install the required system dependencies.

4. Start Sealbox from the application menu, or run:

   ```bash
   sealbox
   ```

To check the installed version:

```bash
sealbox --version
```

The application needs a working GNOME Keyring Secret Service. On a normal Linux Mint desktop session, GNOME Keyring is generally started automatically when you log in. Do not disable or remove it: Sealbox uses it to store the encrypted identity vault.

## First launch and master password

On its first launch, Sealbox creates a cryptographic identity for this installation. Before creating it, the application asks you to choose a **master password** and enter it a second time for confirmation.

- The master password must contain at least **12 characters**.
- Use a unique password that you do not use for another account or service.
- Prefer a long passphrase or a randomly generated password.
- Keep a secure record of it. Sealbox cannot recover a forgotten master password.

The master password protects your private identity vault. Sealbox derives an encryption key from the password using Argon2id and uses authenticated encryption to protect the identity data. The encrypted vault is stored in GNOME Keyring. The master password itself is not saved by Sealbox.

After the identity has been created, Sealbox asks for the master password each time you start the application. Enter it to unlock your identity.

### Upgrading from Sealbox 1.1.0

If Sealbox finds an existing 1.1.0 identity in GNOME Keyring, it offers to protect that identity with a new master password. This is an in-place migration:

1. Sealbox reads the existing identity.
2. It creates the encrypted identity vault.
3. It reads the vault back and validates that it contains the same identity.
4. Only after successful validation does it remove the old unencrypted identity entries.

If you cancel migration or it fails, the old identity is retained. Do not manually delete GNOME Keyring entries or reset the keyring as a troubleshooting step. If the identity cannot be unlocked or migrated, stop and investigate before making changes to the keyring.

## The main window

The main window has three main areas:

- **Contacts** on the left: imported identities. A lock symbol indicates a verified contact; a warning symbol indicates an unverified contact.
- **Message editor** in the upper central area: enter plaintext here, or read the result of a successful decryption here.
- **Encrypted message** in the lower central area: encrypted, encoded message text appears here. Paste a received encrypted message into this area before decrypting it.

The buttons below the upper editor are:

- **Encrypt:** choose public-key signed encryption, password-only encryption, or combined password + public-key encryption.
- **Decrypt:** identify the message format, then authenticate and decrypt it using the required key and/or password.
- **Copy:** copy the contents of the lower editor to the clipboard.

The menus provide identity, contact, file-encryption and display commands. The status bar at the bottom reports the current operation.

## Set up a contact

Text messaging and public-key file encryption require the recipient's public identity. Both people should exchange public identity files and independently compare their fingerprints.

### Step 1: Export your public identity

On your computer:

1. Open **File → Export my public key**.
2. Save the JSON file, normally named `sealbox-public.json`.
3. Send this file to the other person using a channel of your choice.

This file contains public keys only. It does not contain your private keys or master password. It is not a secret, but a recipient must verify that it really belongs to you.

### Step 2: Obtain the other person's public identity

Ask the other person to export their public identity in the same way and send you the resulting JSON file.

### Step 3: Compare fingerprints independently

A public-key file can be replaced in transit by an attacker. Do not trust a key merely because it arrived in an email or chat.

1. Ask the other person to read their fingerprint to you through a separate, trusted channel, such as a voice call or in person.
2. On your computer, choose **Crypto → Copy my fingerprint** to copy your own fingerprint when you need to give it to someone else. For a contact, use the fingerprint displayed by Sealbox during contact import.
3. Compare the complete fingerprint character by character. Do not accept a mismatch.

The fingerprint binds the contact's encryption and signing public keys together. A change to either key changes the fingerprint.

### Step 4: Import and verify the contact

1. Choose **File → Import contact**.
2. Select the contact's `sealbox-public.json` file.
3. Sealbox displays the contact fingerprint.
4. Compare it with the fingerprint received independently from that person.
5. Accept the import only if the displayed fingerprint matches the fingerprint received independently from the contact. If the keys have changed, compare the new fingerprint with the contact's independently supplied fingerprint before accepting the replacement.

The contact appears in the list on the left. A verified contact is marked with a lock symbol. Do not use an unverified contact for sensitive communication.

### Export or remove a contact

Select a contact in the left-hand list:

- **File → Export contact** saves that contact's public identity to a JSON file.
- **File → Remove contact** removes the selected contact from your local contact list.

Removing a contact does not revoke or erase copies of their public key held elsewhere. If a contact's keys change, verify the new fingerprint independently before trusting the new key.

## Encrypt and decrypt text messages

### Encrypt a text message

1. Type or paste your message into the **upper** text area.
2. Click **Encrypt** and choose one of three modes.
3. Complete the password and/or recipient selection requested by that mode.
4. The encoded encrypted message appears in the **lower** text area.
5. Click **Copy** and send the copied text to the recipient.

**Public key (signed):** select a verified contact in the Contacts list. Sealbox encrypts to that recipient and signs the message with your identity. The recipient must have your verified public identity to check the signature.

**Password only:** enter and confirm a password of at least 12 characters. The recipient needs that password, but does not need a Sealbox identity. Share the password separately from the encrypted message.

**Password + public key:** enter and confirm a password, then select your own identity or a verified contact as recipient. Decryption requires both the password and the private identity corresponding to the selected recipient. Neither factor alone is sufficient.

The password dialog includes **Generate…**. The generator lets you choose a length from 12 to 128 characters and select lowercase letters, uppercase letters, digits and symbols. It uses the operating system's cryptographically secure random source through Python's `secrets` module, includes at least one character from each selected class, and can show or copy the generated password. Sealbox does not save generated passwords.

### Decrypt a received message

1. Copy the complete encrypted message, including its beginning and ending markers.
2. Paste it into the **lower** text area.
3. Click **Decrypt**.
4. For password-protected messages, enter the message password. Combined mode also requires the matching recipient identity to be unlocked.
5. If authentication and decryption succeed, the plaintext appears in the **upper** text area.

Sealbox detects the message format automatically. Existing signed public-key messages continue to be checked against the sender's verified contact keys and Ed25519 signature. Password-only and combined-factor messages use authenticated encryption to detect incorrect passwords and tampering, but they do not contain a sender signature and therefore do not prove who created the message.

### Encrypt a message to yourself

Choose **Crypto → Encrypt to self** (or press `Ctrl+Shift+S`). Sealbox encrypts the text in the upper editor to your own identity. This is useful for storing a private text note in encrypted form. Keep the resulting encrypted text somewhere safe; you will need access to the same identity to decrypt it.

## Encrypt files

Sealbox encrypts regular files of any type. It does not need to understand the file format. The source file is not intentionally modified; encryption creates a separate output file.

1. Choose **Files → Encrypt file…** or press `Ctrl+Alt+E`.
2. Select one of the three encryption modes.
3. Complete the password and/or recipient steps required by that mode.
4. Select the source file.
5. Choose where to save the encrypted file. By default, Sealbox suggests the original filename with `.sealbox` appended.
6. Wait for the success message.

Keep the original file until you have confirmed that the encrypted file can be decrypted successfully. Store or transfer the `.sealbox` file as required.

### Mode A: Password only

Choose **Password only** when the recipient should need a shared password but does not need a Sealbox identity.

1. Select **Password only**.
2. Enter a file password of at least 12 characters.
3. Enter it again when asked to confirm.
4. Select the source file and output location.
5. Share the encrypted `.sealbox` file with the recipient.
6. Share the password separately, preferably through a different communication channel.

The recipient can decrypt the file with the password. They do not need to import your public key or possess your Sealbox identity.

**Important:** anyone who obtains both the encrypted file and its password can decrypt it. Do not send the password in the same message or channel as the file if you need separation between them.

### Mode B: Public key

Choose **Public key** when the recipient has a Sealbox identity and you want only that identity to be able to decrypt the file.

1. Select **Public key**.
2. Select the recipient. The list contains your own identity and verified contacts.
3. Select the source file and output location.
4. Send the resulting `.sealbox` file to the recipient.

The recipient must have the private identity corresponding to the selected public key. No file password is required.

This mode uses Sealbox's signed public-key file format. The recipient can verify the sender's signature using the sender's trusted, verified public identity. For successful verification, the sender must be present as a verified contact on the recipient's system, unless the sender is the recipient themselves.

### Mode C: Password + public key

Choose **Password + public key** when you want two factors to be required.

1. Select **Password + public key**.
2. Enter a file password of at least 12 characters and confirm it.
3. Select the recipient's own identity or a verified contact.
4. Select the source file and output location.
5. Send the encrypted `.sealbox` file to the recipient.
6. Give the recipient the file password separately.

Decryption requires **both** the correct password and the private identity selected as the recipient. Possession of only one factor is not enough.

The password and recipient identity should be delivered or controlled separately where practical. The combined mode authenticates encrypted content and metadata, but it does not provide the sender-signature verification provided by the legacy public-key file mode. Do not treat the combined mode as proof of who created the file.

### Choosing a mode

- Use **Password only** for a simple shared-secret workflow.
- Use **Public key** when recipient identity and sender verification are important and the recipient already has Sealbox.
- Use **Password + public key** when you explicitly want both the password and recipient private key to be necessary.

A password-only or combined-mode file can be decrypted by anyone who has the required password factor(s). Sealbox does not maintain a central list of recipients and cannot revoke a file after you have sent it.

## Decrypt files

1. Make sure Sealbox is running and your identity is unlocked.
2. Choose **Files → Decrypt file…** or press `Ctrl+Shift+D`.
3. Select the encrypted `.sealbox` file.
4. For **Password only**, enter the file password when prompted.
5. For **Password + public key**, enter the file password and make sure the currently unlocked identity is the recipient identity.
6. For **Public key**, the currently unlocked identity must be the recipient identity.
7. Choose a separate destination for the recovered file.
8. Wait for Sealbox to report successful decryption and verification.

Sealbox suggests an output name by removing the `.sealbox` suffix when possible. You can choose another destination and filename. Do not select the encrypted input file itself as the output.

### Important points

- The application does not overwrite an existing destination file. Choose a new filename if the destination already exists.
- Sealbox writes decrypted data to a temporary file and publishes the destination only after the complete file has passed authentication and integrity checks.
- If the password is wrong, the recipient identity is wrong, or the encrypted data is damaged or incomplete, decryption fails. Do not use a partial or previously existing output file as evidence of successful decryption.
- The encrypted container does not preserve the original directory path or automatically restore the original filename. Choose the desired output name yourself.
- The application does not delete the encrypted file after decryption.

## Identity backups and recovery

Your identity is essential. If you lose it, you may permanently lose access to text messages and files encrypted to that identity. A backup is therefore strongly recommended, especially before reinstalling Linux, replacing hardware or creating a new identity.

### Export an encrypted identity backup

1. Choose **File → Export encrypted identity backup** or press `Ctrl+B`.
2. Enter a backup passphrase of at least 12 characters.
3. Choose where to save the `.sbkey` file.
4. Store the backup in a safe location, preferably on a separate storage device.
5. Keep the backup passphrase separately from the backup file.

The backup is encrypted using Argon2id and XChaCha20-Poly1305 authenticated encryption. The backup passphrase is not stored by Sealbox. Losing the passphrase makes the backup unrecoverable.

The identity backup contains private identity material. Although encrypted, treat the backup file as sensitive. Do not publish it or leave it in an unprotected shared folder.

### Import an identity backup

Use this when restoring your identity on a new installation or recovering from identity loss.

1. Choose **File → Import identity backup** or press `Ctrl+Shift+B`.
2. If an encrypted identity vault is already stored, Sealbox asks you to confirm that it may be replaced. Make sure you have a backup of the current identity before proceeding.
3. Select the `.sbkey` backup file.
4. Enter the backup passphrase.
5. Wait for the import to complete.

The imported identity becomes the active local identity. The passphrase used to import the backup is also used to protect the restored identity vault. After import, that passphrase is therefore the master password requested at the next application launch. You can change it afterward using **File → Change master password…**.

**Do not import a backup casually.** Replacing your current identity means the application will use the restored identity instead. Files encrypted for the identity being replaced will not become decryptable by the restored identity unless it is the same identity.

### Test your backup

A backup is useful only if it can be restored. When practical, test restoration on a separate Linux user account or test installation. Do not overwrite your only working identity just to test a backup. Keep at least one protected copy of the backup and remember its passphrase.

## Change your master password

1. Choose **File → Change master password…** or press `Ctrl+Shift+P`.
2. Enter the current master password.
3. Enter a new password of at least 12 characters.
4. Confirm the new password.
5. Wait for Sealbox to re-encrypt and validate the identity vault.

Changing the master password does not change your public identity, key fingerprints, contacts or previously encrypted files. It changes only the password protecting the local identity vault.

If you have exported identity backups, remember that each backup retains the passphrase with which that particular backup was created. Changing the vault master password does not change the passphrase of an already exported `.sbkey` file. Export a fresh backup if you want a current backup protected by a new passphrase.

## Create a new identity

**File → New identity** creates a new cryptographic identity and replaces the identity currently stored by Sealbox after confirmation.

Do this only when you deliberately want a different identity. It does not simply change the master password. Your new identity has different public keys and a different fingerprint. Other people must import and verify your new public identity before they can send encrypted messages or files to it.

The old identity's private keys are not interchangeable with the new identity's keys. Any files or messages encrypted only for the old identity may become inaccessible if you do not have a backup of it. Export and safely test an encrypted backup before creating a new identity.

## Keyboard shortcuts

| Shortcut | Action |
|---|---|
| `Ctrl+N` | New identity |
| `Ctrl+E` | Export my public key |
| `Ctrl+B` | Export encrypted identity backup |
| `Ctrl+Shift+B` | Import identity backup |
| `Ctrl+Shift+P` | Change master password |
| `Ctrl+I` | Import contact |
| `Ctrl+Shift+E` | Export selected contact |
| `Ctrl+R` | Remove selected contact |
| `Ctrl+Alt+E` | Encrypt file |
| `Ctrl+Shift+D` | Decrypt file |
| `Ctrl+Shift+S` | Encrypt text to self |
| `Ctrl+Shift+F` | Copy your fingerprint |
| `Ctrl+Q` | Quit |

Shortcuts may be intercepted by the desktop environment or keyboard layout. The same actions remain available from the menus.

## Where Sealbox stores data

- **Private identity vault:** GNOME Keyring Secret Service. The identity is stored there as an encrypted vault, not as a plaintext private-key record.
- **Contacts:** stored locally in `~/.config/sealbox/contacts.json` (or the equivalent directory if `XDG_CONFIG_HOME` is set). Contacts contain public identity information and verification state, not their private keys.
- **Application preferences:** Qt application settings, including window geometry and dark-mode preference.
- **Encrypted files and backups:** wherever you choose to save them. Sealbox does not upload them.

The operating-system keyring must be available to the logged-in desktop session. If the keyring is locked or unavailable, Sealbox may be unable to access the identity vault. Resolve the desktop keyring issue without deleting the keyring or its contents.

## Security model and limitations

Sealbox uses cryptographic primitives provided by libsodium through PyNaCl. The application uses different constructions for its different workflows.

### Text messages

Sealbox supports three text-message modes. The original public-key format uses X25519-based authenticated encryption and an Ed25519 sender signature. The recipient verifies the sender's public keys against a previously imported and trusted contact before accepting the message. This provides confidentiality, integrity and sender authenticity, assuming the contact fingerprint was verified correctly and the private keys remain secure.

The version-2 password-only and combined modes derive password keys with Argon2id13 (three operations, 64 MiB memory) and encrypt the message with XChaCha20-Poly1305. The combined mode additionally seals a random recipient factor to the recipient's X25519 public key; decryption derives the content key from both the password-derived key and that factor. The complete versioned header is authenticated as associated data. These two modes provide confidentiality and tamper detection, but they do not provide sender identity authentication or an Ed25519 signature. A valid decryption must not be interpreted as proof of authorship.

### Public-key files

The public-key file format uses a fresh random content-encryption key, XChaCha20-Poly1305 authenticated encryption in chunks, a sealed recipient key envelope and Ed25519 signatures. The recipient can authenticate the sender against a verified public identity. The format also detects truncation, reordering, tampering and trailing data.

### Password-only and combined files

These modes use Argon2id13 for password-based key derivation and XChaCha20-Poly1305 authenticated encryption in 1 MiB chunks. The encrypted header is authenticated, including for empty files. Combined mode requires both a password-derived factor and a recipient-private-key factor.

Password-only and combined modes provide content confidentiality and cryptographic integrity, but **do not authenticate the sender's identity with an Ed25519 signature**. A successful decryption does not prove who created the file.

### What Sealbox does not protect against

Sealbox is not a substitute for a secure operating system and endpoint. It cannot protect your data if:

- Your computer is infected with malware or controlled by an attacker while you use Sealbox.
- Someone can access your unlocked desktop session, read your files or capture your keystrokes.
- Your master password or file password is disclosed, guessed or reused elsewhere.
- Your GNOME Keyring, private identity or backup passphrase is compromised.
- You import a malicious or substituted public key because you did not verify its fingerprint independently.
- You send plaintext or passwords through an insecure channel.

Sealbox does not hide file sizes, traffic timing or all public-key metadata. The recipient can see the size of the recovered file and the public identity metadata carried by the encrypted container. File names and original directory paths are not embedded in the encrypted file container.

No application can guarantee perfect erasure of all copies of secrets from process memory, swap, crash dumps or storage devices. Use full-disk encryption and normal operating-system security practices if protection against physical access is part of your threat model.

Sealbox has not been independently audited. Do not treat this application as a certified or formally evaluated cryptographic product.

## Troubleshooting

### Sealbox does not start

Run it from a terminal to see the error:

```bash
sealbox
```

Check that the package and dependencies are installed:

```bash
dpkg -l sealbox python3-nacl python3-keyring gnome-keyring
```

The supplied binary package targets Linux Mint 22 / Ubuntu 24.04, amd64. It is not intended for older releases or ARM systems.

### The identity vault cannot be unlocked

- Check that you are entering the master password, not a file password or an identity-backup passphrase from a different backup.
- Check that GNOME Keyring is installed and available in your desktop session.
- Do not delete the keyring entry, reset GNOME Keyring or create a new identity as an initial troubleshooting step.
- If you have a valid `.sbkey` backup, preserve it and its passphrase. Restore only when you understand that importing it replaces the currently stored identity.

### The master password is rejected

The master password is not recoverable by Sealbox. If it is forgotten, the encrypted vault cannot be unlocked with a different password. If you have an encrypted identity backup and know its backup passphrase, you can restore the identity from that backup.

### A contact or message is rejected

- Confirm that you imported the correct public identity.
- Compare the contact fingerprint with the value obtained from the person through a separate trusted channel.
- Make sure the contact is verified and has not changed keys unexpectedly.
- Ask the sender to confirm that they encrypted the message for your current identity.
- Make sure the complete encrypted message was copied, including all markers and lines.

Do not bypass a fingerprint mismatch or accept a changed key without independent verification.

### File decryption fails

- For password-only mode, check the file password carefully.
- For public-key mode, make sure the currently unlocked identity is the recipient identity selected by the sender.
- For combined mode, both the correct password and the matching recipient identity are required.
- Check that the encrypted file was transferred completely and has not been modified.
- Choose a destination that does not already exist and that you have permission to write to.

A wrong password, wrong identity or damaged encrypted file should cause decryption to fail. Do not assume that an output file is valid unless Sealbox reports success.

### GNOME Keyring / Secret Service is unavailable

Sealbox requires the desktop Secret Service. On Linux Mint, check that GNOME Keyring is installed and that the keyring service is running in your logged-in desktop session. A terminal diagnostic can confirm that Python can access the Secret Service:

```bash
python3 -m keyring diagnose
```

The selected backend should be a Secret Service backend and its read/write test should succeed. If it does not, repair the desktop keyring service first. Do not work around the issue by storing private keys in plaintext.

### Get diagnostic information

When reporting a problem, include:

```bash
sealbox --version
python3 --version
python3 -m keyring diagnose
```

Also include the exact error message and describe the action that triggered it. Do not send your master password, file passwords, private keys, identity backup passphrases or `.sbkey` backup files in a bug report.

## Uninstalling

To remove the application package:

```bash
sudo apt remove sealbox
```

Removing the package does not necessarily remove your GNOME Keyring identity vault, contacts, exported backups or encrypted files. This is intentional: removing the application should not silently destroy your cryptographic identity. Keep an encrypted identity backup before reinstalling or changing systems.

Removing the package with `apt remove` or `apt purge` does not itself delete GNOME Keyring entries or files in your home directory. Sealbox contacts are stored in `~/.config/sealbox/contacts.json`; the encrypted identity vault is stored separately in GNOME Keyring. Do not manually delete those data, or reset the keyring, unless you deliberately intend to remove them and understand the consequences. An encrypted identity backup is the safer way to preserve an identity.

## Build from source

### Requirements

- Linux Mint 22 / Ubuntu 24.04, amd64
- Python 3.12
- `dpkg-deb`
- Build tools and the Python dependencies listed below

Create a virtual environment and install the build/test dependencies:

```bash
python3.12 -m venv .venv
.venv/bin/pip install --upgrade pip
.venv/bin/pip install PySide6==6.6.3 PyNaCl keyring pytest
```

Run the test suite:

```bash
.venv/bin/python -m pytest sealbox/tests
```

Build the Debian package:

```bash
./build_deb.sh
```

The build script expects the PySide6 6.6.3 and shiboken6 runtime in `.venv`. It stages those components and builds an amd64 `.deb` package using `dpkg-deb`.

---

## Technical summary

- **Application:** Python 3.12, PySide6
- **Cryptographic library:** libsodium via PyNaCl
- **Password KDF:** Argon2id13
- **Authenticated encryption:** XChaCha20-Poly1305
- **Public-key encryption:** X25519 / libsodium sealed boxes and crypto_box primitives
- **Digital signatures:** Ed25519
- **File processing:** streaming, 1 MiB chunks
- **Private identity storage:** Argon2id- and XChaCha20-Poly1305-protected vault in GNOME Keyring Secret Service
- **Network dependency:** none for normal application use

**Version:** 1.3.0  
**Platform package:** Linux Mint 22 / Ubuntu 24.04, amd64
