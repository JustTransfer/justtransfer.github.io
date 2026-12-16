# JustTransfer Whitepaper

This page describes the security design of JustTransfer, which aims to provide an end-to-end secure link transfer service for large files.

## Table of Contents

- [Threat Model](#threat-model)
- [Security Level](#security-level)
- [Cryptographic Primitives](#cryptographic-primitives)
- [Link Transfer](#link-transfer)
  - [Link Transfer Creation](#link-transfer-creation)
  - [Link Transfer Access](#link-transfer-access)
  - [Link Transfer Signature](#link-transfer-signature)
  - [Link Transfer Management](#link-transfer-management)
  - [Key Management](#key-management)
  - [Nonce Management](#nonce-management)
  - [Data Storage](#data-storage)
- [Account](#account)
  - [Account Creation](#account-creation)
  - [Account Login](#account-login)
  - [Key Management](#key-management-1)
  - [Nonce Management](#nonce-management-1)
  - [Data Storage](#data-storage-1)
  - [Saved Transfers](#saved-transfers)
  - [Account Change Password](#account-change-password)
  - [Account Key Rotation](#account-key-rotation)
  - [Account Recovery](#account-recovery)
  - [Account Deletion](#account-deletion)
- [Annex](#annex)
  - [OPAQUE Register](#opaque-register)
  - [OPAQUE Login](#opaque-login)

---

## Threat Model

The threat model of JustTransfer includes the following assumptions:

- Active Adversary: The adversary can actively intercept, modify, and inject messages between the client and the server. They may also attempt to impersonate either party to gain unauthorized access.
- Server honest-but-curious: The server is assumed to be honest in following the protocol but may try to learn sensitive information from the data it processes. It will not intentionally deviate from the protocol but may attempt to analyze the data for insights.
- Client-side Security: The client is responsible for securely handling sensitive information, such as passwords and cryptographic keys. The client is assumed to be secure and not compromised by malware or other attacks.

---

## Security Level

The following key sizes and parameters are used in JustTransfer:

- Symmetric Key Size: 256 bits
- Asymmetric Key Size: 256 bits for elliptic curve cryptography (Ed25519), and the X-Wing hybrid post-quantum KEM (ML-KEM-768 + X25519)
- Hash Function Output Size: 512 bits (BLAKE2b-512)
- MAC Output Size: 256 bits (HMAC-SHA-512-256)
- Nonce Size: 256 bits (AEGIS-256)

---

## Cryptographic Primitives

JustTransfer utilizes the following cryptographic primitives:

- `OPAQUE`: An asymmetric password-authenticated key exchange protocol that allows secure authentication without revealing the password to the server. It produces a 512-bit `export_key` known only to the client.
- `Argon2id`: A memory-hard password hashing function used by OPAQUE as the key stretching function, to harden the password against offline brute-force attacks.
- `AEGIS-256`: An AEAD cipher used for encrypting and authenticating the filename, the file chunks, the transfer keys and the account private keys.
  - Key size: 256 bits
  - Nonce size: 256 bits
  - Tag size: 256 bits
- `BLAKE2b-512`: A hash function used to compute the hash of the whole encrypted file.
  - Output size: 512 bits
- `HMAC-SHA-512-256`: A MAC function used for verifying the integrity and authenticity of the transfer metadata and of the whole file.
  - Key size: 256 bits
  - Output size: 256 bits
- `Ed25519` / `Ed25519ph`: A digital signature scheme used to optionally sign a transfer, ensuring its authenticity, integrity and non-repudiation. `Ed25519` signs the metadata, and `Ed25519ph` (pre-hashed, streaming) signs the metadata together with the file hash.
  - Public key size: 256 bits
  - Private key size: 512 bits
- `X-Wing`: A hybrid post-quantum key encapsulation mechanism (ML-KEM-768 + X25519). An encryption key pair is generated for each account key, but it is not currently used.
  - Public key size: 9728 bits (1216 bytes)
  - Private key size: 256 bits

All primitives are provided by `libsodium`, and OPAQUE is provided by `@serenity-kit/opaque`.

---

## Link Transfer

The link transfer allows a user to share a file with other users by creating a link. A link transfer can be created without an account, and the security relies on the secrecy of the password used in the OPAQUE registration. Users with an account can additionally sign their transfers (see [Link Transfer Signature](#link-transfer-signature)), save them in their account (see [Saved Transfers](#saved-transfers)) and manage them (see [Link Transfer Management](#link-transfer-management)).

The link has the following form:

```
https://<frontend>/link-transfer/<transfer_id>#<password>
```

The password is placed in the URL fragment (after the `#`), which is never sent to the server by the browser. If the user does not choose a password, the client generates a random one of 160 bits (20 random bytes, base64url encoded).

### Link Transfer Creation

The link transfer creation process involves generating random transfer keys, wrapping them with a key derived from the OPAQUE registration, encrypting the filename and file chunks, and storing the encrypted data on the server. The server stores the metadata of the transfer and returns the upload-URLs to the client for uploading the encrypted file chunks.

To create a link transfer, the client performs the following steps:

1. The client starts an OPAQUE registration with the server. The server returns its registration start result, the ID of the transfer and the `chunk_size` to use.
2. The client finishes the OPAQUE registration and derives `key_export` using the first 256 bits of the `export_key`.
3. The client generates two random keys:
   - `key_file`: a 256-bit AEGIS-256 key used to encrypt the filename and the file chunks.
   - `key_mac`: a 256-bit HMAC-SHA-512-256 key used to authenticate the whole transfer.
4. The client encrypts `key_file` and `key_mac` using AEGIS-256 with `key_export` and the random nonces `nonce_enc_key` and `nonce_mac_key`, which produces `c_enc_key` and `c_mac_key`.
5. The client encrypts the filename using AEGIS-256 with `key_file` and `nonce_filename` (random), and puts the `max_downloads`, `lifetime`, `creation_time`, `file_size`, `chunk_size` and `is_signed` in the authenticated data to ensure the integrity of the metadata.
6. The client sends the following data to the server, along with the OPAQUE registration record:
   - ID of the transfer
   - `c_enc_key` and `nonce_enc_key`
   - `c_mac_key` and `nonce_mac_key`
   - The encrypted filename and `nonce_filename`
   - Max download times of the transfer
   - Lifetime of the transfer
   - Transfer creation time
   - The file size of the transfer

7. The server stores the data and returns the file ID of the transfer and the upload-URLs, which the client uses to upload the file in chunks. The client checks that the number of upload-URLs matches the number of chunks.
8. The client initializes the global MAC with `key_mac` and the `full_auth_data`, which contains the encrypted filename, `nonce_filename`, the file ID, `max_downloads`, `lifetime`, `creation_time`, `file_size`, `chunk_size` and `is_signed`. If the transfer is signed, the client also initializes the signature (see [Link Transfer Signature](#link-transfer-signature)).
9. The client initializes a BLAKE2b-512 hash state, which will produce `hash_file`, the hash of the whole encrypted file. This hash binds all encrypted chunks together and in order, so it can be authenticated by the global MAC (and the signature) once the upload is complete.
10. The client splits the file into chunks of `chunk_size` bytes and performs the following steps for each chunk:

- Generate a random nonce `nonce_chunk`.
- Encrypt the chunk using AEGIS-256 with `key_file` and `nonce_chunk`.
- Prepend `nonce_chunk` to the encrypted chunk, which will be used for decryption later.
- Update the BLAKE2b-512 hash state with the encrypted chunk (including its nonce).
- Upload the encrypted chunk to its upload-URL.

11. The client finalizes the BLAKE2b-512 hash, which gives `hash_file`, and computes the global MAC over `full_auth_data` and `hash_file`.
12. The client terminates the transfer by sending the `etags` of the chunks, `hash_file`, the MAC, `is_signed`, and optionally the recipient's email and the signatures to the server, which finishes the transfer upload. The server returns an `auth_key`, which allows the owner to manage the transfer if they are logged in (see [Link Transfer Management](#link-transfer-management)).
13. The client displays the link to the user, using the transfer ID and the password.

> Note: Each chunk is authenticated individually by AEGIS-256. Any reordering, swapping, removal or addition of chunks is detected by the global MAC, as it covers the hash of all encrypted chunks in order.

### Link Transfer Access

The link transfer access process allows the recipient of the link to access the file by performing an OPAQUE login with the transfer ID as the username. The security of the access relies on the secrecy of the password used in the OPAQUE login, which is required to unwrap the keys for decrypting the filename and file chunks.

To access a link transfer, the client performs the following steps:

1. The client performs an OPAQUE login with the server, using the transfer ID as the username and the password from the link.
2. The client derives `key_export` using the first 256 bits of the `export_key` obtained from the OPAQUE login.
3. The client requests the transfer metadata from the server, which includes the following data:
   - ID of the transfer
   - `c_enc_key` and `nonce_enc_key`
   - `c_mac_key` and `nonce_mac_key`
   - The encrypted filename and `nonce_filename`
   - The file ID of the transfer
   - The max download times of the transfer
   - The lifetime of the transfer
   - The transfer creation time
   - The current download times of the transfer
   - The file size of the transfer
   - The chunk size of the transfer
   - `hash_file` and the MAC of the transfer
   - `is_signed`, and if signed, the sender's public signing key, the sender's email and the signatures

4. If the transfer is signed, the client verifies the metadata signature (see [Link Transfer Signature](#link-transfer-signature)).
5. The client decrypts `key_file` and `key_mac` using AEGIS-256 with `key_export`.
6. The client decrypts the filename using AEGIS-256 with `key_file` and `nonce_filename`, which also verifies the integrity of the metadata in the authenticated data.
7. The client verifies the MAC (and the signature if signed) over `full_auth_data` and the `hash_file` provided by the server, before trusting it.
8. The client requests the download URL from the server, which returns a pre-signed URL for downloading the file.
9. The client downloads the encrypted chunks in parallel using byte ranges, and processes them in order as follows:
   - Extract `nonce_chunk` from the beginning of the encrypted chunk.
   - Update a BLAKE2b-512 hash state, initialized before the download, with the encrypted chunk (including its nonce).
   - Decrypt the chunk using AEGIS-256 with `key_file` and `nonce_chunk`, which also verifies its integrity.
   - Stream the decrypted chunk to the user.

10. The client finalizes the file hash and verifies the global MAC over `full_auth_data` and the computed file hash.
11. If the transfer is signed, the client verifies the final signature over `full_auth_data` and the computed file hash.

### Link Transfer Signature

A user with an account can optionally sign a link transfer with the private signing key of their account. Unsigned transfers are repudiable, while signed transfers are non-repudiable and allow the recipient to verify the sender's identity.

When creating a signed transfer, the client performs the following additional steps:

1. The client signs `full_auth_data` using Ed25519 with the sender's private signing key, which produces `signature_metadata`.
2. The client initializes an Ed25519ph signature and updates it with `full_auth_data`.
3. After all chunks are processed, the client updates the signature with `hash_file` and finalizes it, which produces `signature`.
4. The client sends `signature_metadata`, `signature` and the sender's key ID to the server at the end of the upload.

When accessing a signed transfer, the server returns the sender's public signing key and email along with the metadata. The client verifies `signature_metadata` over `full_auth_data` before decrypting, and verifies `signature` over `full_auth_data` and the computed file hash after the download. If any verification fails, the access is aborted.

> Note: As `is_signed` is included in the authenticated data of the filename and in the global MAC, the server cannot remove the signature of a signed transfer without being detected.

### Link Transfer Management

When a transfer is created, the server returns an `auth_key` to the owner. With the `auth_key` and an authenticated account session, the owner can manage the transfer.

If the owner is logged in when creating the transfer, the client saves the transfer in the owner's account, with the `auth_key` stored encrypted (see [Saved Transfers](#saved-transfers)). If the transfer is created without an account, the `auth_key` is not provided by the server, so the transfer cannot be managed and remains on the server until it expires or reaches its maximum number of downloads.

The owner can perform the following operations:

- Update the transfer: The owner can change the `max_downloads` and `lifetime` of the transfer. The client re-encrypts the filename with `key_file` and a new random `nonce_filename` with the updated authenticated data, recomputes the global MAC over the new `full_auth_data` and the existing `hash_file`, and re-signs the transfer if it is signed. The client then sends the new data to the server along with the `auth_key`.
- Change the password: The client performs a new OPAQUE registration with the new password, and wraps the existing `key_file` and `key_mac` with the new `key_export` and new random nonces. The client sends the new registration record and the wrapped keys to the server along with the `auth_key`. The server replaces the password file and the wrapped keys, so the old link no longer gives access to the transfer. The file does not need to be re-encrypted.
- Delete the transfer: The client sends a delete request to the server along with the `auth_key`, and the server deletes the transfer and its file.

### Key Management

The keys used in link transfers are obtained as follows:

1. The `export_key` is obtained from a successful OPAQUE registration or login, which is a 512-bit key.
2. `key_export` is obtained using the first 256 bits of the `export_key`, and is used to wrap the transfer keys.
3. `key_file` and `key_mac` are 256-bit keys randomly generated by the client for each transfer, and stored on the server encrypted with `key_export`.

As the `export_key` is derived from the password (which never leaves the client's device), the server can never access the keys, which ensures the confidentiality and integrity of the files in link transfer. As the transfer keys are random and wrapped by the password-derived key, the password of a transfer can be changed without re-encrypting the file.

### Nonce Management

The following nonces are used in link transfer:

- `nonce_enc_key`: A 256-bit nonce generated randomly for encrypting `key_file`.
- `nonce_mac_key`: A 256-bit nonce generated randomly for encrypting `key_mac`.
- `nonce_filename`: A 256-bit nonce generated randomly for encrypting the filename (a new one is generated at each update of the transfer).
- `nonce_chunk`: A 256-bit nonce generated randomly for encrypting each chunk of the file.

Since new keys are generated for each link transfer, the risk of nonce reuse is limited to individual transfers. The maximum number of chunks that can be securely encrypted with the same key and randomly generated nonces can be calculated using the birthday paradox formula:

$$
1 - e^{-\frac{n^2}{2d}} < 2^{-32}
$$

Where `n` is the number of chunks and `d` is the number of possible nonces (which is $2^{256}$ for a 256-bit nonce). Solving for `n` gives us:

$$
n \approx 2^{112}
$$

This means that up to $2^{112}$ chunks can be securely encrypted with the same key and randomly generated nonces before the probability of a nonce collision becomes significant (greater than $2^{-32}$). As this limit is extremely large and practically unreachable, we can safely assume that nonce reuse will not occur under normal usage.

### Data Storage

The following data are stored **unencrypted** in the server for each link transfer:

- ID of the transfer
- The OPAQUE password file of the transfer
- `nonce_enc_key` and `nonce_mac_key`
- The nonce of the encrypted filename
- The file ID of the transfer
- Max download times of the transfer
- Lifetime of the transfer
- Transfer creation time
- The current download times of the transfer
- The file size of the transfer
- The chunk size of the transfer
- `hash_file` and the MAC of the transfer
- `is_signed`, and if signed, the sender's key ID, `signature_metadata` and `signature`
- The `auth_key` of the transfer
- The recipient's email, if provided

The following data are stored **encrypted** in the server for each link transfer:

- `c_enc_key` and `c_mac_key`
- The encrypted filename
- The file chunks

---

## Account

An account is optional and allows a user to sign their link transfers, save them in one place, manage them, and benefit from higher limits. The security of the account relies on the password of the account, which is used with OPAQUE for authentication and to protect the account keys and saved transfers.

### Account Creation

The account creation process involves creating an account with an email and password. The client performs an OPAQUE registration with the server to create the account, and the server stores the account information and keys in encrypted form to ensure the confidentiality and integrity of the account data.

To create an account, the client performs the following steps:

1. The client performs an OPAQUE registration with the server, using the email as the username.
2. The client derives `key_export` using the first 256 bits of the `export_key` obtained from the OPAQUE registration.
3. The client generates two key pairs: an X-Wing key pair for encryption and an Ed25519 key pair for signing transfers.
4. The client encrypts the private keys of the key pairs (`enc_private_key` and `sign_private_key`) using AEGIS-256 with `key_export`, and `enc_nonce_private_key` and `sign_nonce_private_key` as the nonces (random), respectively. This generates the `enc_cipher_private_key` and `sign_cipher_private_key`.
5. The client sends the following data to the server at the end of the OPAQUE registration:
   - Email
   - `enc_cipher_private_key`, `enc_nonce_private_key` and `enc_public_key`, which is the encryption key pair.
   - `sign_cipher_private_key`, `sign_nonce_private_key` and `sign_public_key`, which is the signing key pair.

6. The user verifies their email address with a link sent by the server before being able to log in.

### Account Login

The account login process is the same as the OPAQUE login process, using the email as the username, which produces the `export_key` to the client. At the end of the OPAQUE login, the server also sends the following data to the client:

- Role of the user (e.g., user, premium, etc.)
- An array of keys, where each key contains the following data:
  - ID of the key
  - `enc_cipher_private_key`, `enc_nonce_private_key` and `enc_public_key`, which is the encryption key pair.
  - `sign_cipher_private_key`, `sign_nonce_private_key` and `sign_public_key`, which is the signing key pair.
  - If the key is active or not
  - The time of the key creation
  - The time of the key revocation (if the key is revoked)
- Cookie which is used for authentication of the future requests to the server.

The client then decrypts the private keys using `key_export` and the nonces, and uses the key pairs for account operations.

To avoid asking for the password at each visit, the client keeps `key_export` and the decrypted private keys in the browser's IndexedDB as WebCrypto `CryptoKey` objects, along with session metadata in local storage. The persisted keys expire after 3 days of inactivity, and at most 30 days after the login. All persisted keys are cleared at logout.

### Key Management

The keys used in an account are obtained as follows:

1. The `export_key` is obtained from a successful OPAQUE registration or login, which is a 512-bit key.
2. `key_export` is obtained using the first 256 bits of the `export_key`, and is used to encrypt the private keys and the saved transfers.
3. The encryption and signing key pairs are generated by the client and stored in the server, with the private keys in encrypted form.

As the private keys are encrypted using `key_export` derived from the password (which never leaves the client's device), the server can never access the private keys or the saved transfers.

### Nonce Management

The following nonces are used in an account:

- `enc_nonce_private_key`: A 256-bit nonce generated randomly for encrypting the encryption private key.
- `sign_nonce_private_key`: A 256-bit nonce generated randomly for encrypting the signing private key.
- `nonce_transfer_id`, `nonce_password` and `nonce_auth_key`: 256-bit nonces generated randomly for encrypting each saved transfer.

New nonces are generated each time the data is (re-)encrypted. As for link transfers, with 256-bit random nonces, up to $2^{112}$ messages can be encrypted with the same `key_export` before the probability of a nonce collision becomes significant, so nonce reuse will not occur under normal usage.

### Data Storage

For each account, the server stores the following data:

- Email
- The OPAQUE password file of the account
- Role of the user
- An array of keys, where each key contains the following data:
  - ID of the key
  - `enc_cipher_private_key`, `enc_nonce_private_key` and `enc_public_key`, which is the encryption key pair.
  - `sign_cipher_private_key`, `sign_nonce_private_key` and `sign_public_key`, which is the signing key pair.
  - If the key is active or not
  - The time of the key creation
  - The time of the key revocation (if the key is revoked)
- An array of saved transfers, where each saved transfer contains the following data:
  - ID of the saved transfer
  - `enc_transfer_id` and `nonce_transfer_id`
  - `enc_password` and `nonce_password`
  - `enc_auth_key` and `nonce_auth_key` (if the user is the owner of the transfer)

The private keys and the saved transfers are stored **encrypted** with `key_export`. The public keys and the other data are stored **unencrypted**.

### Saved Transfers

Saved transfers allow a user to keep the links of the transfers they created or received in their account, and to manage the transfers they own. Transfers created while logged in are saved automatically, and a received link can be saved manually.

To save a transfer, the client performs the following steps:

1. The client encrypts the transfer ID, the password of the transfer and, if the user is the owner, the `auth_key` of the transfer, each using AEGIS-256 with `key_export` and a random nonce.
2. The client sends the encrypted data and the nonces to the server, which stores them in the account.

To list the saved transfers, the client requests them from the server and decrypts them using `key_export`. The client can then access each transfer as described in [Link Transfer Access](#link-transfer-access), and manage the transfers it owns as described in [Link Transfer Management](#link-transfer-management).

### Account Change Password

The account change password allows the user to change the password of their account. As the private keys and saved transfers of the account are encrypted using `key_export` derived from the password, changing the password also involves re-encrypting them with a new `key_export` derived from the new password. The server updates the password file and the keys if the OPAQUE registration with the new password is successful, and the user is authenticated with a valid cookie.

To change the password of an account, the client performs the following steps:

1. The client performs an OPAQUE login with the current password, to verify it and refresh the session.
2. The client performs an OPAQUE registration with the server using the new password. The private keys are encrypted using the new `key_export` derived from the new password (and new `export_key`), with new random nonces, and the client sends the following data to the server at the end of the OPAQUE registration:

- An array of keys, where each key contains the following data:
  - ID of the key
  - `enc_cipher_private_key`, `enc_nonce_private_key` and `enc_public_key`, which is the encryption key pair.
  - `sign_cipher_private_key`, `sign_nonce_private_key` and `sign_public_key`, which is the signing key pair.

3. The server accepts updating the password file and the keys if the OPAQUE registration is successful, and the user is authenticated (valid cookie). The server then updates the password file and the keys with the new data.
4. The client re-encrypts each saved transfer with the new `key_export`, replacing the old saved transfers on the server.

### Account Key Rotation

The key rotation allows the user to rotate the keys of an account. The new keys are generated by the client and sent to the server, which adds the new keys to the account and marks the old keys as revoked. Old keys are kept so that the signatures of old transfers can still be verified, even after the key rotation.

To rotate the keys of an account, the client performs the following steps:

1. The client performs an OPAQUE login with the current password, to verify it and refresh the session.
2. The client generates a new X-Wing key pair for encryption and a new Ed25519 key pair for signing. The client encrypts both private keys using AEGIS-256 with `key_export` and new random nonces.
3. The client sends the new keys to the server, which adds the new keys to the account and marks the old keys as revoked. The server also stores the time of the key revocation.
4. The server returns all keys of the account, which the client decrypts. New transfers are signed with the new active key.

> Note: Key rotation does not need to be performed frequently, as the maximum number of messages that can be securely encrypted with the same key and a randomly generated nonce is extremely large. However, if the user suspects that their keys may be compromised, they can perform a key rotation to ensure the security of their new transfers.

### Account Recovery

The account recovery allows the user to recover access to their account if they forget their password. The recovery process involves sending a recovery email to the user's registered email address, which contains a recovery link with a unique token. The user can then click on the recovery link to reset their password and regain access to their account. As the password is lost, the keys and saved transfers of the account are considered lost as well, as they cannot be decrypted anymore. New keys are automatically generated by the client when resetting the password.

To recover an account, the client performs the following steps:

1. The client submits an account recovery request to the server with the email address associated with the account.
2. The server sends a recovery email to the email address, which contains a recovery link with a unique token.
3. The user clicks on the recovery link, which directs them to a password reset page where they can enter a new password.
4. The client performs an OPAQUE registration with the server using the new password, and generates a new encryption key pair and signing key pair, with the private keys encrypted using the new `key_export`.
5. The server accepts to reset the password if the OPAQUE registration is successful, and the reset token is valid. The server then updates the password file, stores the new keys, and revokes the reset token to prevent reuse.
6. The server deletes the other keys and data associated with the account that can no longer be decrypted by the client.

### Account Deletion

The account deletion allows the user to permanently delete their account and all associated data from the server. The account deletion process is irreversible, and once an account is deleted, it cannot be recovered.

To delete an account, the client performs the following steps:

1. The client sends an account deletion request to the server.
2. The server deletes all data associated with the account, including the user, keys, saved transfers and signed transfers (with their files), and cancels the subscription. Unsigned transfers are not linked to the account, so they remain on the server until they expire, but the user loses access to them through their account.

---

## Annex

### OPAQUE Register

The OPAQUE registration process consists of the following steps:

1. The client initiates the OPAQUE registration by sending the username and the result of `OPAQUE_{ClientRegistration}` to the server.

$$
client\_registration\_start\_result = OPAQUE_{ClientRegistration}(password)
$$

2. The server computes the OPAQUE registration start result using the username and the client's registration start result, and sends it back to the client.

$$
server\_registration\_start\_result  = OPAQUE_{ServerRegistration}(username, client\_registration\_start\_result)
$$

3. The client computes the OPAQUE registration finish result using the password and the server's registration start result, which produces the export key. The password is stretched with Argon2id during this step.

$$
client\_registration\_finish\_result = OPAQUE_{ClientRegistrationFinish}(password, server\_registration\_start\_result)
$$

$$
export\_key = client\_registration\_finish\_result.export\_key
$$

4. The client sends the OPAQUE registration finish result to the server. The server computes the OPAQUE registration finish result, which produces the `password_file` that will be stored with username for future authentication. The client can also send other data to the server at this step, which depends on the type of registration (account registration or link registration).

$$
password\_file  = OPAQUE_{ServerRegistrationFinish}(client\_registration\_finish\_result)
$$

The username is the email for an account registration, and the transfer ID (provided by the server) for a link registration.

### Message Flow Summary

```
  Client                                     Server
    |                                          |
    | -- username, client_registration_start ->|
    |                                          |
    |<------- server_registration_start -------|
    |                                          |
    | ------ client_registration_finish ------>|
    |                                          |
    |
    ▼
export_key
```

### OPAQUE Login

The OPAQUE login process consists of the following steps:

1. The client initiates the OPAQUE login by sending the username and the result of `OPAQUE_{ClientLogin}` to the server.

$$
client\_login\_start\_result = OPAQUE_{ClientLogin}(password)
$$

2. The server computes the OPAQUE login start result using the username, the client's login start result, and the `password_file` stored for the username and sends it back to the client.

$$
server\_login\_start\_result  = OPAQUE_{ServerLogin}(username, client\_login\_start\_result, password\_file)
$$

3. The client computes the OPAQUE login finish result using the password and the server's login start result, which produces the export key. The password is stretched with Argon2id during this step.

$$
client\_login\_finish\_result = OPAQUE_{ClientLoginFinish}(password, server\_login\_start\_result)
$$

$$
export\_key = client\_login\_finish\_result.export\_key
$$

4. The client sends the OPAQUE login finish result to the server. The server computes the OPAQUE login finish result and returns various data to the client, which depends on the type of login (account login or link login).

$$
server\_login\_finish\_result = OPAQUE_{ServerLoginFinish}(client\_login\_finish\_result)
$$

### Message Flow Summary

```
  Client                              Server
    |                                   |
    | -- username, client_login_start ->|
    |                                   |
    |<------- server_login_start -------|
    |                                   |
    | ------ client_login_finish ------>|
    |                                   |
    |
    ▼
export_key
```
