# Vitals

Patient-controlled medical records on the Stacks blockchain. Encrypted health history travels with the patient, not the hospital's legacy system. Patients own and control access to their medical data via on-chain access grants; raw health information is never stored on-chain.

---

## Table of Contents

- [Overview](#overview)
- [How It Works](#how-it-works)
- [Features](#features)
- [Contract Architecture](#contract-architecture)
  - [Data Structures](#data-structures)
  - [Access Levels](#access-levels)
  - [Error Codes](#error-codes)
- [Contract Functions](#contract-functions)
  - [Patient Management](#patient-management)
  - [Provider Management](#provider-management)
  - [Access Grant Management](#access-grant-management)
  - [Medical Record Management](#medical-record-management)
  - [Read-Only Queries](#read-only-queries)
- [Installation](#installation)
- [Running Tests](#running-tests)
- [Deployment](#deployment)
- [Security Considerations](#security-considerations)
- [License](#license)

---

## Overview

Vitals is a Clarity smart contract deployed on the Stacks blockchain that puts patients in full control of their medical records. Rather than storing sensitive health data on-chain, Vitals stores only content hashes (IPFS CIDs or Gaia URL hashes) pointing to encrypted off-chain payloads. The contract manages who may read or write those records through a fine-grained access-grant system with optional expiry.

---

## How It Works

1. A patient registers their principal on-chain.
2. Healthcare providers register their principal with a display name.
3. The patient issues an access grant to a provider, specifying a permission level (read-only or read-write) and an optional block-height expiry.
4. Authorized providers upload an encrypted record payload to IPFS or Gaia, then call `add-record` with the resulting content hash and an encryption hint.
5. All state changes are appended to a per-patient, append-only audit log.
6. The patient may revoke individual grants, update grant parameters, or trigger an emergency bulk revocation at any time.

---

## Features

- **Patient sovereignty** — patients register and deactivate their own accounts; no admin can remove a patient record.
- **Provider registry** — providers register with a human-readable name; the contract owner can forcibly deactivate a provider for compliance reasons.
- **Tiered access grants** — read-only or read-write grants, each with an optional block-height expiry.
- **Off-chain storage** — raw health data is encrypted and stored on IPFS or Gaia; only the content hash and metadata live on-chain.
- **Append-only audit log** — every significant event (registration, grant change, record mutation) is logged with the acting principal and block height.
- **Emergency revocation** — a single call revokes up to 20 active grants simultaneously.
- **Soft deletes** — deactivated patients, providers, and removed records preserve their on-chain history.
- **Admin controls** — the contract owner can forcibly deactivate a provider but cannot access or modify patient records.

---

## Contract Architecture

### Data Structures

| Map / Variable | Key | Value |
|---|---|---|
| `patients` | `{ patient: principal }` | `registered-at`, `is-active`, `record-count` |
| `providers` | `{ provider: principal }` | `provider-id`, `name`, `registered-at`, `is-active` |
| `records` | `{ patient: principal, record-id: uint }` | `record-id`, `added-by`, `added-at`, `record-type`, `content-hash`, `encryption-hint`, `is-active` |
| `access-grants` | `{ patient: principal, provider: principal }` | `access-level`, `granted-at`, `expires-at`, `granted-by`, `is-active` |
| `audit-log` | `{ patient: principal, sequence: uint }` | `event-type`, `actor`, `record-id`, `at-block` |
| `audit-sequence` | `{ patient: principal }` | `seq` |
| `next-record-id` | — | `uint` (auto-increment) |
| `next-provider-id` | — | `uint` (auto-increment) |

### Access Levels

| Constant | Value | Description |
|---|---|---|
| `ACCESS-READ-ONLY` | `u1` | Provider may read records |
| `ACCESS-READ-WRITE` | `u2` | Provider may read and append or amend records |

### Error Codes

| Constant | Code | Meaning |
|---|---|---|
| `ERR-NOT-AUTHORIZED` | `u100` | Caller lacks permission |
| `ERR-PATIENT-NOT-FOUND` | `u101` | Patient does not exist or is inactive |
| `ERR-RECORD-NOT-FOUND` | `u102` | Record does not exist or is soft-deleted |
| `ERR-ALREADY-REGISTERED` | `u103` | Principal is already registered as a patient |
| `ERR-PROVIDER-NOT-FOUND` | `u104` | Provider does not exist or is inactive |
| `ERR-GRANT-NOT-FOUND` | `u105` | No grant exists for the given patient/provider pair |
| `ERR-GRANT-EXPIRED` | `u106` | Grant exists but has passed its expiry block |
| `ERR-INVALID-INPUT` | `u107` | A parameter value is empty or out of range |
| `ERR-ALREADY-REVOKED` | `u108` | Grant is already inactive |
| `ERR-PROVIDER-EXISTS` | `u109` | Principal is already registered as a provider |
| `ERR-SELF-GRANT` | `u110` | A patient may not grant access to themselves |

---

## Contract Functions

### Patient Management

#### `register-patient`

```
(define-public (register-patient))
```

Registers `tx-sender` as a new patient. Each principal may register only once. Logs a `patient-registered` audit event.

**Returns:** `(ok principal)` — the caller's principal on success.

**Errors:** `ERR-ALREADY-REGISTERED`

---

#### `deactivate-patient`

```
(define-public (deactivate-patient))
```

Soft-deactivates the calling patient's account. The on-chain history and all records are preserved. Logs a `patient-deactivated` audit event.

**Returns:** `(ok true)`

**Errors:** `ERR-PATIENT-NOT-FOUND`, `ERR-NOT-AUTHORIZED` (account already inactive)

---

#### `reactivate-patient`

```
(define-public (reactivate-patient))
```

Re-activates a previously deactivated patient account. Logs a `patient-reactivated` audit event.

**Returns:** `(ok true)`

**Errors:** `ERR-PATIENT-NOT-FOUND`, `ERR-NOT-AUTHORIZED` (account already active)

---

### Provider Management

#### `register-provider`

```
(define-public (register-provider (name (string-ascii 64))))
```

Registers `tx-sender` as a healthcare provider with a display name. Returns the auto-incremented provider ID.

| Parameter | Type | Description |
|---|---|---|
| `name` | `string-ascii 64` | Human-readable provider name (must not be empty) |

**Returns:** `(ok uint)` — the new provider ID.

**Errors:** `ERR-INVALID-INPUT`, `ERR-PROVIDER-EXISTS`

---

#### `deactivate-provider`

```
(define-public (deactivate-provider))
```

Self-deactivates the calling provider's account.

**Returns:** `(ok true)`

**Errors:** `ERR-PROVIDER-NOT-FOUND`, `ERR-NOT-AUTHORIZED`

---

#### `admin-deactivate-provider`

```
(define-public (admin-deactivate-provider (provider principal)))
```

Allows the contract owner (`CONTRACT-OWNER`) to forcibly deactivate a provider, for example for compliance or disciplinary reasons.

| Parameter | Type | Description |
|---|---|---|
| `provider` | `principal` | The provider principal to deactivate |

**Returns:** `(ok true)`

**Errors:** `ERR-NOT-AUTHORIZED`, `ERR-PROVIDER-NOT-FOUND`

---

### Access Grant Management

#### `grant-access`

```
(define-public (grant-access
    (provider     principal)
    (access-level uint)
    (expires-at   uint)))
```

Issues or overwrites an access grant allowing `provider` to access the calling patient's records. Pass `expires-at = u0` for a non-expiring grant; otherwise pass a future Stacks block height. Logs an `access-granted` audit event.

| Parameter | Type | Description |
|---|---|---|
| `provider` | `principal` | The provider being granted access |
| `access-level` | `uint` | `u1` (read-only) or `u2` (read-write) |
| `expires-at` | `uint` | Block height expiry, or `u0` for no expiry |

**Returns:** `(ok true)`

**Errors:** `ERR-PATIENT-NOT-FOUND`, `ERR-PROVIDER-NOT-FOUND`, `ERR-SELF-GRANT`, `ERR-INVALID-INPUT`

---

#### `update-grant`

```
(define-public (update-grant
    (provider     principal)
    (access-level uint)
    (expires-at   uint)))
```

Upgrades or downgrades an existing grant's access level or expiry. The grant must already exist. Logs an `access-updated` audit event.

| Parameter | Type | Description |
|---|---|---|
| `provider` | `principal` | The provider whose grant is being updated |
| `access-level` | `uint` | New access level (`u1` or `u2`) |
| `expires-at` | `uint` | New expiry block height, or `u0` for no expiry |

**Returns:** `(ok true)`

**Errors:** `ERR-PATIENT-NOT-FOUND`, `ERR-INVALID-INPUT`, `ERR-GRANT-NOT-FOUND`

---

#### `revoke-access`

```
(define-public (revoke-access (provider principal)))
```

Revokes a single active access grant. Logs an `access-revoked` audit event.

| Parameter | Type | Description |
|---|---|---|
| `provider` | `principal` | The provider whose grant is being revoked |

**Returns:** `(ok true)`

**Errors:** `ERR-PATIENT-NOT-FOUND`, `ERR-GRANT-NOT-FOUND`, `ERR-ALREADY-REVOKED`

---

#### `emergency-revoke-all`

```
(define-public (emergency-revoke-all (providers-list (list 20 principal))))
```

Revokes all active grants for the listed providers in a single transaction. Accepts up to 20 principals. Logs an `emergency-revoke-all` audit event. Because Clarity maps are not iterable, each provider principal must be supplied explicitly by the caller.

| Parameter | Type | Description |
|---|---|---|
| `providers-list` | `(list 20 principal)` | Up to 20 provider principals to revoke |

**Returns:** `(ok true)`

**Errors:** `ERR-PATIENT-NOT-FOUND`

---

### Medical Record Management

#### `add-record`

```
(define-public (add-record
    (patient         principal)
    (record-type     (string-ascii 64))
    (content-hash    (string-ascii 128))
    (encryption-hint (string-ascii 256))))
```

Adds a new medical record entry for `patient`. The caller must be the patient or a provider with an active read-write grant. The encrypted payload must already be stored off-chain; only its content hash is recorded here. Returns the auto-incremented record ID. Logs a `record-added` audit event.

| Parameter | Type | Description |
|---|---|---|
| `patient` | `principal` | The patient this record belongs to |
| `record-type` | `string-ascii 64` | Category label, e.g. `"lab-result"`, `"prescription"`, `"imaging"` |
| `content-hash` | `string-ascii 128` | IPFS CID or Gaia URL hash of the encrypted payload |
| `encryption-hint` | `string-ascii 256` | Public metadata about the encryption key used (may be empty string) |

**Returns:** `(ok uint)` — the new record ID.

**Errors:** `ERR-PATIENT-NOT-FOUND`, `ERR-NOT-AUTHORIZED`, `ERR-INVALID-INPUT`

---

#### `amend-record`

```
(define-public (amend-record
    (patient         principal)
    (record-id       uint)
    (content-hash    (string-ascii 128))
    (encryption-hint (string-ascii 256))))
```

Overwrites the content hash of an existing active record, for example to reference an amended lab result. The caller must be the patient or a provider with read-write access. Logs a `record-amended` audit event.

| Parameter | Type | Description |
|---|---|---|
| `patient` | `principal` | The patient who owns the record |
| `record-id` | `uint` | The ID of the record to amend |
| `content-hash` | `string-ascii 128` | Replacement content hash |
| `encryption-hint` | `string-ascii 256` | Replacement encryption hint |

**Returns:** `(ok true)`

**Errors:** `ERR-PATIENT-NOT-FOUND`, `ERR-NOT-AUTHORIZED`, `ERR-INVALID-INPUT`, `ERR-RECORD-NOT-FOUND`

---

#### `remove-record`

```
(define-public (remove-record (record-id uint)))
```

Soft-deletes a record owned by the calling patient. The record entry remains on-chain with `is-active: false`. Only the patient may remove their own records. Logs a `record-removed` audit event.

| Parameter | Type | Description |
|---|---|---|
| `record-id` | `uint` | The ID of the record to soft-delete |

**Returns:** `(ok true)`

**Errors:** `ERR-PATIENT-NOT-FOUND`, `ERR-RECORD-NOT-FOUND`

---

### Read-Only Queries

#### `get-patient`

```
(define-read-only (get-patient (patient principal)))
```

Returns the patient profile or `none` if not registered.

---

#### `get-provider`

```
(define-read-only (get-provider (provider principal)))
```

Returns the provider profile or `none` if not registered.

---

#### `get-record`

```
(define-read-only (get-record (patient principal) (record-id uint)))
```

Returns a specific medical record. The caller must be the patient or hold an active read (or read-write) grant. Returns `none` if the caller lacks access or the record does not exist.

---

#### `get-grant`

```
(define-read-only (get-grant (patient principal) (provider principal)))
```

Returns the access grant between `patient` and `provider`. Only the patient, the provider, or the contract owner may call this successfully; all others receive `none`.

---

#### `is-grant-valid`

```
(define-read-only (is-grant-valid (patient principal) (provider principal)))
```

Returns `true` if the provider holds a currently active, non-expired grant at the read-only level or above.

---

#### `has-write-access`

```
(define-read-only (has-write-access (patient principal) (provider principal)))
```

Returns `true` if `provider` equals `patient` (self-access) or holds an active read-write grant.

---

#### `get-audit-entry`

```
(define-read-only (get-audit-entry (patient principal) (sequence uint)))
```

Returns an audit log entry by sequence number. Only the patient or the contract owner may access audit entries.

---

#### `get-audit-sequence`

```
(define-read-only (get-audit-sequence (patient principal)))
```

Returns the latest audit sequence number for a patient. Returns `u0` for unauthorized callers. Iterate from `u1` to this value to page through the full audit log.

---

#### `get-record-count`

```
(define-read-only (get-record-count (patient principal)))
```

Returns the total number of records ever added for a patient, including soft-deleted ones. The caller must have at least read access.

---

#### `get-current-block-height`

```
(define-read-only (get-current-block-height))
```

Returns the current `stacks-block-height`. Useful for computing future block-height expiry values off-chain before calling `grant-access`.

---

## Installation

### Prerequisites

- [Clarinet](https://github.com/hirosystems/clarinet) v2 or later
- Node.js 18+ (for test suites, optional)
- [Stacks CLI](https://github.com/hirosystems/stacks.js) (for mainnet/testnet deployment)

### Clone and initialize

```bash
git clone https://github.com/your-org/vitals.git
cd vitals
clarinet check
```

`clarinet check` parses and type-checks all Clarity contracts in the project. A clean run produces no errors or warnings.

### Project structure

```
vitals/
  contracts/
    vitals.clar          # Main contract
  tests/
    vitals.test.ts       # Clarinet unit tests
  Clarinet.toml          # Project manifest
  README.md
```

---

## Running Tests

```bash
clarinet test
```

To run a single test file with verbose output:

```bash
clarinet test tests/vitals.test.ts --reporter verbose
```

To open the interactive REPL and experiment with contract calls:

```bash
clarinet console
```

Example REPL session:

```
>> (contract-call? .vitals register-patient)
(ok ST1PQHQKV0RJXZFY1DGX8MNSNYVE3VGZJSRTPGZGM)

>> (contract-call? .vitals register-provider "General Hospital")
(ok u1)

>> (contract-call? .vitals grant-access 'ST2CY5V39NHDPWSXMW9QDT3HC3GD6Q6XX4CFRK9AG u1 u0)
(ok true)
```

---

## Deployment

### Testnet

1. Fund your deployer address with testnet STX from the [Stacks faucet](https://explorer.hiro.so/sandbox/faucet?chain=testnet).

2. Configure your deployer key in `Clarinet.toml` or export it as an environment variable:

```bash
export STACKS_PRIVATE_KEY=<your-private-key>
```

3. Deploy with Clarinet:

```bash
clarinet deployments apply --devnet       # local devnet
clarinet deployments apply --testnet      # public testnet
```

Clarinet reads the deployment plan from `deployments/` and broadcasts the contract deployment transaction.

4. Confirm deployment on the [Hiro Explorer (testnet)](https://explorer.hiro.so/?chain=testnet) by searching for your deployer address.

### Mainnet

1. Ensure your deployer wallet holds sufficient STX to cover the contract deployment fee (approximately 1–3 STX depending on contract size and network congestion).

2. Review and update `deployments/mainnet.yaml` with the correct deployer address and fee settings.

3. Deploy:

```bash
clarinet deployments apply --mainnet
```

4. After deployment, note the fully qualified contract identifier:

```
<deployer-address>.vitals
```

All subsequent contract calls reference this identifier.

---

## Security Considerations

**Off-chain encryption responsibility.** The contract stores only content hashes. The security of patient data depends entirely on the encryption applied before uploading to IPFS or Gaia. Implementors must choose a robust, patient-controlled encryption scheme (e.g., asymmetric encryption keyed to the patient's wallet) and never store plaintext or weakly encrypted payloads off-chain.

**Grant expiry is block-height-based.** Block times on Stacks are approximately 10 minutes on average but are not guaranteed. Use `get-current-block-height` to compute expiry offsets and apply a safety margin when precision matters.

**`emergency-revoke-all` requires explicit provider list.** Because Clarity maps are not iterable, the caller must supply each provider principal explicitly. A client application should maintain a local index of all active grants and pass them when invoking this function.

**Contract owner scope.** `CONTRACT-OWNER` is fixed at deployment time to the deploying `tx-sender`. The owner can only forcibly deactivate providers; they cannot read, write, or delete any patient records. There is no ownership transfer mechanism; plan the deployer principal accordingly.

**Soft deletes preserve history.** Deactivated accounts, revoked grants, and removed records all retain their on-chain entries. This is intentional for auditability but means data is never fully erased from blockchain history.

**Re-registration is not supported.** A principal that has registered as a patient cannot re-register even after deactivation. The same applies to providers. Plan principal management accordingly if your application requires account replacement.

---

## License

This project is released under the MIT License. See `LICENSE` for details.