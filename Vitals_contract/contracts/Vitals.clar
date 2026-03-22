;; Vitals - Patient-Controlled Medical Records
;; Encrypted health history that travels with the patient, not the hospital's legacy system.
;; Patients own and control access to their medical data via on-chain access grants.

;; ============================================================
;; Constants
;; ============================================================

(define-constant CONTRACT-OWNER tx-sender)

(define-constant ERR-NOT-AUTHORIZED        (err u100))
(define-constant ERR-PATIENT-NOT-FOUND     (err u101))
(define-constant ERR-RECORD-NOT-FOUND      (err u102))
(define-constant ERR-ALREADY-REGISTERED   (err u103))
(define-constant ERR-PROVIDER-NOT-FOUND   (err u104))
(define-constant ERR-GRANT-NOT-FOUND      (err u105))
(define-constant ERR-GRANT-EXPIRED        (err u106))
(define-constant ERR-INVALID-INPUT        (err u107))
(define-constant ERR-ALREADY-REVOKED      (err u108))
(define-constant ERR-PROVIDER-EXISTS      (err u109))
(define-constant ERR-SELF-GRANT           (err u110))

;; Access level constants
(define-constant ACCESS-READ-ONLY  u1)   ;; provider can read records
(define-constant ACCESS-READ-WRITE u2)   ;; provider can read and append records

;; ============================================================
;; Data Maps and Variables
;; ============================================================

;; Tracks the next unique IDs
(define-data-var next-record-id   uint u1)
(define-data-var next-provider-id uint u1)

;; Patient registry - maps principal to patient profile
(define-map patients
  { patient: principal }
  {
    registered-at: uint,           ;; stacks-block-height at registration
    is-active:     bool,
    record-count:  uint            ;; total records ever added (not current count)
  }
)

;; Provider registry - maps principal to provider profile
(define-map providers
  { provider: principal }
  {
    provider-id:   uint,
    name:          (string-ascii 64),
    registered-at: uint,
    is-active:     bool
  }
)

;; Medical records - each record is an encrypted blob stored off-chain (e.g., IPFS / Gaia).
;; The contract stores only the content hash / CID and metadata so that the chain
;; never holds raw health information.
;;
;; Key: { patient, record-id }
(define-map records
  { patient: principal, record-id: uint }
  {
    record-id:       uint,
    added-by:        principal,         ;; who appended this record
    added-at:        uint,              ;; stacks-block-height
    record-type:     (string-ascii 64), ;; e.g. "lab-result", "prescription", "imaging"
    content-hash:    (string-ascii 128),;; IPFS CID or Gaia URL hash of encrypted payload
    encryption-hint: (string-ascii 256),;; public metadata about the encryption key used
    is-active:       bool               ;; soft-delete flag
  }
)

;; Access grants - patient grants a provider permission to access records
;; Key: { patient, provider }
(define-map access-grants
  { patient: principal, provider: principal }
  {
    access-level:  uint,      ;; ACCESS-READ-ONLY or ACCESS-READ-WRITE
    granted-at:    uint,      ;; stacks-block-height
    expires-at:    uint,      ;; 0 = no expiry; otherwise block height after which grant is void
    granted-by:    principal,
    is-active:     bool
  }
)

;; Audit log - append-only event log per patient
;; Key: { patient, sequence }
(define-map audit-log
  { patient: principal, sequence: uint }
  {
    event-type: (string-ascii 64),
    actor:      principal,
    record-id:  uint,   ;; 0 if not record-specific
    at-block:   uint
  }
)

;; Per-patient audit sequence counter
(define-map audit-sequence
  { patient: principal }
  { seq: uint }
)

;; ============================================================
;; Private Helpers
;; ============================================================

(define-private (is-patient-registered (patient principal))
  (is-some (map-get? patients { patient: patient }))
)

(define-private (is-provider-registered (provider principal))
  (is-some (map-get? providers { provider: provider }))
)

(define-private (patient-is-active (patient principal))
  (match (map-get? patients { patient: patient })
    p (get is-active p)
    false
  )
)

(define-private (provider-is-active (provider principal))
  (match (map-get? providers { provider: provider })
    p (get is-active p)
    false
  )
)

;; Returns true if `actor` has a valid (non-expired), active grant on `patient`s records
;; with at least `required-level`.
(define-private (has-valid-grant (patient principal) (actor principal) (required-level uint))
  (match (map-get? access-grants { patient: patient, provider: actor })
    grant
    (and
      (get is-active grant)
      (>= (get access-level grant) required-level)
      (or
        (is-eq (get expires-at grant) u0)
        (< stacks-block-height (get expires-at grant))
      )
    )
    false
  )
)

;; True if caller is the patient themselves OR has a valid grant at required-level.
(define-private (can-access (patient principal) (caller principal) (required-level uint))
  (or
    (is-eq caller patient)
    (has-valid-grant patient caller required-level)
  )
)

;; Append an entry to the patient's audit log.
(define-private (log-event
    (patient    principal)
    (event-type (string-ascii 64))
    (actor      principal)
    (record-id  uint))
  (let (
    (current-seq
      (default-to u0
        (get seq (map-get? audit-sequence { patient: patient }))))
    (new-seq (+ current-seq u1))
  )
    (map-set audit-sequence { patient: patient } { seq: new-seq })
    (map-set audit-log
      { patient: patient, sequence: new-seq }
      {
        event-type: event-type,
        actor:      actor,
        record-id:  record-id,
        at-block:   stacks-block-height
      }
    )
    new-seq
  )
)

;; Increment and return the next record ID.
(define-private (next-id-record)
  (let ((id (var-get next-record-id)))
    (var-set next-record-id (+ id u1))
    id
  )
)

;; Increment and return the next provider ID.
(define-private (next-id-provider)
  (let ((id (var-get next-provider-id)))
    (var-set next-provider-id (+ id u1))
    id
  )
)

;; Internal helper used by emergency-revoke-all.
(define-private (revoke-single-grant (provider principal))
  (match (map-get? access-grants { patient: tx-sender, provider: provider })
    grant
    (if (get is-active grant)
      (map-set access-grants
        { patient: tx-sender, provider: provider }
        (merge grant { is-active: false })
      )
      false
    )
    false
  )
)

;; ============================================================
;; Patient Management
;; ============================================================

;; Register the calling principal as a patient.
(define-public (register-patient)
  (begin
    (asserts! (not (is-patient-registered tx-sender)) ERR-ALREADY-REGISTERED)
    (map-set patients
      { patient: tx-sender }
      {
        registered-at: stacks-block-height,
        is-active:     true,
        record-count:  u0
      }
    )
    (log-event tx-sender "patient-registered" tx-sender u0)
    (ok tx-sender)
  )
)

;; Deactivate the calling patient's account (soft delete - preserves history).
(define-public (deactivate-patient)
  (let ((profile (unwrap! (map-get? patients { patient: tx-sender }) ERR-PATIENT-NOT-FOUND)))
    (asserts! (get is-active profile) ERR-NOT-AUTHORIZED)
    (map-set patients
      { patient: tx-sender }
      (merge profile { is-active: false })
    )
    (log-event tx-sender "patient-deactivated" tx-sender u0)
    (ok true)
  )
)

;; Reactivate a previously deactivated patient account.
(define-public (reactivate-patient)
  (let ((profile (unwrap! (map-get? patients { patient: tx-sender }) ERR-PATIENT-NOT-FOUND)))
    (asserts! (not (get is-active profile)) ERR-NOT-AUTHORIZED)
    (map-set patients
      { patient: tx-sender }
      (merge profile { is-active: true })
    )
    (log-event tx-sender "patient-reactivated" tx-sender u0)
    (ok true)
  )
)

;; ============================================================
;; Provider Management
;; ============================================================

;; Register the calling principal as a healthcare provider.
(define-public (register-provider (name (string-ascii 64)))
  (begin
    (asserts! (not (is-eq name "")) ERR-INVALID-INPUT)
    (asserts! (not (is-provider-registered tx-sender)) ERR-PROVIDER-EXISTS)
    (let ((pid (next-id-provider)))
      (map-set providers
        { provider: tx-sender }
        {
          provider-id:   pid,
          name:          name,
          registered-at: stacks-block-height,
          is-active:     true
        }
      )
      (ok pid)
    )
  )
)

;; Deactivate a provider account.
(define-public (deactivate-provider)
  (let ((profile (unwrap! (map-get? providers { provider: tx-sender }) ERR-PROVIDER-NOT-FOUND)))
    (asserts! (get is-active profile) ERR-NOT-AUTHORIZED)
    (map-set providers
      { provider: tx-sender }
      (merge profile { is-active: false })
    )
    (ok true)
  )
)

;; Admin-only: forcibly deactivate a provider (e.g., for compliance reasons).
(define-public (admin-deactivate-provider (provider principal))
  (begin
    (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)
    (let ((profile (unwrap! (map-get? providers { provider: provider }) ERR-PROVIDER-NOT-FOUND)))
      (map-set providers
        { provider: provider }
        (merge profile { is-active: false })
      )
      (ok true)
    )
  )
)

;; ============================================================
;; Access Grant Management
;; ============================================================

;; Patient grants a provider access to their records.
;; `expires-at` = 0 means no expiry.
;; `access-level` must be ACCESS-READ-ONLY (u1) or ACCESS-READ-WRITE (u2).
(define-public (grant-access
    (provider     principal)
    (access-level uint)
    (expires-at   uint))
  (begin
    (asserts! (patient-is-active tx-sender) ERR-PATIENT-NOT-FOUND)
    (asserts! (provider-is-active provider)  ERR-PROVIDER-NOT-FOUND)
    (asserts! (not (is-eq tx-sender provider)) ERR-SELF-GRANT)
    (asserts!
      (or (is-eq access-level ACCESS-READ-ONLY) (is-eq access-level ACCESS-READ-WRITE))
      ERR-INVALID-INPUT
    )
    (asserts!
      (or (is-eq expires-at u0) (> expires-at stacks-block-height))
      ERR-INVALID-INPUT
    )
    (map-set access-grants
      { patient: tx-sender, provider: provider }
      {
        access-level: access-level,
        granted-at:   stacks-block-height,
        expires-at:   expires-at,
        granted-by:   tx-sender,
        is-active:    true
      }
    )
    (log-event tx-sender "access-granted" provider u0)
    (ok true)
  )
)

;; Patient upgrades or downgrades an existing grant.
(define-public (update-grant
    (provider     principal)
    (access-level uint)
    (expires-at   uint))
  (begin
    (asserts! (patient-is-active tx-sender) ERR-PATIENT-NOT-FOUND)
    (asserts!
      (or (is-eq access-level ACCESS-READ-ONLY) (is-eq access-level ACCESS-READ-WRITE))
      ERR-INVALID-INPUT
    )
    (asserts!
      (or (is-eq expires-at u0) (> expires-at stacks-block-height))
      ERR-INVALID-INPUT
    )
    (let ((existing (unwrap! (map-get? access-grants { patient: tx-sender, provider: provider }) ERR-GRANT-NOT-FOUND)))
      (map-set access-grants
        { patient: tx-sender, provider: provider }
        (merge existing {
          access-level: access-level,
          expires-at:   expires-at,
          granted-at:   stacks-block-height
        })
      )
      (log-event tx-sender "access-updated" provider u0)
      (ok true)
    )
  )
)

;; Patient revokes a provider's access grant.
(define-public (revoke-access (provider principal))
  (begin
    (asserts! (patient-is-active tx-sender) ERR-PATIENT-NOT-FOUND)
    (let ((grant (unwrap! (map-get? access-grants { patient: tx-sender, provider: provider }) ERR-GRANT-NOT-FOUND)))
      (asserts! (get is-active grant) ERR-ALREADY-REVOKED)
      (map-set access-grants
        { patient: tx-sender, provider: provider }
        (merge grant { is-active: false })
      )
      (log-event tx-sender "access-revoked" provider u0)
      (ok true)
    )
  )
)

;; Emergency: patient revokes up to 20 grants in a single call.
;; Because Clarity maps are not iterable, each provider must be supplied explicitly.
(define-public (emergency-revoke-all (providers-list (list 20 principal)))
  (begin
    (asserts! (patient-is-active tx-sender) ERR-PATIENT-NOT-FOUND)
    (map revoke-single-grant providers-list)
    (log-event tx-sender "emergency-revoke-all" tx-sender u0)
    (ok true)
  )
)

;; ============================================================
;; Medical Record Management
;; ============================================================

;; Add a new medical record for a patient.
;; Can be called by the patient themselves or by a provider with READ-WRITE access.
;; The actual encrypted data lives off-chain; only its content-hash is stored here.
(define-public (add-record
    (patient         principal)
    (record-type     (string-ascii 64))
    (content-hash    (string-ascii 128))
    (encryption-hint (string-ascii 256)))
  (begin
    (asserts! (patient-is-active patient) ERR-PATIENT-NOT-FOUND)
    (asserts! (can-access patient tx-sender ACCESS-READ-WRITE) ERR-NOT-AUTHORIZED)
    (asserts! (not (is-eq record-type ""))  ERR-INVALID-INPUT)
    (asserts! (not (is-eq content-hash "")) ERR-INVALID-INPUT)
    (let (
      (rid     (next-id-record))
      (profile (unwrap! (map-get? patients { patient: patient }) ERR-PATIENT-NOT-FOUND))
    )
      (map-set records
        { patient: patient, record-id: rid }
        {
          record-id:       rid,
          added-by:        tx-sender,
          added-at:        stacks-block-height,
          record-type:     record-type,
          content-hash:    content-hash,
          encryption-hint: encryption-hint,
          is-active:       true
        }
      )
      ;; Increment the patient's record counter.
      (map-set patients
        { patient: patient }
        (merge profile { record-count: (+ (get record-count profile) u1) })
      )
      (log-event patient "record-added" tx-sender rid)
      (ok rid)
    )
  )
)

;; Update the content-hash of an existing record (e.g., amended lab result).
;; Only the patient or a READ-WRITE provider can amend a record.
(define-public (amend-record
    (patient         principal)
    (record-id       uint)
    (content-hash    (string-ascii 128))
    (encryption-hint (string-ascii 256)))
  (begin
    (asserts! (patient-is-active patient) ERR-PATIENT-NOT-FOUND)
    (asserts! (can-access patient tx-sender ACCESS-READ-WRITE) ERR-NOT-AUTHORIZED)
    (asserts! (not (is-eq content-hash "")) ERR-INVALID-INPUT)
    (let ((rec (unwrap! (map-get? records { patient: patient, record-id: record-id }) ERR-RECORD-NOT-FOUND)))
      (asserts! (get is-active rec) ERR-RECORD-NOT-FOUND)
      (map-set records
        { patient: patient, record-id: record-id }
        (merge rec {
          content-hash:    content-hash,
          encryption-hint: encryption-hint
        })
      )
      (log-event patient "record-amended" tx-sender record-id)
      (ok true)
    )
  )
)

;; Soft-delete a record (patient only).
(define-public (remove-record (record-id uint))
  (begin
    (asserts! (patient-is-active tx-sender) ERR-PATIENT-NOT-FOUND)
    (let ((rec (unwrap! (map-get? records { patient: tx-sender, record-id: record-id }) ERR-RECORD-NOT-FOUND)))
      (asserts! (get is-active rec) ERR-RECORD-NOT-FOUND)
      (map-set records
        { patient: tx-sender, record-id: record-id }
        (merge rec { is-active: false })
      )
      (log-event tx-sender "record-removed" tx-sender record-id)
      (ok true)
    )
  )
)

;; ============================================================
;; Read-Only Queries
;; ============================================================

;; Get a patient's profile.
(define-read-only (get-patient (patient principal))
  (map-get? patients { patient: patient })
)

;; Get a provider's profile.
(define-read-only (get-provider (provider principal))
  (map-get? providers { provider: provider })
)

;; Get a specific medical record.
;; Caller must be the patient or have a valid READ grant.
(define-read-only (get-record (patient principal) (record-id uint))
  (if (can-access patient tx-sender ACCESS-READ-ONLY)
    (map-get? records { patient: patient, record-id: record-id })
    none
  )
)

;; Get the access grant details between a patient and a provider.
;; Callable by either party or the contract owner.
(define-read-only (get-grant (patient principal) (provider principal))
  (if (or
        (is-eq tx-sender patient)
        (is-eq tx-sender provider)
        (is-eq tx-sender CONTRACT-OWNER))
    (map-get? access-grants { patient: patient, provider: provider })
    none
  )
)

;; Check whether a specific grant is currently valid (read level).
(define-read-only (is-grant-valid (patient principal) (provider principal))
  (has-valid-grant patient provider ACCESS-READ-ONLY)
)

;; Check whether a provider has write access.
(define-read-only (has-write-access (patient principal) (provider principal))
  (or
    (is-eq provider patient)
    (has-valid-grant patient provider ACCESS-READ-WRITE)
  )
)

;; Get an audit log entry by sequence number.
;; Only the patient or the contract owner can read audit entries.
(define-read-only (get-audit-entry (patient principal) (sequence uint))
  (if (or (is-eq tx-sender patient) (is-eq tx-sender CONTRACT-OWNER))
    (map-get? audit-log { patient: patient, sequence: sequence })
    none
  )
)

;; Get the latest audit sequence number for a patient.
(define-read-only (get-audit-sequence (patient principal))
  (if (or (is-eq tx-sender patient) (is-eq tx-sender CONTRACT-OWNER))
    (get seq (default-to { seq: u0 } (map-get? audit-sequence { patient: patient })))
    u0
  )
)

;; Get the total number of records ever added for a patient (including removed ones).
(define-read-only (get-record-count (patient principal))
  (if (can-access patient tx-sender ACCESS-READ-ONLY)
    (match (map-get? patients { patient: patient })
      p (get record-count p)
      u0
    )
    u0
  )
)

;; Get the current Stacks block height.
;; Useful for computing expiry block offsets off-chain.
(define-read-only (get-current-block-height)
  stacks-block-height
)
