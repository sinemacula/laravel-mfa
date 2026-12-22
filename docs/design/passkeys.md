# Passkeys

## Purpose

This note records how a passkey becomes, stays and stops being a factor: the association record, the change gate every
registration and removal of a passkey passes through, and the assertions a passkey factor is verified with. This package
stores no WebAuthn credentials and runs no ceremonies of its own: those belong to the authentication layer, reached
through `Contracts\PasskeyGateway` (see `laravel-authentication`'s [Passkeys][auth-passkeys] and
[`PasskeyFactorGate`][auth-passkey-factor-gate]).

## Invariants

- A passkey is a factor only through a record in `mfa_passkey_associations`. Its factor row holds the credential id in
  `credential_reference`; the two are written and deleted together, in one factor state transaction, and a factor whose
  association does not name the same owner and credential is unusable, as if it did not exist.
- A credential id is its canonical unpadded base64url form (`Passkeys\CredentialId`), compared exactly, case included;
  any other encoding of the same bytes is refused rather than normalised, so two spellings of one credential cannot pass
  as two. An association finds a credential by the SHA-256 hex digest of that string and compares the id itself in PHP,
  since a column's collation may ignore case.
- The credential id is the passkey factor's channel reference, so the combination policy's same-channel rule keeps the
  passkey that started the sign-in from being its second factor. A first factor that names no credential, such as a
  declared `passkey` first factor, accepts no passkey after it.
- `Passkeys\PasskeyChangeGate` runs inside its caller's transaction on the storage connection and refuses with a
  `LogicException` without one. It acts only for the request's validated caller (see
  `Context\CallerContextResolver`) on the application it names, under the identity's factor state lock, so its locks
  and its events wait for the caller's commit. A refusal is an `OperationRefusedException` carrying the reason.
- A registration is associated only when the application enables `passkey` and the identity is a person; otherwise the
  gate answers `null` and the credential stays a sign-in passkey only. Its binding must be the caller's own enrolment
  on its current sign-in (or its pending session), and the ceremony must have observed user presence: the
  registration's own evidence confirms the factor, so it is stored confirmed.
- Associating authorises an enrolment through `Enrollment\EnrollmentAuthority`: on an active session, the bound
  `FactorChangeGate` allowing `mfa.add_factor` when the identity has a confirmed factor, or
  `mfa.add_first_additional_factor` when it has none (by default, a fresh step-up, or the first factor proved again
  through the bound `Reauthenticator`: a first factor reauthentication of the current sign-in, under the current
  verification generation, made in the last five minutes); on a pending session, only the bootstrap path (its credential
  allows `mfa.confirm_bootstrap_enrollment`, the application allows bootstrap for `passkey`, and the identity has no
  confirmed factor). Then the application's limits on confirmed factors enrolled through it apply, of the type and in
  all. An identity locked out after failed attempts is refused (`locked`), as an enrolment's start is.
- `authorizing($caller, $binding, $minimumSeconds)` makes those checks before the authentication layer issues
  registration options, so no ceremony starts that registering would refuse and leaves a credential on the authenticator
  with no factor. It resolves the caller for `mfa.confirm_bootstrap_enrollment`, requires the binding to be its own
  enrolment binding, and under the identity's factor state lock resolves the caller again and makes the guard, lockout
  and authority checks, changing no factor, association or proof; taking the lock upserts the identity's state row as
  any locked check does. It answers when the authority ends, so the options can expire no later, or `null` where
  registering would associate nothing, and refuses an authority ending within `$minimumSeconds` as `not_fresh`, as if it
  had ended. The association check needs the credential, so it is made at registering only, and a pass is no promise:
  registering checks everything again.
- A credential already associated, with this identity or another, is refused (`credential_associated`): a registration
  is never idempotent. The association table's unique index on the credential's digest enforces it across identities.
- The locks are taken in one order: the identity's state, then its factors, then the association. `removing()` first
  asks, without a lock, whether the credential is associated at all; the association row is locked and read again only
  under the identity's factor state lock, as verification and the lifecycle flow lock it. A lookup by credential reads
  the unique index, so it locks one row, never the table.
- With the identity's first additional factor, recovery codes are generated when the application accepts them and the
  session's first factor followed by the registration's own evidence meets the level the application issues them at.
- Removing an associated credential goes through the same checks as every removal (`Lifecycle\RemovalGuard`, see [Factor
  Lifecycle](factor-lifecycle.md)), under the lock only, as the gate is already in its caller's transaction: the factor
  must have been enrolled through the application acting, or it is `not_found` and the caller's removal of the
  credential rolls back with it; the bound `FactorChangeGate` must allow it, which by default means the bound
  `FreshnessGate` finds the session fresh for `mfa.remove_factor` and, while another confirmed factor remains, what it
  holds the session to is met on the proofs made without the factor; and the bound `LastFactorPolicy` must allow it.
  `Lifecycle\FactorRemoval` then deletes the factor and its association, forgets the factor's proofs on the current
  session at once, deletes the recovery codes with the last confirmed factor, revokes the identity's other sessions
  through the bound `SessionRevoker`, evaluates the current session's requirement again on the proofs it kept and hands
  the removal, with any shortfall, to the bound `SessionTransition` unless the revoker judged the session itself, and
  reports `FactorRemoved`, then the recovery codes' removal. The locking query names the owner, so another identity's
  association is never returned or acted on: the unlocked `exists()` finds it, and it is answered `not_found`.
- The default `LastFactorPolicy` (`Lifecycle\RequiredFactorPolicy`) counts a remaining passkey only while its
  association matches it, so an unusable passkey never lets the last usable factor go. The remaining passkeys'
  associations are read in one query.
- `Passkeys\PasskeyAssertions` holds the ceremony's checks for each factor, allowing its associated credential only
  while the factor is a confirmed passkey of the caller's of an enabled type, not disabled, its association matches, the
  gateway still lists the credential, and the combination policy accepts it after the session's first factor. No
  ceremony starts with an empty allowlist, nor one wider than the factors that can take part. `Mfa::requestAssertion()`
  starts one for a factor, and `Mfa::requestPasskeyAssertion()` one for every passkey of the caller's that can take
  part, each passkey admitted as it would be alone; with none left it is refused with the reason they all share, or
  `not_found`. Both hold an IP address slot and the identity's lock, resolve the caller again under it and admit the
  factor as sending a code does, so a lockout refuses the request, and answer with a `Passkeys\AssertionRequest`: the
  options, or the package's reason for refusing, nobody served being `not_found` and a pending session that does not
  allow verifying `action_not_allowed`. A gateway's own exception propagates, and `PasskeyAssertions::options()` itself
  stays throwing. Verifying is `Mfa::verify($caller, Submission::assertion(...))`, an attempt through
  `Attempts\AttemptService`, so a reason the gateway returns counts against the factor and the identity, and an
  assertion verified for another credential fails as `invalid_code`. `Submission::passkeyAssertion(...)` takes the
  factor from the credential the gateway's `credentialIdOf()` reads the response as naming, canonical, among the
  caller's associated passkeys, and verifies as that factor; reading it verifies nothing and leaves the ceremony open,
  and a response naming none of them fails as `invalid_code`, counted against the identity alone, with the identity's
  failure ceiling applying as it does to a recovery code. The gateway keeps the allowlist it issued, so a credential the
  request did not allow fails even when it is the factor's own. A gateway that cannot verify at all refuses with an
  `OperationRefusedException`, which counts nothing. A pending session needs `mfa.verify`.
- Starting an enrolment of the `passkey` type is refused as `not_accepted`: only the gate associates one.
- Under the lock the gate resolves the caller again, so a sign-in that changed is refused (`not_found`). A confirmed
  factor ends a re-enrolment obligation; on the bootstrap path `BootstrapEnrollmentCompleted` is reported, and the proof
  goes through `Verification\ProofAcceptance` to the bound `PendingCompletion` as the last write, its result on
  `PasskeyAssociationResult::$verification`. On an active session the proof goes to the bound `StepUp` when the
  combination policy accepts it after the session's first factor, the requirement is evaluated again on the proofs the
  session holds with it, as for any other factor, and the registration goes to the bound `SessionTransition` with any
  shortfall, what it returns on `PasskeyAssociationResult::completion()`. A refusal rolls back the whole registration,
  and whatever either completion returned must not leave before the caller's commit. Recovery codes come through
  `RecoveryCodes\RecoveryCodeIssuance::withFirstFactor()`, as for any other factor.

## Success Path

- The authentication layer opens its transaction, stores the credential, and calls `registering()` with the canonical
  id, what the ceremony observed and its binding; the gate stores the confirmed factor and its association and returns
  the factor's summary with any recovery codes, which the caller reveals once it has committed. `PasskeyAssociated`,
  `FactorConfirmed` and, with codes, `RecoveryCodesGenerated` are dispatched on the commit.
- To remove a passkey, it calls `removing()` in the transaction that deletes the credential; the factor goes with it.
- To verify a passkey factor, `Mfa::requestAssertion()`, or `Mfa::requestPasskeyAssertion()` for any passkey, asks
  `PasskeyAssertions` for the options of a ceremony, and `Mfa::verify($caller, Submission::assertion(...))` hands the
  client's response back under the identity's lock and makes a proof of what the returned assertion observed, with the
  challenge it answered when the gateway reports one. Both hand the gateway the caller's `ClientContext`.

## Failure / Edge Cases

- A refused gate rolls back the caller's own write with everything the gate did; a caller that fails after an allowed
  gate rolls back the factor, the association, the recovery codes and the events with it.
- Removing a credential associated with nobody is a no-op; one associated with another identity is refused; an
  association whose factor is gone is deleted on its own.
- Two identities registering one credential at the same moment each hold only their own lock, so both may find it
  unassociated; the unique index lets only one association commit, and the other is refused as `credential_associated`,
  rolling its caller's registration back.
- The configuration check refuses an application that enables `passkey` while `Passkeys\UnavailablePasskeyGateway` is
  still bound; a gateway of the application's own that reports itself unavailable at run time is not refused, and lists
  nothing to offer.

## Implementation Anchors

- `src/Passkeys/PasskeyChangeGate.php`, `PasskeyAssertions.php`, `PasskeyAssociations.php`, `CredentialId.php`,
  `PasskeyRegistration.php`, `PasskeyAssociationResult.php`, `UnavailablePasskeyGateway.php`.
- `src/Drivers/PasskeyDriver.php`: states the channel, and refuses every code.
- `src/Enrollment/EnrollmentAuthority.php`, `src/Lifecycle/RemovalGuard.php`, `src/Lifecycle/FactorRemoval.php`,
  `src/Lifecycle/RequiredFactorPolicy.php`, `src/Lifecycle/FactorCoverage.php`.

## Authoritative Tests

- `tests/Feature/Passkeys/PasskeyChangeGateTest.php`: registrations, removals and sequences in the caller's own
  transactions, refused and allowed.
- `tests/Unit/Passkeys/PasskeyAssertionsTest.php`, `tests/Unit/Passkeys/CredentialIdTest.php`.
- `tests/Feature/Passkeys/AnyPasskeyAssertionTest.php`: one ceremony allowing every passkey that can take part, and
  verifying as the one that answered.
- `tests/Unit/Enrollment/EnrollmentAuthorityTest.php`, `tests/Unit/Lifecycle/RequiredFactorPolicyTest.php`.
- `tests/Unit/Testing/Seams/PasskeyChangeGateContractTest.php`: the wiring kit an adapter proves itself with.
- `tests/Unit/Testing/Seams/PasskeyGatewayContractTest.php`: the gateway kit, including the allowlist kept with the
  challenge and the credential a response names.

## Change Triggers

- A change to what associates a passkey, what refuses it, or what its removal does.
- A change to the credential id's form or how an association finds it.
- A change to which passkeys a ceremony allows, or how a response is matched to the passkey that answered.

[auth-passkeys]: https://github.com/sinemacula/laravel-authentication/blob/master/docs/design/passkeys.md
[auth-passkey-factor-gate]: https://github.com/sinemacula/laravel-authentication/blob/master/src/Contracts/PasskeyFactorGate.php
