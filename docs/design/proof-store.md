# Proof Store and Sign-Ins

## Purpose

This note records where a session's proofs are kept, how a sign-in begins and ends, what makes a recorded proof stop
counting, and that the `mfa` middleware judges a request on those proofs (see [Route Gate](route-gate.md)). The proofs
are the evidence every later answer (freshness, levels, requirements) is worked out from; nothing stores a single
"verified at" time in their place.

## Invariants

- Proofs live behind `Contracts\ProofStore`. The package never reads or writes a proof except through the bound store:
  `begin()`, `currentSession()`, `record()`, `proofs()`, `forgetFactor()` and `forget()`.
- A sign-in is named by the session id every proof made in it is bound to. Each identity has at most one current
  sign-in per application per store, keyed by its type (the morph class of an Eloquent identity, its class name
  otherwise), its key as a string and the application, so `User#7` and `Admin#7` never share one, and signing in to or
  out of one application leaves the identity's sign-in on another alone. A key that is neither a non-empty string nor
  an integer is refused with `UnsupportedIdentifierException` rather than collapsing identities onto one record.
- Beginning a sign-in forgets every proof of the identity's previous one on that application, even under the same
  session id.
- A proof is recorded only for the identity it is handed with, on that identity's current sign-in on the proof's
  application: one bound to another identity, another session id, or an application where the identity has no sign-in,
  is refused with `ProofRefusedException`, never kept, and changes nothing.
- The sign-in an operation is about is chosen once, through `currentSession()` or the binding the operation captured,
  and named to `proofs()`, which reads that sign-in only and yields none once it is no longer current. A sign-in
  replaced between two reads lends its proofs to neither, and a store backed by another layer's sessions never has to
  infer the sign-in a read is about. `currentSession()` is asked again only to check the named sign-in is still current,
  as `SessionFirstFactor` does before it relies on the bound resolver's first factor.
- A recorded proof counts only when it is bound to the identity, the application and the current sign-in it is read
  for, was made no later than now, and was made under the identity's current verification generation. Anything else,
  and a stored entry that cannot be read back as a proof, is left out. The proofs come back oldest first, with proofs
  made at the same instant in the order they were recorded, an order a bound store must keep too.
- The verification generation is `verification_generation` on the identity's row in the identity states table, 0 when
  it has none, read from the write connection. Inside a callback of the identity's factor state transaction it is read
  `FOR UPDATE` from the row that transaction holds, so a reset committed after an application's older `REPEATABLE READ`
  snapshot still revokes every earlier proof and enrolment that callback judges; elsewhere it is a plain read.
  `Proofs\VerificationGeneration::advance()` creates the row when needed and moves the generation on by one inside a
  transaction on the storage connection; called inside the identity's factor state transaction it joins it and rolls
  back with it. An advance alone voids proofs only in a store that keeps the generation each was recorded under; a
  store that stamps the current one as it reads relies on its bound `SessionRevoker` ending the sessions.
- An enrolment's confirmation is recorded as any further proof is, with purpose `enrollment`: on a pending session
  through `PendingCompletion`, and on an active session through `StepUp` when the session's first factor accepts it (see
  [Enrolment](enrollment.md)).
- The default store, `Proofs\SessionProofStore`, keeps each identity's sign-ins and the full records of their proofs
  in the Laravel session under `mfa.proofs`, by identity and then by application. It keeps at most 50 proofs per
  sign-in: past that, it forgets the earliest recorded other than the latest first factor, so the bound always holds
  and earlier first factors never crowd out an additional proof. It is bound, not shared: every resolution reads the
  session of the request at hand.
- Laravel's `Login` event begins a sign-in, named by a fresh lowercase ULID, for an identity that can hold factors, on
  the application the event's guard acts for (a bound `ApplicationResolver`'s answer for the request, asked through the
  event's guard when it is a `GuardApplicationResolver`, or the guard's name); `Logout` and `CurrentDeviceLogout` forget
  it there. A guard that fires none of them calls `Proofs\GuardHooks::signedIn()` with the proof of the first factor it
  signed the identity in with, whose binding names the application, and `GuardHooks::signedOut()` with the application.
  A guard that does neither leaves no sign-in, so nothing is recorded for it and nothing counts, whatever sign-in the
  identity holds on another application.
- A successful verification's proof reaches the store through the seams its result is handed to: by default
  `Proofs\ProofStoreCompletion`, the `PendingCompletion` and `StepUp` of a package with no authentication layer. It
  refuses a failed result, and a binding whose owner, application or session is not the store's current sign-in, and for
  a pending session the pending context's as well, as `not_accepted`, so everything the verification did rolls back. It
  never begins a sign-in.
- The proof is an additional factor proof on the driver's channel, named by the factor's destination, credential or the
  factor itself, or a recovery code proof on no channel, bound to the one captured binding (see [Verification Lifecycle
  and Events](verification-lifecycle-and-events.md)), and stamped with the verification generation read under the
  identity's lock, after the code is checked.
- It is kept only once the storage connection's open transaction commits (`Database\AfterStorageCommit`, the rule events
  follow too), because a write to the Laravel session cannot roll back. A store that refuses it then throws
  `ProofRefusedException` from `verify()`, with the code spent. The success event waits with it and is dispatched after
  the proof has been kept.
- A sign-in id is fresh and never reused: the `Login` listener's is a ULID, and a caller of `GuardHooks` must see to its
  own. An application binding its own `PendingSessionResolver` alone begins the store's sign-in under the pending id
  through `GuardHooks::signedIn()`. Beginning a sign-in grants nothing by itself: the middleware or the pending context
  still decides. A guard that fires no event, calls no hook and stays in an existing sign-in stays in that sign-in.
- Removing a factor forgets every proof made with it on the current session, on every application, and revokes the
  identity's other sessions through the session revocation seam. The shipped `Proofs\GenerationSessionRevoker` does
  that by advancing the verification generation, so those sessions stop counting its proofs; a revoker bound in its
  place ends them its own way (see [Factor Lifecycle](factor-lifecycle.md)).
- `Mfa::proofs()` is the public read: the proofs of the caller's sign-in on the caller's application that still count,
  or none for nobody, a pending session or an identity without a sign-in.
- A sign-in's proofs last as long as the sign-in, subject to invalidation and the verification generation. A time bound
  comes from a requirement's maximum age, set by an identity, a tenant or a named operation, never from a global window.
- Verification is per device by default: a session's proofs are its own, in the authentication layer's session record
  (see `laravel-authentication`'s [Proofs and Freshness][auth-proofs]) through a rebound store or in the Laravel session
  alone. A route naming an operation (`mfa:operation=name`) is how to ask for a verification before one action, whatever
  the device has already proved.

## Success Path

1. A person signs in through a session guard. `Login` fires and `BeginSignInOnLogin` begins a sign-in for them.
2. They verify a factor. `VerificationService::verify()` checks the code and counts the outcome under the identity's
   lock, makes the proof with the captured binding and the generation read there, and hands the result to `StepUp`; the
   store keeps the proof as the transaction commits, before `VerificationPassed` is dispatched.
3. A later request passes through `mfa`, which reads the sign-in's proofs and judges the whole requirement on them (see
   [Route Gate](route-gate.md)).
4. They sign out. `Logout` (or `CurrentDeviceLogout`) fires and `ForgetSignInOnLogout` forgets the sign-in and its
   proofs on that guard's application.
5. When the identity's other sessions must verify again, the caller advances the verification generation with
   `VerificationGeneration::advance()`, and every session's proofs stop counting at their next read, given a store
   that keeps each proof's generation. Resetting an identity advances it itself and then revokes through the session
   revocation seam; removing a factor only revokes through the seam, whose shipped default advances it.

## Failure / Edge Cases

- Another identity signing in on a reused session inherits nothing: its own record is empty, and the previous
  identity's sign-in is forgotten when it signs out or signs in again.
- Two guards over the same identity on one session (say `web` and `admin`) keep separate sign-ins: a `Login` or
  `Logout` on one leaves the other's sign-in and proofs alone, and a guard that fired no event cannot record against
  the other's sign-in.
- A guard that sets the user without firing `Login` (Laravel's `actingAs()`, `Auth::setUser()`, a custom guard that
  calls no hook) leaves no sign-in: there is nothing to bind to, so a verification is refused as `not_found`, nothing is
  sent, counted or recorded, and the middleware keeps requiring a proof.
- `GuardHooks::signedIn()` refuses a proof that is not a first factor, one bound to another identity, and one made under
  another generation than the identity's current one, as it would never count.
- A `Login` or `Logout` event for an identity that cannot hold factors, or whose key cannot name a record, changes
  nothing and never fails the sign-in or sign-out.
- A session holding something other than records under `mfa.proofs` reads as no sign-in.
- The session store reaches only its own session: `forgetFactor()` cannot reach the identity's other sessions, which
  stop counting a removed factor's proofs when the generation is advanced. A stateless guard rebinds `ProofStore`,
  keyed by an id that names one sign-in, not merely a device.
- Laravel writes the whole session back when a request ends, and does not serialise a session's requests unless a
  route asks it to (`Route::block()`). A request that loaded the session before a factor was removed on it can save
  its older copy afterwards, putting the forgotten proofs back. Forgetting a factor on the current session is
  therefore only as strong as the serialisation of its requests; advancing the generation is what holds whatever
  copy of the session is saved last.
- A store that refuses a proof throws `ProofRefusedException` from `verify()`. The proof is kept once the transaction
  commits, so the factor's changes and a consumed code stay committed. The default store never refuses a proof bound to
  its own current sign-in unless that sign-in ended in the meantime.

## Implementation Anchors

- `src/Contracts/ProofStore.php`; `src/Exceptions/ProofRefusedException.php`.
- `src/Proofs/SessionProofStore.php`, `src/Proofs/ProofOwner.php`, `src/Proofs/VerificationGeneration.php`.
- `src/Proofs/GuardHooks.php`, `src/Proofs/BeginSignInOnLogin.php`, `src/Proofs/ForgetSignInOnLogout.php`.
- `src/Proofs/ProofService.php` (`proofs()`, `beginSignIn()`, `endSignIn()`, `forgetFactor()`),
  `src/Proofs/SignInApplication.php`, `src/Proofs/ProofStoreCompletion.php`, `src/Proofs/ProofBindings.php`.
- `src/Verification/VerificationService.php` (`verify()`); `src/Lifecycle/FactorRemoval.php` (`erase()`).

## Authoritative Tests

- `tests/Unit/Proofs/SessionProofStoreTest.php`: sign-ins per application, recording, every fail-closed read, the
  bound, malformed session data.
- `tests/Unit/Proofs/VerificationGenerationTest.php`, `tests/Unit/Proofs/ProofOwnerTest.php`.
- `tests/Integration/Database/GenerationSnapshotTest.php` (MySQL).
- `tests/Unit/Proofs/GuardHooksTest.php`, `tests/Unit/Proofs/BeginSignInOnLoginTest.php`,
  `tests/Unit/Proofs/ForgetSignInOnLogoutTest.php`, `tests/Unit/Proofs/ProofBindingsTest.php`.
- `tests/Unit/Proofs/ProofServiceTest.php`; `tests/Unit/Proofs/ProofStoreCompletionTest.php` and
  `tests/Feature/Verification/CompletionVerificationServiceTest.php` (the proof each verification hands over);
  `tests/Feature/Lifecycle/RemovingFactorTest.php` (a removed factor's proofs).
- `tests/Feature/Proofs/SignInProofsTest.php`: a reused session, sign-out and current-device sign-out, two guards on
  one session, a bound application resolver on the sign-in and the caller alike, a guard calling neither hook, a custom
  guard's hooks, a generation bump across sessions.

## Change Triggers

- Changing the `ProofStore` contract, or what counts when proofs are read.
- Keying sign-ins other than by identity type, key and application, or letting a proof outlive its sign-in.
- A shipped flow advancing the verification generation other than as a reset and the default revoker do.
- Letting a guard that fires no event and calls no hook record a proof.
- Recording a proof outside a verification, or a proof whose channel cannot carry a factor.
- Letting a proof lapse by anything but a requirement's maximum age, its invalidation or the end of its sign-in.

[auth-proofs]: https://github.com/sinemacula/laravel-authentication/blob/master/docs/design/proofs-and-freshness.md
