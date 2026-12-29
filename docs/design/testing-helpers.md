# Testing Helpers

## Purpose

This note records what the public helpers in `Testing` promise an application's tests, why acting as a verified identity
is built the way it is, and which test helpers deliberately stay private to the package.

## Invariants

- The fakes keep what they are given: the `Codes\CodeMessage` a sender is handed, never wording. `lastCodeTo()` on
  either reads the message's own code, so no test guesses at digits in rendered text.
- `AuthenticatorApp` reads `CarbonImmutable::now()`, the driver's clock, so `Carbon::setTestNow()` is the frozen time.
  There is no `$at` parameter and no refusal of an unfrozen clock.
- `AuthenticatorApp` does not depend on PHPUnit. A factor that is not `totp` (`TotpParameters::fromFactor()` does not
  check the type), lacks parameters, or has a secret that does not decode to a non-empty key (`Base32::decode('')` gives
  `''`) is an `InvalidArgumentException` with no secret in its message.
- `actingAsVerified()` checks its arguments before any state changes, and reads the outcome back through the same
  `SessionFirstFactor::proofs()` and `RequirementCheck` the route gate uses.
- There is one table of further proofs and no branch on a level: the bound policy judges real evidence. Under the
  default policy, which caps at AAL2, AAL3 fails loudly naming `aal2`, while a custom policy can rate the
  hardware-bound, verified, phishing-resistant evidence `aal3`.
- The fixture is exact: the requirement's parts must all be met and `evaluation->level` must equal the level asked for.
  With `meets()`, a test asking for AAL1 could get AAL2 and pass a route it meant to fail. It asks for additional
  verification as well, because the level alone reads AAL1 from the password when the email proof was rejected.
- `VerifiedSignIn` is stateless and resolves everything on each call. The trait depends on no base test case, since
  Testbench's does not extend Laravel's, and nothing in the package depends on a sibling package.

## Success Path

1. The arguments are checked: `UNCLASSIFIED` and a future `$at` are refused, and `$at` defaults to now.
2. The guard is `$guard ?? $auth->getDefaultDriver()` (never `SessionGuard::getName()`, which names a session key). A
   guard already holding this identity, by class and auth identifier, is not `setUser()`'d, so a contextual guard
   arranged by its own helper keeps its context. Then `shouldUse()`. On a model, `wasRecentlyCreated` becomes `false`,
   as `be()` does.
3. The application is the argument, else `Proofs\SignInApplication::of($container, $guardName)`: the bound
   `ApplicationResolver`'s answer for the container's request, through the guard when it is a
   `GuardApplicationResolver`, else the guard's name.
4. The bound `Testing\Contracts\VerifiedSignInRecorder` begins the sign-in at `$at`, by default `ProofStore::begin()`
   with a lower-case ULID then `currentSession()`. A recorder over a layer that holds a sign-in pending may leave it
   pending until the further proof completes it.
5. A password first factor is recorded at `$at` through the recorder, unless the store already holds one, which is
   kept.
6. The further proof, from `Testing\LevelEvidence`, is recorded at `$at` through the recorder, an additional factor for
   sign-in, under the identity's current verification generation, naming the factor the recorder's `factorReference()`
   gives, by default a synthetic one: nothing in the package judges a reference against factor rows at read time. A
   blank reference is a `LogicException` before anything is recorded.
7. The store must name the sign-in begun as current, or a `LogicException` says so.
8. The proofs are read back and evaluated. Any shortfall or excess is a `LogicException` in one format, naming what was
   requested, what was reached and what is unmet.

## Failure / Edge Cases

- A store whose `begin()` does nothing and that knows no session is a `LogicException`: it needs its session arranged.
- Such a store retaining further proofs is a `LogicException`, since the time cannot be honoured. The shipped store has
  just cleared them, so this applies only to a no-op `begin()`.
- A retained first factor later than `$at` needs no branch: the further proof does not count, and the read-back reports
  it.
- A resolver's first factor is not preserved. `SessionFirstFactor::proofs()` consults the resolver only when the store
  holds none, so two first factors cannot arise, and preserving it would make recipes fail on a declared `email` or
  `sms` first factor.
- The route's whole requirement is not checked, since an application may ask more than the fixture arranges.
- A recorder whose `begin()` names a sign-in the store does not hold as current once the proofs are recorded is a
  `LogicException` before they are evaluated. A recorder that keeps nothing fails the read-back: the helper never takes
  the recorder's word.
- It dispatches no `Login` and no MFA event; `Authenticated` still fires from `setUser()`. Through the default recorder
  it enrols no factor, and it bypasses no inactivity check, re-enrolment obligation or stricter requirement.
- It needs the package's migrations, for the generation. Advancing the generation afterwards stops the proofs counting
  when the store keeps each proof's generation, as the default store does.
- `Store::start()` is `array_replace($attributes, $handlerData)`, so stored values win when a test carries a session
  cookie with its own `mfa.proofs`.
- The application given chooses where proofs go, not what the next request resolves.

The package's own tests extend `AbstractFactorStub` and `AbstractEloquentFactorStub`, in `tests/Fixtures/Factors/`,
rather than the raw contracts: each gives every `Factor` or `EloquentFactor` method a safe default, so a fixture
overrides only what it needs and stays well below the limit on methods per class.

Only `AuthenticatorApp` is public. `SignInProofs` deliberately builds wrong evidence, and `ArrangesVerification` is tied
to the package's own test identities and settings, so both stay fixtures.

## Implementation Anchors

- `src/Testing/AuthenticatorApp.php`, `src/Testing/VerifiedSignIn.php`, `src/Testing/Concerns/InteractsWithMfa.php`.
- `src/Testing/FakeSmsSender.php`, `src/Testing/FakeEmailSender.php`, `src/Testing/FakeSenderBinding.php`.
- `src/Context/SessionFirstFactor.php`: `proofs()`; `src/Contracts/RequirementCheck.php`.

## Authoritative Tests

- `tests/Unit/Testing/AuthenticatorAppTest.php`: the published vectors, written out independently of the code; the real
  driver accepting a code once; each refusal, none showing the secret.
- `tests/Feature/Testing/VerifiedSignInTest.php`: through the real `web` group and `mfa:` routes: each level, the
  time, each refusal leaving nothing changed, AAL3 under the default and a custom policy, a second request, guards and
  applications kept apart, a second guard's own `mfa` route, a store with a no-op `begin()`, recording guards, the
  generation, the events.
- `tests/Unit/Testing/FakeSmsSenderTest.php`, `tests/Unit/Testing/FakeEmailSenderTest.php`.

## Change Triggers

Revisit this note when the proofs a level is made of change, when the gate reads a session's proofs by another path,
when a store gains a way to record a past time, or when a test helper in `tests/Fixtures` starts being useful to an
application.
