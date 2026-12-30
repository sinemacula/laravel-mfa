# Identity models

## Adopting the package

An identity model implements `Contracts\MultiFactorAuthenticatable` and uses `Concerns\HasFactors`:

```php
use Illuminate\Foundation\Auth\User;
use SineMacula\Laravel\Mfa\Concerns\HasFactors;
use SineMacula\Laravel\Mfa\Contracts\MultiFactorAuthenticatable;

class AppUser extends User implements MultiFactorAuthenticatable
{
    use HasFactors;
}
```

The trait gives the model everything the contract asks:

| Method                       | Default                                                   |
|------------------------------|-----------------------------------------------------------|
| `authFactors()`              | The identity's factors, of the configured factor model    |
| `isMfaEnabled()`             | Whether the identity has a factor that is not pending     |
| `canHoldFactors()`           | `true`: the identity is a person                          |
| `isMfaActive()`              | `true`: every identity the guard returns is active        |
| `requiresAdditionalFactor()` | `null`: the identity requires nothing of its own sign-ins |

`isMfaEnabled()` counts every factor whose stored status is anything but exactly `pending`: a confirmed one, and one
whose status is none the package knows. A corrupt status so holds the identity to MFA rather than letting it on as
having no factor, and reading that factor throws, so the person cannot pass until the identity is reset. With valid
statuses it is whether the identity has a confirmed factor. An identity model that answers it itself should keep that
direction.

Factors belong to the identity, never to a principal or a tenant: one set per person, used in every application. The
owner is polymorphic, by the model's morph class (so an application's morph map is honoured) and its key, which may be
an integer, a UUID or a ULID. `isMfaEnabled()` says what the identity holds; what the current sign-in has proved lives
separately, in the proof store (`Mfa::proofs()`), so keep the two apart.

## People and machines

Only a person may hold factors. Override `canHoldFactors()` on a model that also stands for API clients or service
accounts. A caller naming one then serves nobody, so a helper answers as it does for nobody (`not_found` where it gives
a reason); an operation handed the identity itself, such as a reset, an unlock or the challenge counters, refuses it
with the failure reason `machine_identity`:

```php
public function canHoldFactors(): bool
{
    return $this->type === 'person';
}
```

With an authentication layer, the adapter answers it from that layer's subject type, such as `laravel-authentication`'s
[`MachineIdentity`][auth-machine-identity].

## Active identities

An inactive identity cannot enrol, verify or use a recovery code: every operation refuses it with `identity_inactive`.
Alone, the identity model answers, and the default treats every identity the guard returns as active. Override
`isMfaActive()` where the model knows better:

```php
public function isMfaActive(): bool
{
    return $this->suspended_at === null;
}
```

With an authentication layer that knows whether an identity is active, such as `laravel-authentication`'s
[`CanBeActive`][auth-can-be-active], the adapter binds `Contracts\ActiveStateResolver` instead, and the bound resolver
answers in place of the model (see [Extending](extending.md)).

## Requirements of the identity's own

An identity may require an additional factor of every sign-in, whatever the application asks, for example platform
staff. Return a `Requirements\Requirement` from `requiresAdditionalFactor()`; it is composed with the application's, a
re-enrolment obligation's, a tenant's and an operation's requirement, the strictest of each part applying (see
[Requirements and step-up](requirements.md)):

```php
use SineMacula\Laravel\Mfa\Enums\AssuranceLevel;
use SineMacula\Laravel\Mfa\Requirements\Requirement;

public function requiresAdditionalFactor(): ?Requirement
{
    return $this->is_staff ? Requirement::none()->withMinimumLevel(AssuranceLevel::AAL2) : null;
}
```

[Proofs, assurance and requirements](assurance.md) describes requirements.

## Deleting an identity

Deleting the model deletes everything the package holds for it: its factors, its enrolments in progress, its delivered
codes, its recovery codes, its passkey associations and its factor state. The trait does it on the model's `deleted`
event, once the identity's row is gone, in the identity's factor state transaction:

- A delete that another `deleting` listener cancels, or that fails, forgets nothing, so the identity never outlives its
  factors.
- A soft delete forgets nothing, so a restored identity still has its factors; a force delete forgets it.
- The forgetting commits on its own after the delete. Run the delete inside a transaction on the storage connection
  (`mfa.storage.connection`) to make the two one change; an identity stored on another connection cannot be, and a
  failure while forgetting it leaves records owned by an identity that no longer exists.
- A change already holding the identity's factor state lock commits first and is deleted with the rest.

An identity that is not an Eloquent model, or a model deleted without its events (a query builder `delete()`), is
forgotten by calling the helper:

```php
use SineMacula\Laravel\Mfa\Facades\Mfa;

Mfa::forgetIdentity($identity);
```

Either way one `IdentityForgotten` event says how many factors and recovery codes were deleted, and the factors' types;
unconfirmed factors and used codes are counted, and nothing is dispatched when there were none. Deleting the model
cannot say who asked for it. To name them, call `Mfa::forgetIdentity($identity, Actor::of($administrator))` before a
permanent delete, both in one transaction on the storage connection; the delete then finds nothing left to report. Roll
the transaction back if the delete is cancelled, or the identity is left without its factors.

The temporary attempt throttles are left to expire: they are keyed by a hash and hold nothing that names the identity.

## Identities that are not Eloquent models

An identity the guard builds from somewhere other than Eloquent implements the contract's methods itself, returning its
factors as a builder over the configured factor model, an `EloquentFactor`, owned by its class name and its key. Match
them by the owner hash, since a case-insensitive collation would also match an owner whose key differs only in case:

```php
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use SineMacula\Laravel\Mfa\Contracts\EloquentFactor;
use SineMacula\Laravel\Mfa\Models\Factor;
use SineMacula\Laravel\Mfa\Proofs\ProofOwner;

public function authFactors(): Builder
{
    /** @var class-string<Model&EloquentFactor> $model */
    $model = Factor::class;

    return $model::query()->where('owner_hash', ProofOwner::of($this)->hash());
}
```

The `@var` widens the builder to the model type the contract declares, as PHPStan reads a builder of `Factor` as a
different type.

[auth-machine-identity]: https://github.com/sinemacula/laravel-authentication/blob/master/src/Contracts/MachineIdentity.php
[auth-can-be-active]: https://github.com/sinemacula/laravel-authentication/blob/master/src/Contracts/CanBeActive.php
