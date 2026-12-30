<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Mfa\Lifecycle;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Database\Eloquent\Collection;
use Illuminate\Database\Eloquent\Model;
use SineMacula\Laravel\Mfa\Context\ClientContext;
use SineMacula\Laravel\Mfa\Contracts\EloquentFactor;
use SineMacula\Laravel\Mfa\Contracts\MultiFactorAuthenticatable;
use SineMacula\Laravel\Mfa\Contracts\OwnedRecord;
use SineMacula\Laravel\Mfa\Database\ConfiguredModels;
use SineMacula\Laravel\Mfa\Events\Actor;
use SineMacula\Laravel\Mfa\Events\EventContext;
use SineMacula\Laravel\Mfa\Events\EventDispatcher;
use SineMacula\Laravel\Mfa\Events\IdentityForgotten;
use SineMacula\Laravel\Mfa\Models\Code;
use SineMacula\Laravel\Mfa\Models\Enrollment;
use SineMacula\Laravel\Mfa\Models\IdentityState;
use SineMacula\Laravel\Mfa\Models\PasskeyAssociation;
use SineMacula\Laravel\Mfa\Proofs\ProofOwner;
use SineMacula\Laravel\Mfa\Support\FactorStateTransaction;
use SineMacula\Laravel\Mfa\Support\IdentityType;

/**
 * Deletes everything the package holds for a deleted identity, under its factor
 * state lock so a change already holding it commits first and is deleted too.
 * Throttles are left to expire: they are keyed by a hash and name no identity.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
final readonly class ForgetIdentity
{
    /**
     * @param  \Illuminate\Contracts\Config\Repository  $config
     * @param  \SineMacula\Laravel\Mfa\Events\EventDispatcher  $events
     */
    public function __construct(

        /** Names the configured factor and recovery code models. */
        private Repository $config,

        /** Reports what was deleted. */
        private EventDispatcher $events,
    ) {}

    /**
     * Reports nothing for an identity with no factor and no recovery code.
     *
     * @param  \Illuminate\Contracts\Auth\Authenticatable  $identity
     * @param  ?\SineMacula\Laravel\Mfa\Events\Actor  $actor
     * @param  ?\SineMacula\Laravel\Mfa\Context\ClientContext  $client
     * @return void
     *
     * @throws \Throwable
     */
    public function forget(Authenticatable $identity, ?Actor $actor = null, ?ClientContext $client = null): void
    {
        $factorModel       = new (ConfiguredModels::factor($this->config));
        $recoveryCodeModel = new (ConfiguredModels::recoveryCode($this->config));

        /** @var int|string $key The transaction refuses any other type. */
        $key  = $identity->getAuthIdentifier();
        $hash = (new ProofOwner(IdentityType::of($identity), (string) $key))->hash();

        FactorStateTransaction::forIdentity($identity, $factorModel, function (Collection $stored) use ($identity, $actor, $client, $factorModel, $recoveryCodeModel, $hash): void {

            self::deleteOwned(new Code, $hash);
            self::deleteOwned(new Enrollment, $hash);
            self::deleteOwned(new PasskeyAssociation, $hash);

            $recoveryCodes = self::deleteOwned($recoveryCodeModel, $hash);
            $factors       = self::deleteOwned($factorModel, $hash);

            self::deleteOwned(new IdentityState, $hash);

            if ($factors === 0 && $recoveryCodes === 0) {
                return;
            }

            $this->events->dispatch(new IdentityForgotten($this->contextOf($identity, $client), $factors, $recoveryCodes, self::typesOf($stored), $actor));
        });
    }

    /**
     * @param  \Illuminate\Database\Eloquent\Model&\SineMacula\Laravel\Mfa\Contracts\OwnedRecord  $record
     * @param  string  $hash
     * @return int
     */
    private static function deleteOwned(Model&OwnedRecord $record, string $hash): int
    {
        /** @var int Eloquent types a mass delete's count as mixed. */
        return $record->newQuery()->where($record->getOwnerHashName(), $hash)->delete();
    }

    /**
     * The context resolver takes only an identity that can hold factors, so any
     * other's context is built here.
     *
     * @param  \Illuminate\Contracts\Auth\Authenticatable  $identity
     * @param  ?\SineMacula\Laravel\Mfa\Context\ClientContext  $client
     * @return array<string, int|string|null>
     *
     * @throws \Illuminate\Contracts\Container\BindingResolutionException
     */
    private function contextOf(Authenticatable $identity, ?ClientContext $client): array
    {
        if ($identity instanceof MultiFactorAuthenticatable) {
            return $this->events->context($identity, null, $client);
        }

        $client ??= ClientContext::unknown();

        return EventContext::allowlist([
            'identity_type' => IdentityType::of($identity),
            'identity_id'   => EventContext::scalarKey($identity->getAuthIdentifier()),
            'ip'            => $client->ip,
            'user_agent'    => $client->userAgent,
        ]);
    }

    /**
     * @param  \Illuminate\Database\Eloquent\Collection<int, \Illuminate\Database\Eloquent\Model&\SineMacula\Laravel\Mfa\Contracts\EloquentFactor>  $factors
     * @return list<string>
     */
    private static function typesOf(Collection $factors): array
    {
        $types = array_unique($factors->map(static fn (EloquentFactor&Model $factor): string => $factor->getType())->all());

        sort($types);

        return $types;
    }
}
