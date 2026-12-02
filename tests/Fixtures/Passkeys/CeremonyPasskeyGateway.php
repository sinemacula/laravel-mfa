<?php

declare(strict_types = 1);

namespace Tests\Fixtures\Passkeys;

use SineMacula\Laravel\Mfa\Assurance\ObservedProperties;
use SineMacula\Laravel\Mfa\Context\ClientContext;
use SineMacula\Laravel\Mfa\Contracts\MultiFactorAuthenticatable;
use SineMacula\Laravel\Mfa\Contracts\PasskeyGateway;
use SineMacula\Laravel\Mfa\Enums\FailureReason;
use SineMacula\Laravel\Mfa\Exceptions\OperationRefusedException;
use SineMacula\Laravel\Mfa\Passkeys\PasskeyAssertion;
use SineMacula\Laravel\Mfa\Proofs\ProofBinding;

/**
 * Refuses an empty allowlist, issues a fresh challenge per request and verifies
 * a response only to the binding's latest one, once, from a credential allowed
 * at verification and, when it keeps it, by the request. A response is
 * `{challenge, credential: {id}}`.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
final class CeremonyPasskeyGateway implements PasskeyGateway
{
    /** @var array<string, array{challenge: string, allowed: list<string>}> The open ceremony per binding. */
    private array $ceremonies = [];

    /** @var int Challenges issued, so each is new. */
    private int $issued = 0;

    /**
     * @param  list<string>  $registered
     * @param  bool  $keepsAllowlist
     * @param  bool  $verifies
     * @param  ?string  $names
     * @param  bool  $namingEndsCeremony
     */
    public function __construct(

        /** Credential ids of the identity's passkeys. */
        private readonly array $registered,

        /** Whether a credential the request did not allow verifies nothing, as it must. */
        private readonly bool $keepsAllowlist = true,

        /** Whether a valid response verifies at all. */
        private readonly bool $verifies = true,

        /** Named by every response instead of its own credential. */
        private readonly ?string $names = null,

        /** Whether naming a response's credential ends its ceremony, as it must not. */
        private readonly bool $namingEndsCeremony = false,
    ) {}

    /**
     * @return bool
     */
    #[\Override]
    public function isAvailable(): bool
    {
        return true;
    }

    /**
     * @param  \SineMacula\Laravel\Mfa\Contracts\MultiFactorAuthenticatable  $identity
     * @param  string  $application
     * @return list<string>
     */
    #[\Override]
    public function credentialIds(MultiFactorAuthenticatable $identity, string $application): array
    {
        return $this->registered;
    }

    /**
     * @param  \SineMacula\Laravel\Mfa\Contracts\MultiFactorAuthenticatable  $identity
     * @param  \SineMacula\Laravel\Mfa\Proofs\ProofBinding  $binding
     * @param  list<string>  $credentialIds
     * @param  \SineMacula\Laravel\Mfa\Context\ClientContext  $client
     * @return array<string, mixed>
     *
     * @throws \SineMacula\Laravel\Mfa\Exceptions\OperationRefusedException
     */
    #[\Override]
    public function requestAssertion(MultiFactorAuthenticatable $identity, ProofBinding $binding, #[\SensitiveParameter] array $credentialIds, ClientContext $client): array
    {
        OperationRefusedException::unless($credentialIds !== [], FailureReason::NOT_FOUND, 'No credential is allowed.');

        $challenge = 'challenge-' . ++$this->issued;

        $this->ceremonies[self::key($binding)] = ['challenge' => $challenge, 'allowed' => $credentialIds];

        return ['challenge' => $challenge, 'allowCredentials' => $credentialIds];
    }

    /**
     * @param  array<string, mixed>  $response
     * @return ?string
     */
    #[\Override]
    public function credentialIdOf(#[\SensitiveParameter] array $response): ?string
    {
        if ($this->namingEndsCeremony) {
            $this->ceremonies = [];
        }

        return $this->names ?? self::credentialOf($response);
    }

    /**
     * @param  \SineMacula\Laravel\Mfa\Contracts\MultiFactorAuthenticatable  $identity
     * @param  \SineMacula\Laravel\Mfa\Proofs\ProofBinding  $binding
     * @param  list<string>  $credentialIds
     * @param  array<string, mixed>  $response
     * @param  \SineMacula\Laravel\Mfa\Context\ClientContext  $client
     * @return \SineMacula\Laravel\Mfa\Enums\FailureReason|\SineMacula\Laravel\Mfa\Passkeys\PasskeyAssertion
     */
    #[\Override]
    public function verifyAssertion(
        MultiFactorAuthenticatable $identity,
        ProofBinding $binding,
        #[\SensitiveParameter] array $credentialIds,
        #[\SensitiveParameter] array $response,
        ClientContext $client,
    ): FailureReason|PasskeyAssertion {
        $ceremony = $this->ceremonies[self::key($binding)] ?? null;
        $id       = self::credentialOf($response);

        unset($this->ceremonies[self::key($binding)]);

        $valid = $this->verifies
            && $ceremony !== null
            && ($response['challenge'] ?? null) === $ceremony['challenge']
            && $id !== null
            && in_array($id, $credentialIds, true)
            && (!$this->keepsAllowlist || in_array($id, $ceremony['allowed'], true));

        return $valid ? new PasskeyAssertion($id, new ObservedProperties(userPresence: true)) : FailureReason::INVALID_CODE;
    }

    /**
     * @param  array<string, mixed>  $response
     * @return ?string
     */
    private static function credentialOf(array $response): ?string
    {
        $credential = $response['credential'] ?? null;
        $id         = is_array($credential) ? ($credential['id'] ?? null) : null;

        return is_string($id) ? $id : null;
    }

    /**
     * @param  \SineMacula\Laravel\Mfa\Proofs\ProofBinding  $binding
     * @return string
     */
    private static function key(ProofBinding $binding): string
    {
        return implode('|', $binding->toArray());
    }
}
