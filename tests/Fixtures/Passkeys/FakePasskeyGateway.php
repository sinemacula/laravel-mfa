<?php

declare(strict_types = 1);

namespace Tests\Fixtures\Passkeys;

use SineMacula\Laravel\Mfa\Context\ClientContext;
use SineMacula\Laravel\Mfa\Contracts\MultiFactorAuthenticatable;
use SineMacula\Laravel\Mfa\Contracts\PasskeyGateway;
use SineMacula\Laravel\Mfa\Enums\FailureReason;
use SineMacula\Laravel\Mfa\Exceptions\OperationRefusedException;
use SineMacula\Laravel\Mfa\Passkeys\PasskeyAssertion;
use SineMacula\Laravel\Mfa\Proofs\ProofBinding;

/**
 * Answers every assertion with the one it is given, for a non-empty allowlist
 * and response and a credential the binding's last request allowed, unless told
 * to skip a check, and keeps what it was asked. A response names its credential
 * as `{credential: {id}}`.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
final class FakePasskeyGateway implements PasskeyGateway
{
    /** @var list<list<string>> Allowlists requested, oldest first. */
    public array $requested = [];

    /** @var list<list<string>> Allowlists verified, oldest first. */
    public array $verified = [];

    /** @var list<\SineMacula\Laravel\Mfa\Context\ClientContext> Clients the assertions were requested and verified for, oldest first. */
    public array $clients = [];

    /** @var list<string> Applications the passkeys were listed for, oldest first. */
    public array $listedFor = [];

    /** @var array<string, list<string>> The allowlist last requested for each binding. */
    private array $issued = [];

    /**
     * @param  list<string>  $registered
     * @param  \SineMacula\Laravel\Mfa\Enums\FailureReason|\SineMacula\Laravel\Mfa\Passkeys\PasskeyAssertion  $assertion
     * @param  bool  $available
     * @param  bool  $checksAllowlist
     * @param  bool  $checksResponse
     * @param  ?\SineMacula\Laravel\Mfa\Exceptions\OperationRefusedException  $refusal
     * @param  ?\Throwable  $requestRefusal
     */
    public function __construct(

        /** Credential ids of the identity's passkeys. */
        public array $registered = [],

        /** Every verification's answer. */
        public FailureReason|PasskeyAssertion $assertion = FailureReason::INVALID_CODE,

        /** @var bool */
        public bool $available = true,

        /** Whether an empty allowlist verifies nothing, as it must. */
        public bool $checksAllowlist = true,

        /** Whether an empty response verifies nothing, as it must. */
        public bool $checksResponse = true,

        /** Thrown by every verification. */
        public ?OperationRefusedException $refusal = null,

        /** Thrown by every assertion request. */
        public ?\Throwable $requestRefusal = null,
    ) {}

    /**
     * @return bool
     */
    #[\Override]
    public function isAvailable(): bool
    {
        return $this->available;
    }

    /**
     * @param  \SineMacula\Laravel\Mfa\Contracts\MultiFactorAuthenticatable  $identity
     * @param  string  $application
     * @return list<string>
     */
    #[\Override]
    public function credentialIds(MultiFactorAuthenticatable $identity, string $application): array
    {
        $this->listedFor[] = $application;

        return $this->registered;
    }

    /**
     * @param  \SineMacula\Laravel\Mfa\Contracts\MultiFactorAuthenticatable  $identity
     * @param  \SineMacula\Laravel\Mfa\Proofs\ProofBinding  $binding
     * @param  list<string>  $credentialIds
     * @param  \SineMacula\Laravel\Mfa\Context\ClientContext  $client
     * @return array<string, mixed>
     *
     * @throws \Throwable
     */
    #[\Override]
    public function requestAssertion(MultiFactorAuthenticatable $identity, ProofBinding $binding, #[\SensitiveParameter] array $credentialIds, ClientContext $client): array
    {
        if ($this->requestRefusal !== null) {
            throw $this->requestRefusal;
        }

        $this->requested[]                 = $credentialIds;
        $this->clients[]                   = $client;
        $this->issued[self::key($binding)] = $credentialIds;

        return ['challenge' => 'fake-challenge', 'session' => $binding->sessionId, 'allowCredentials' => $credentialIds];
    }

    /**
     * @param  array<string, mixed>  $response
     * @return ?string
     */
    #[\Override]
    public function credentialIdOf(#[\SensitiveParameter] array $response): ?string
    {
        $credential = $response['credential'] ?? null;
        $id         = is_array($credential) ? ($credential['id'] ?? null) : null;

        return is_string($id) ? $id : null;
    }

    /**
     * @param  \SineMacula\Laravel\Mfa\Contracts\MultiFactorAuthenticatable  $identity
     * @param  \SineMacula\Laravel\Mfa\Proofs\ProofBinding  $binding
     * @param  list<string>  $credentialIds
     * @param  array<string, mixed>  $response
     * @param  \SineMacula\Laravel\Mfa\Context\ClientContext  $client
     * @return \SineMacula\Laravel\Mfa\Enums\FailureReason|\SineMacula\Laravel\Mfa\Passkeys\PasskeyAssertion
     *
     * @throws \SineMacula\Laravel\Mfa\Exceptions\OperationRefusedException
     */
    #[\Override]
    public function verifyAssertion(
        MultiFactorAuthenticatable $identity,
        ProofBinding $binding,
        #[\SensitiveParameter] array $credentialIds,
        #[\SensitiveParameter] array $response,
        ClientContext $client,
    ): FailureReason|PasskeyAssertion {
        $this->verified[] = $credentialIds;
        $this->clients[]  = $client;

        if ($this->refusal !== null) {
            throw $this->refusal;
        }

        return ($this->checksAllowlist && $credentialIds === []) || ($this->checksResponse && $response === []) || !$this->allowedByTheRequest($binding)
            ? FailureReason::INVALID_CODE
            : $this->assertion;
    }

    /**
     * A binding never requested allows any credential, as the tests verify
     * without asking first.
     *
     * @param  \SineMacula\Laravel\Mfa\Proofs\ProofBinding  $binding
     * @return bool
     */
    private function allowedByTheRequest(ProofBinding $binding): bool
    {
        $issued = $this->issued[self::key($binding)] ?? null;

        return $issued === null || !$this->assertion instanceof PasskeyAssertion || in_array($this->assertion->credentialId, $issued, true);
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
