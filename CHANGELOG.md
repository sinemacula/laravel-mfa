# Changelog

## [0.10.0](https://github.com/sinemacula/laravel-mfa/compare/v0.9.0...v0.10.0) (2026-12-30)


### Features

* report a forgotten identity's factors and recovery codes with IdentityForgotten ([#290](https://github.com/sinemacula/laravel-mfa/issues/290)) ([7e2e555](https://github.com/sinemacula/laravel-mfa/commit/7e2e5558df6b89db28779a55f5d911266f449998))

## [0.9.0](https://github.com/sinemacula/laravel-mfa/compare/v0.8.0...v0.9.0) (2026-12-28)


### Features

* carry a refusing seam's own reason on the failed result ([#285](https://github.com/sinemacula/laravel-mfa/issues/285)) ([c1de07c](https://github.com/sinemacula/laravel-mfa/commit/c1de07c77f57137895029c1bea63cb11423076d9))

## [0.8.0](https://github.com/sinemacula/laravel-mfa/compare/v0.7.0...v0.8.0) (2026-12-27)


### Features

* list the factor types a pending sign-in could enrol ([#283](https://github.com/sinemacula/laravel-mfa/issues/283)) ([8b81574](https://github.com/sinemacula/laravel-mfa/commit/8b815743de712d3f61dcc8028ccc45ac37cb7086))

## [0.7.0](https://github.com/sinemacula/laravel-mfa/compare/v0.6.1...v0.7.0) (2026-12-22)


### Features

* decide factor removals for several applications with FactorCoverage ([#279](https://github.com/sinemacula/laravel-mfa/issues/279)) ([bcd63fa](https://github.com/sinemacula/laravel-mfa/commit/bcd63faead73a2c79a5e209e353faa85e9c0365b))

## [0.6.1](https://github.com/sinemacula/laravel-mfa/compare/v0.6.0...v0.6.1) (2026-12-21)


### Bug Fixes

* keep the last factor only for the application the removal is made from ([#277](https://github.com/sinemacula/laravel-mfa/issues/277)) ([4f1ad31](https://github.com/sinemacula/laravel-mfa/commit/4f1ad3113517329d8aeb09674438f6221069f26a))

## [0.6.0](https://github.com/sinemacula/laravel-mfa/compare/v0.5.0...v0.6.0) (2026-12-08)


### Features

* verify a code against the identity's preferred factor of a type ([#268](https://github.com/sinemacula/laravel-mfa/issues/268)) ([db6ba58](https://github.com/sinemacula/laravel-mfa/commit/db6ba5826a6983b6300fb03a168b35b8cf81453d))

## [0.5.0](https://github.com/sinemacula/laravel-mfa/compare/v0.4.0...v0.5.0) (2026-12-02)


### Features

* refuse an action a pending session does not allow as action_not_allowed ([#265](https://github.com/sinemacula/laravel-mfa/issues/265)) ([654a3bd](https://github.com/sinemacula/laravel-mfa/commit/654a3bd4547d5c3c960c91d49241060d699446dd))

## [0.4.0](https://github.com/sinemacula/laravel-mfa/compare/v0.3.0...v0.4.0) (2026-12-02)


### Features

* let the passkey gateway name the credential a response is from ([#263](https://github.com/sinemacula/laravel-mfa/issues/263)) ([368ec5c](https://github.com/sinemacula/laravel-mfa/commit/368ec5cd0a3cb084faef83a8fd4aad3f463836ea))

## [0.3.0](https://github.com/sinemacula/laravel-mfa/compare/v0.2.0...v0.3.0) (2026-12-02)


### Features

* check a passkey registration before its ceremony starts ([#261](https://github.com/sinemacula/laravel-mfa/issues/261)) ([9e82f82](https://github.com/sinemacula/laravel-mfa/commit/9e82f8216a84d5524f175bc6cef804220839d832))
* count an enrolment's proof toward the active session it was confirmed on ([#256](https://github.com/sinemacula/laravel-mfa/issues/256)) ([e02908f](https://github.com/sinemacula/laravel-mfa/commit/e02908f8a034fcf182b2daf36db6028c06b53628))
* let one passkey ceremony allow every passkey that can take part ([#258](https://github.com/sinemacula/laravel-mfa/issues/258)) ([9ae096d](https://github.com/sinemacula/laravel-mfa/commit/9ae096db009160bd33f62ecdac9684cfa6a6f0a0))
* refuse a passkey registration whose authority ends too soon for a ceremony ([#262](https://github.com/sinemacula/laravel-mfa/issues/262)) ([be271fd](https://github.com/sinemacula/laravel-mfa/commit/be271fdebef058f1b0dd90f228ef830f8554e3cb))


### Bug Fixes

* let a pending session resolver decide which requests use a pending credential ([#254](https://github.com/sinemacula/laravel-mfa/issues/254)) ([049eccb](https://github.com/sinemacula/laravel-mfa/commit/049eccbd3a6894ebb463bd58522e5f4405cadaf6))

## [0.2.0](https://github.com/sinemacula/laravel-mfa/compare/v0.1.0...v0.2.0) (2026-12-01)


### Features

* let a requirement refuse restricted authenticators ([#251](https://github.com/sinemacula/laravel-mfa/issues/251)) ([6f741b4](https://github.com/sinemacula/laravel-mfa/commit/6f741b41dc3a9973970e966183aced8581e95da8))

## 0.1.0 (2026-11-21)

First release. Driver-based multi-factor authentication for Laravel: factors, recovery codes, step-up verification and
a route gate for any guard, with assurance on the scale NIST SP 800-63B-4 defines.

### Features

* TOTP, email code, SMS code and passkey factors behind drivers, with TOTP verified by an RFC 6238 implementation of the package's own
* enrolment through a granted, confirmed flow, and factors listed, removed, reset, unlocked and pruned
* recovery codes generated, stored and redeemed as a set
* one verification flow for factors, codes and recovery codes, with attempt counting, lockout and a failure ceiling
* the assurance a session's proofs add up to, from which factors combine and what each gives
* requirements composed per operation, with freshness judged for each
* one middleware that gates requests on the whole requirement, and a step-up refusal for callers without a request
* delivered codes stored as keyed hashes, with caps on how often they are sent
* seams with fail-closed defaults for an authentication layer: the proof store, session transitions, factor change gates, the passkey gateway and pending completion
* per-application configuration validated at boot, and `mfa:check`
* secrets kept out of output, logs and traces, and state kept safe in long-running processes
* testing helpers, a contract test kit for each seam and translatable messages
