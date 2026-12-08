# Signet PHP SDK

[Signet](https://signetzero.com/) licensing for PHP apps: Laravel, Symfony, scripts sold on CodeCanyon, plain PHP.
Activate a key, check it offline on every request, re-check it in the background,
free the seat, and find updates. One file, no Composer dependencies: tokens are
verified with PHP's built-in sodium extension.

Setup, from the console to the first check, is in the [PHP SDK guide](https://signetzero.com/docs/sdks/php-sdk/) on
[signetzero.com](https://signetzero.com/).

It implements the [client spec](https://signetzero.com/docs/sdks/client-spec/) (`<server>/kit/spec.md`) exactly, and its tests run
every case in the kit's test vectors. Needs PHP 8.1+, `ext-curl` and `ext-sodium`
(on a host without sodium, `composer require paragonie/sodium_compat`).

## Install

Install it with Composer from [Packagist](https://packagist.org/packages/signetzero/license):

```
composer require signetzero/license
```

You can also copy `src/License.php` into your app and `require_once` it.

## Quick start (a script or app served on a domain)

```php
use Signet\License\{FileStorage, Instance, LicenseClient, LicenseError};

const LICENSE_PUBLIC_KEY = '<64 hex characters>'; // in your code, never in a setting

$license = new LicenseClient(
    serverUrl: 'https://api.example.com/t/your-account', // from the console (Settings)
    product: 'my-app',                                  // the product's ID
    publicKey: LICENSE_PUBLIC_KEY,
    instance: Instance::domain($configuredAppUrl),       // e.g. https://shop.example.com
    storage: new FileStorage(__DIR__ . '/../storage/license.json'), // outside the web root
);

// Activation page
try {
    $license->activate($_POST['key']);
} catch (LicenseError $e) {
    echo htmlspecialchars($e->detail); // a sentence written for the user
}

// On every request: offline, instant
$s = $license->status(); // ['state' => active|grace|expired|none, 'claims' => ..., 'reason' => ...]
if ($license->hasEntitlement('pro')) { /* premium features */ }
if ($s['state'] === 'grace') { /* show a renewal notice */ }

// Once per request is fine: it only calls the server when a re-check is due
$license->revalidateIfDue();
```

`Instance::domain()` takes the URL your app is configured with and reduces it to the
bare host, the same way the server does. Never pass the request's `Host` header: the
visitor controls it. For a CLI tool or an app installed on a machine, use
`Instance::machine($dataDir . '/install-id')`: a random ID kept in that file, sent as
its SHA-256.

## Laravel

```php
// AppServiceProvider::register()
$this->app->singleton(LicenseClient::class, fn () => new LicenseClient(
    serverUrl: 'https://api.example.com/t/your-account',
    product: 'my-app',
    publicKey: LICENSE_PUBLIC_KEY,
    instance: Instance::domain(config('app.url')),
    storage: new FileStorage(storage_path('app/license.json')),
));

// routes/console.php: re-check in the background instead of during a request
Schedule::call(fn () => app(LicenseClient::class)->revalidateIfDue())->daily();

// A middleware or controller
abort_unless(app(LicenseClient::class)->hasEntitlement('pro'), 402);
```

## What it handles for you

- **Verification in the spec's order:** three parts, EdDSA only (no `none`, no
  HMAC), the signature over the bytes as received, `exp`, then product and
  instance. `status()['reason']` says which step failed.
- **Re-check rules:** a verified token replaces the stored one; only `revoked`,
  `refunded`, `Instance not activated` and `Unknown license key` remove a license.
  Outages, proxies, captive portals and bad signatures keep it, and a failed
  attempt is retried after 6 hours. An attempt is recorded before the call, so a
  burst of requests during a slow re-check doesn't repeat it.
- **HTTPS only**, with plain HTTP allowed for `localhost` while developing.
- **Paths are appended to your account URL**, never resolved against the host,
  so `/t/<account>` is kept. The same goes for update download links.
- **The license key stays out of stack traces** (`#[\SensitiveParameter]` on PHP 8.2+).

## Updates

Publishing a release in the console is covered in [Ship an update](https://signetzero.com/docs/releases/ship-an-update/).

```php
$update = $license->checkForUpdate(APP_VERSION); // null when up to date
if ($update) {
    // $update['download_url'] is valid for 15 minutes: download right away
}
```

Versions are compared with PHP's `version_compare()`. A platform build is asked for
with the third argument, for example `checkForUpdate(APP_VERSION, 'stable', 'linux-x86_64')`;
its `signature` is yours to verify before installing.

## Where to keep the license

`FileStorage` writes JSON (mode 600) and replaces the file in one step, so a request
never reads half a write. Keep it outside the web root: it holds the license key.
To keep it elsewhere (a database row, a cache), implement the three methods of the
`Storage` interface: `get()`, `set(array)` and `clear()`.

## A note on PHP

PHP ships as source, so a buyer who edits your code can remove any check. What this
stops is the common case: a key shared between sites, a refunded copy that keeps
working, a copy installed past its seats. Keep the public key in your code (not in
`.env` or a setting the buyer can change), so nobody can swap in their own and sign
their own tokens.

## Developing against the sandbox

Test without real customers first: the [sandbox guide](https://signetzero.com/docs/getting-started/sandbox-testing/) explains the setup.

Point `serverUrl` at `<your server URL>/sandbox` and use the sandbox public key from
`<server>/kit/keys.json`. The test keys `TEST-VALID`, `TEST-LIFETIME`, `TEST-EXPIRED`,
`TEST-REVOKED`, `TEST-SEATS-FULL` and `TEST-SERVER-DOWN` behave as the spec lists. The
sandbox key must never ship in your app: switch to the live key and server URL for
release builds.

## Development

```
php tests/run.php     # the kit's test vectors, then the client against a scripted server
```

Tested on PHP 8.1 and 8.3.

## Other languages

Signet has SDKs for ten languages, all built on the same client spec: see
[Signet SDKs](https://signetzero.com/docs/sdks/).
