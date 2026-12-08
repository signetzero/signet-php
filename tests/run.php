<?php
// Every case in the kit's test vectors (testdata/test-vectors.json), as the spec requires
// of any client, then the client against a scripted server. Run: php tests/run.php

declare(strict_types=1);

require_once __DIR__ . '/../src/License.php';

use Signet\License\FileStorage;
use Signet\License\Instance;
use Signet\License\LicenseClient;
use Signet\License\LicenseError;
use Signet\License\MemoryStorage;
use Signet\License\Storage;
use Signet\License\Token;

$V = json_decode((string) file_get_contents(__DIR__ . '/../testdata/test-vectors.json'), true);
$failed = 0;

function check(string $name, bool $ok): void
{
    global $failed;
    echo ($ok ? '  ok    ' : '  FAIL  ') . $name . "\n";
    $failed += $ok ? 0 : 1;
}

/** True when $f throws and, if given, $test accepts the exception. */
function throws(callable $f, ?callable $test = null): bool
{
    try {
        $f();
    } catch (\Throwable $e) {
        return $test === null || $test($e);
    }
    return false;
}

function token(string $name): string
{
    global $V;
    foreach ($V['tokens'] as $c) {
        if ($c['name'] === $name) {
            return $c['token'];
        }
    }
    throw new \LogicException("No vector $name");
}

echo "token vectors\n";
$expect = [$V['public_key']['hex'], $V['expect']['product'], $V['expect']['instance']];
// Which step must reject each invalid case.
$reason = ['expired' => 'expired', 'wrong-product' => 'product', 'wrong-instance' => 'instance',
    'tampered-claims' => 'signature', 'tampered-signature' => 'signature', 'wrong-key' => 'signature',
    'alg-none' => 'algorithm', 'alg-hs256' => 'algorithm', 'malformed' => 'malformed'];
foreach ($V['tokens'] as $c) {
    $r = Token::verify($c['token'], ...$expect);
    check("{$c['name']}: " . ($c['valid'] ? 'valid' : "rejected at {$reason[$c['name']]}"),
        $r['valid'] === $c['valid'] && ($c['valid'] || $r['reason'] === $reason[$c['name']]));
}
$r = Token::verify(token('in-grace'), ...$expect);
check('in-grace is valid and flagged', $r['valid'] && $r['in_grace']);
check('valid is not in grace', !Token::verify(token('valid'), ...$expect)['in_grace']);

echo "re-check vectors\n";
foreach ($V['validate_responses'] as $c) {
    $d = LicenseClient::decideValidate($c['status_code'], $c['body'], fn ($t) => Token::verify($t, ...$expect));
    check("{$c['name']} -> {$c['action']}", $d['action'] === $c['action']);
}

/** A scripted server: path => [status, body]; a null body is a network error. */
function client(array $routes, ?Storage $storage = null): array
{
    global $V;
    $storage ??= new MemoryStorage();
    $calls = new \ArrayObject();
    $http = function (string $method, string $url, ?string $json, int $timeout, array $headers) use ($routes, $calls): array {
        $path = (string) preg_replace('#^https://api\.example\.com/t/acme#', '', $url);
        $calls[] = ['method' => $method, 'url' => $url, 'headers' => $headers, 'body' => $json === null ? null : json_decode($json, true)];
        [$status, $body] = $routes[explode('?', $path)[0]] ?? [404, ['detail' => 'Not Found']];
        if ($body === null) {
            return [null, ''];
        }
        return [$status, is_string($body) ? $body : (string) json_encode($body)];
    };
    $c = new LicenseClient(
        serverUrl: 'https://api.example.com/t/acme/',
        product: $V['expect']['product'],
        publicKey: $V['public_key']['hex'],
        instance: new Instance('machine', $V['expect']['instance']),
        storage: $storage,
        http: $http,
    );
    return [$c, $storage, $calls];
}

function stored(string $tokenName = 'valid', array $extra = []): MemoryStorage
{
    return new MemoryStorage($extra + ['key' => 'K', 'token' => token($tokenName), 'checked_at' => 0]);
}

echo "client\n";
[$c, $s, $calls] = client(['/v1/activate' => [200, ['status' => 'ok', 'token' => token('valid')]]]);
$claims = $c->activate(' TEST-VALID ');
check('activate returns the claims', $claims['product'] === 'test-app');
check('paths are appended to the account URL', $calls[0]['url'] === 'https://api.example.com/t/acme/v1/activate');
check('activate sends the instance', $calls[0]['body']['instance'] === ['type' => 'machine', 'id' => 'machine-1']);
check('activate stores the trimmed key', $s->get()['key'] === 'TEST-VALID');
check('status is active offline', $c->status()['state'] === 'active');
check('entitlements gate features', $c->hasEntitlement('pro') && !$c->hasEntitlement('agency'));

[$c, $s] = client(['/v1/activate' => [409, ['detail' => 'Activation limit reached (3 of 3 seats in use)']]]);
check('a refusal carries the server sentence', throws(fn () => $c->activate('TEST-SEATS-FULL'),
    fn ($e) => $e instanceof LicenseError && $e->status === 409 && str_contains($e->detail, '3 of 3')));
check('a refusal stores nothing', $s->get() === null);

[$c, $s] = client(['/v1/activate' => [200, ['status' => 'ok', 'token' => token('tampered-signature')]]]);
check('an unverifiable activation answer throws', throws(fn () => $c->activate('TEST-VALID'), fn ($e) => $e instanceof LicenseError));
check('an unverifiable activation answer stores nothing', $s->get() === null);

[$c] = client(['/v1/activate' => [200, null]]);
check('a network error says so', throws(fn () => $c->activate('K'), fn ($e) => $e instanceof LicenseError && $e->status === null));

$state = fn (string $name) => client([], stored($name))[0]->status();
check('status: in grace', $state('in-grace')['state'] === 'grace');
check('status: expired', $state('expired')['state'] === 'expired');
check('status: wrong instance is none', $state('wrong-instance') === ['state' => 'none', 'claims' => null, 'reason' => 'instance']);
check('status: nothing stored is none', client([])[0]->status()['state'] === 'none');

[$c, $s] = client(['/v1/validate' => [200, ['status' => 'ok', 'token' => token('lifetime')]]], stored());
check('revalidate replaces with a verified token', $c->revalidate() === 'replace' && $s->get()['token'] === token('lifetime'));
foreach (['an outage' => [503, ['detail' => 'down']], 'a captive portal' => [200, '<html>hotel wifi</html>'], 'a network error' => [200, null]] as $what => $answer) {
    [$c, $s] = client(['/v1/validate' => $answer], stored());
    check("revalidate keeps the license through $what",
        $c->revalidate() === 'keep' && $s->get()['token'] === token('valid') && $s->get()['tried_at'] > 0);
}
[$c, $s] = client(['/v1/validate' => [200, ['status' => 'revoked']]], stored());
check('revalidate drops on revoked', $c->revalidate() === 'drop' && $s->get() === null);

$t = time();
[$c] = client([], stored('valid', ['checked_at' => $t - 3600]));
check('revalidateIfDue waits for the interval', $c->revalidateIfDue(5) === 'not-due');
[$c] = client([], stored('valid', ['checked_at' => $t - 6 * 86400, 'tried_at' => $t - 60]));
check('revalidateIfDue waits 6 hours after a failure', $c->revalidateIfDue(5) === 'not-due');
[$c] = client(['/v1/validate' => [503, []]], stored('valid', ['checked_at' => $t - 6 * 86400]));
check('revalidateIfDue runs when due', $c->revalidateIfDue(5) === 'keep');

[$c, $s] = client(['/v1/deactivate' => [404, ['detail' => 'Instance not activated']]], stored());
$c->deactivate();
check('deactivate clears on 404', $s->get() === null);
[$c, $s] = client(['/v1/deactivate' => [200, null]], stored());
check('deactivate keeps the license on a network error', throws(fn () => $c->deactivate()) && $s->get() !== null);

$answer = ['latest' => '1.10.0', 'changelog' => null, 'download_url' => '/v1/download/3?lic=1&exp=9&sig=x'];
[$c, , $calls] = client(['/v1/update' => [200, $answer]], stored());
$u = $c->checkForUpdate('1.9.2');
check('update: download URL on the account path', $u['download_url'] === 'https://api.example.com/t/acme/v1/download/3?lic=1&exp=9&sig=x');
check('update: the key goes in a header, not the URL', !str_contains($calls[0]['url'], 'license_key') && $calls[0]['headers'] === ['X-License-Key' => 'K']);
check('update: not offered when up to date', $c->checkForUpdate('1.10.0') === null);
[$c] = client(['/v1/update' => [404, ['detail' => 'No releases']]], stored());
check('update: nothing published is null', $c->checkForUpdate('1.0.0') === null);
[$c] = client(['/v1/update' => [403, ['detail' => 'License expired']]], stored());
check('update: a refused license throws', throws(fn () => $c->checkForUpdate('1.0.0'), fn ($e) => $e->detail === 'License expired'));
[$c, , $calls] = client(['/v1/update' => [200, $answer + ['signature' => 'sig-win']]], stored());
check('update: a platform build brings its signature', $c->checkForUpdate('1.0.0', 'stable', 'windows-x86_64')['signature'] === 'sig-win'
    && str_contains($calls[0]['url'], 'target=windows-x86_64'));

echo "setup\n";
$make = fn (string $url, string $key = '') => new LicenseClient($url, 'p', $key ?: $V['public_key']['hex'],
    new Instance('machine', 'm'), new MemoryStorage(), fn () => [200, '']);
check('plain http is refused for other hosts', throws(fn () => $make('http://api.example.com/t/acme')));
check('plain http is allowed for localhost', !throws(fn () => $make('http://127.0.0.1:5180/t/demo/sandbox')));
check('a malformed public key fails at setup', throws(fn () => $make('https://api.example.com', 'abc123')));
check('domains are normalized like the server does', Instance::domain('  HTTPS://www.Shop.Example.com:8443/store?x=1 ')->id === 'shop.example.com');
check('a bare host stays as is', Instance::domain('shop.example.com', 'Main store')->toArray()
    === ['type' => 'domain', 'id' => 'shop.example.com', 'label' => 'Main store']);

$dir = sys_get_temp_dir() . '/signet-php-sdk-' . bin2hex(random_bytes(4));
$m1 = Instance::machine("$dir/install-id");
check('machine: a SHA-256 of a stored random ID', (bool) preg_match('/^[0-9a-f]{64}$/', $m1->id));
check('machine: the same ID on the next run', Instance::machine("$dir/install-id")->id === $m1->id);
$fs = new FileStorage("$dir/data/license.json");
$fs->set(['key' => 'K', 'token' => 'T', 'checked_at' => 1]);
check('file storage round trip', $fs->get() === ['key' => 'K', 'token' => 'T', 'checked_at' => 1]);
check('file storage leaves no temp files', glob("$dir/data/*.tmp") === []);
$fs->clear();
check('file storage clear', $fs->get() === null);
array_map('unlink', glob("$dir/*.*") ?: []);
@unlink("$dir/install-id");
@rmdir("$dir/data");
@rmdir($dir);

echo $failed ? "\n$failed failed\n" : "\nall passed\n";
exit($failed ? 1 : 0);
