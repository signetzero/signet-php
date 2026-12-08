<?php
// The SDK against a running server (scripts/sdk_e2e_server.py), through its default curl
// transport: the sandbox test keys, then a live license through update, download and
// revocation. Skipped unless SIGNET_E2E names that server's data folder.
// Run: SIGNET_E2E=<folder> php tests/e2e.php

declare(strict_types=1);

require_once __DIR__ . '/../src/License.php';

use Signet\License\FileStorage;
use Signet\License\Instance;
use Signet\License\LicenseClient;
use Signet\License\LicenseError;
use Signet\License\MemoryStorage;
use Signet\License\Storage;

$dir = getenv('SIGNET_E2E');
if (!$dir) {
    echo "skipped: set SIGNET_E2E to the data folder of scripts/sdk_e2e_server.py\n";
    exit(0);
}
const BASE = 'http://127.0.0.1:5191/t/demo';
$passed = 0;

function check(string $name, bool $ok): void
{
    global $passed;
    echo ($ok ? '  ok    ' : '  FAIL  ') . $name . "\n";
    if (!$ok) {
        exit(1);
    }
    $passed++;
}

function refused(callable $f, int $status, string $words = ''): bool
{
    try {
        $f();
    } catch (LicenseError $e) {
        return $e->status === $status && str_contains($e->detail, $words);
    }
    return false;
}

function fetch(string $url, string $method = 'GET', ?string $bearer = null): array
{
    $c = curl_init($url);
    curl_setopt_array($c, [CURLOPT_RETURNTRANSFER => true, CURLOPT_CUSTOMREQUEST => $method, CURLOPT_TIMEOUT => 10,
        CURLOPT_HTTPHEADER => $bearer ? ["Authorization: Bearer $bearer"] : []]);
    $body = (string) curl_exec($c);
    return [curl_getinfo($c, CURLINFO_RESPONSE_CODE), $body];
}

function client(string $url, string $key, Instance $instance, Storage $storage): LicenseClient
{
    return new LicenseClient($url, 'cli-tool', $key, $instance, $storage);
}

$ids = json_decode((string) file_get_contents("$dir/ids.json"), true);
$keys = json_decode(fetch(BASE . '/kit/keys.json')[1], true);
[$sandboxKey, $liveKey] = [$keys['sandbox']['hex'], $keys['live']['hex']];
$machine = Instance::machine("$dir/php-client/install-id", 'Test laptop');
$sandbox = BASE . '/sandbox';
$mem = fn (string $key) => new MemoryStorage(['key' => $key, 'token' => 'x', 'checked_at' => 0]);

echo "sandbox\n";
$sbStore = new MemoryStorage();
$sb = client($sandbox, $sandboxKey, $machine, $sbStore);
$claims = $sb->activate('TEST-VALID');
$ents = $claims['entitlements'];
sort($ents);
check("TEST-VALID activates; the real product's entitlements",
    $claims['plan'] === 'pro' && $ents === ['export', 'pro'] && $claims['instance'] === $machine->id);
check('status active offline', $sb->status()['state'] === 'active' && $sb->hasEntitlement('export'));
check('revalidate replaces', $sb->revalidate() === 'replace');
$sandboxToken = $sbStore->get()['token'];
$sb->deactivate();
check('deactivate clears', $sb->status()['state'] === 'none');
check('TEST-LIFETIME has no exp', !array_key_exists('exp', $sb->activate('TEST-LIFETIME')));
check("TEST-SEATS-FULL is refused with the server's sentence", refused(fn () => $sb->activate('TEST-SEATS-FULL'), 409, '3 of 3'));
check('TEST-EXPIRED is refused', refused(fn () => $sb->activate('TEST-EXPIRED'), 403, 'expired'));
check('TEST-SERVER-DOWN reads as trouble', refused(fn () => $sb->activate('TEST-SERVER-DOWN'), 503, 'having trouble'));
check('an unknown key is refused', refused(fn () => $sb->activate('NOPE'), 404, 'Unknown license key'));
$revoked = client($sandbox, $sandboxKey, $machine, $mem('TEST-REVOKED'));
check('a revoked key is dropped on re-check', $revoked->revalidate() === 'drop' && $revoked->status()['state'] === 'none');
$downStore = $mem('TEST-SERVER-DOWN');
$down = client($sandbox, $sandboxKey, $machine, $downStore);
check('an outage keeps the license', $down->revalidate() === 'keep' && $downStore->get()['key'] === 'TEST-SERVER-DOWN');
check('the sandbox key is not the live key', $sandboxKey !== $liveKey);

echo "live\n";
$file = "$dir/php-client/license.json";
$live = client(BASE, $liveKey, $machine, new FileStorage($file));
check('activates with the live key', $live->activate('DEMO-SDK-0001')['plan'] === 'pro' && $live->status()['state'] === 'active');
$swapped = client(BASE, $liveKey, $machine, new MemoryStorage(['key' => 'K', 'token' => $sandboxToken]));
check('a sandbox token never unlocks live', $swapped->status()['reason'] === 'signature');
check('the license file holds the key', json_decode((string) file_get_contents($file), true)['key'] === 'DEMO-SDK-0001');
check('revalidate replaces', $live->revalidate() === 'replace');
check('revalidateIfDue waits', $live->revalidateIfDue() === 'not-due');

$u = $live->checkForUpdate('1.0.0');
check('an update is offered', $u['latest'] === '1.2.0' && str_starts_with($u['download_url'], BASE . '/v1/download/'));
check('the download works', fetch($u['download_url'])[1] === 'zip bytes 1.2.0');
$w = $live->checkForUpdate('1.0.0', 'stable', 'windows-x86_64');
check('a platform build brings its signature', $w['signature'] === 'sig-abc');
check('and downloads', fetch($w['download_url'])[1] === 'msi bytes 1.2.0');
check('up to date: nothing offered', $live->checkForUpdate('1.2.0') === null);

$other = client(BASE, $liveKey, new Instance('machine', str_repeat('a', 64)), new MemoryStorage());
$third = client(BASE, $liveKey, new Instance('machine', str_repeat('b', 64)), new MemoryStorage());
$other->activate('DEMO-SDK-0001');
check("the plan's 2 seats are enforced", refused(fn () => $third->activate('DEMO-SDK-0001'), 409));
$other->deactivate();
check('freeing a seat lets another machine in', $third->activate('DEMO-SDK-0001')['plan'] === 'pro');

check('revoked in the console',
    fetch("http://127.0.0.1:5191/admin/api/licenses/{$ids['license_id']}/revoke", 'POST', $ids['console_token'])[0] === 200);
check('re-check drops the revoked license', $live->revalidate() === 'drop' && $live->status()['state'] === 'none');
check('and the file is gone', !file_exists($file));
check('activating it again is refused', refused(fn () => $live->activate('DEMO-SDK-0001'), 403, 'revoked'));
echo "\nall $passed passed on PHP " . PHP_VERSION . "\n";
