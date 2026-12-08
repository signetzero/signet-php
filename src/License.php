<?php
/**
 * Licensing for PHP apps: Laravel, Symfony, CodeCanyon scripts, plain PHP.
 *
 * Activate a key, check it offline on every request, re-check it in the
 * background, free the seat, and find updates. Implements the client spec
 * (<server>/kit/spec.md) exactly; tests/run.php runs every kit test vector.
 *
 * One file on purpose: require it directly, or install it with Composer.
 * Needs PHP 8.1+, ext-curl, and ext-sodium (or paragonie/sodium_compat).
 *
 * Copyright (c) 2026 Signet. MIT License: https://opensource.org/license/mit
 */

declare(strict_types=1);

namespace Signet\License;

/** A refusal from the server. `detail` is a sentence written for the user: show it as is. */
final class LicenseError extends \RuntimeException
{
    /** @param ?int $status HTTP status, or null when the server couldn't be reached */
    public function __construct(public readonly ?int $status, public readonly string $detail)
    {
        parent::__construct($detail);
    }
}

/** What is being licensed: a site (`domain`) or an installed copy (`machine`). */
final class Instance
{
    public readonly string $id;

    public function __construct(public readonly string $type, string $id, public readonly ?string $label = null)
    {
        if ($type !== 'domain' && $type !== 'machine') {
            throw new \InvalidArgumentException("Instance type is 'domain' or 'machine'");
        }
        $this->id = $type === 'domain' ? self::host($id) : trim($id);
        if ($this->id === '') {
            throw new \InvalidArgumentException('Instance ID is empty');
        }
    }

    /**
     * A site, from its URL or host: https://www.Shop.example.com/x becomes shop.example.com.
     * Pass the URL your app is configured with (Laravel: config('app.url')), never the
     * request's Host header, which the visitor controls.
     */
    public static function domain(string $urlOrHost, ?string $label = null): self
    {
        return new self('domain', $urlOrHost, $label);
    }

    /**
     * An installed copy: a random ID created on first run and kept in $idFile, sent as its
     * SHA-256. No hostnames, MAC addresses or serials. Losing the file makes a new machine.
     */
    public static function machine(string $idFile, ?string $label = null): self
    {
        $seed = is_file($idFile) ? trim((string) file_get_contents($idFile)) : '';
        if ($seed === '') {
            $seed = bin2hex(random_bytes(16));
            FileStorage::write($idFile, $seed);
        }
        return new self('machine', hash('sha256', $seed), $label);
    }

    /** The server's own normalization, so the token's instance always equals ours. */
    private static function host(string $d): string
    {
        $d = function_exists('mb_strtolower') ? mb_strtolower(trim($d)) : strtolower(trim($d));
        foreach (['https://', 'http://', 'www.'] as $prefix) {
            if (str_starts_with($d, $prefix)) {
                $d = substr($d, strlen($prefix));
            }
        }
        return explode(':', explode('/', $d)[0])[0];
    }

    /** @return array{type: string, id: string, label?: string} */
    public function toArray(): array
    {
        return ['type' => $this->type, 'id' => $this->id] + ($this->label !== null ? ['label' => $this->label] : []);
    }
}

/** License tokens: compact JWS signed with Ed25519, checked in the order the spec gives. */
final class Token
{
    /**
     * @return array{valid: true, claims: array, in_grace: bool}|array{valid: false, reason: string}
     *   `reason` names the step that failed: malformed, algorithm, signature, expired,
     *   product or instance. `in_grace`: past expires_at but before exp, so show a renewal notice.
     */
    public static function verify(string $token, string $publicKeyHex, string $product, string $instance, ?int $now = null): array
    {
        $key = self::key($publicKeyHex);
        $fail = static fn (string $reason): array => ['valid' => false, 'reason' => $reason];

        // 1. Three parts, or reject.
        $parts = explode('.', $token);
        if (count($parts) !== 3) {
            return $fail('malformed');
        }
        [$head, $body, $sig] = $parts;

        // 2. Only EdDSA: never "none" or HMAC (the algorithm-confusion attack).
        $header = self::json($head);
        if (!is_array($header)) {
            return $fail('malformed');
        }
        if (($header['alg'] ?? null) !== 'EdDSA') {
            return $fail('algorithm');
        }

        // 3. The signature over the bytes as received, never re-encoded JSON.
        $s = self::b64url($sig);
        $ok = false;
        if ($s !== null && strlen($s) === 64) {
            try {
                $ok = sodium_crypto_sign_verify_detached($s, $head . '.' . $body, $key);
            } catch (\SodiumException) {
                $ok = false;
            }
        }
        if (!$ok) {
            return $fail('signature');
        }

        $claims = self::json($body);
        if (!is_array($claims)) {
            return $fail('malformed');
        }

        // 4. exp absent = lifetime; exp passed = the license is over.
        $now ??= time();
        $exp = $claims['exp'] ?? null;
        if ((is_int($exp) || is_float($exp)) && $now >= $exp) {
            return $fail('expired');
        }

        // 5. Signed for this product and this site or machine.
        if (($claims['product'] ?? null) !== $product) {
            return $fail('product');
        }
        if (($claims['instance'] ?? null) !== $instance) {
            return $fail('instance');
        }

        $expiresAt = $claims['expires_at'] ?? null;
        return ['valid' => true, 'claims' => $claims, 'in_grace' => $expiresAt !== null && $now > $expiresAt];
    }

    /** The 32-byte Ed25519 key from its 64 hex characters. A wrong key is a setup error, so it throws. */
    public static function key(string $hex): string
    {
        if (!preg_match('/^[0-9a-fA-F]{64}$/', $hex)) {
            throw new \InvalidArgumentException('The public key is 64 hex characters (raw Ed25519)');
        }
        return (string) hex2bin($hex);
    }

    private static function json(string $part): mixed
    {
        $raw = self::b64url($part);
        return $raw === null ? null : json_decode($raw, true);
    }

    private static function b64url(string $s): ?string
    {
        if (!preg_match('/^[A-Za-z0-9_-]*$/', $s)) {
            return null;
        }
        $raw = base64_decode(str_pad(strtr($s, '-_', '+/'), (int) ceil(strlen($s) / 4) * 4, '='), true);
        return $raw === false ? null : $raw;
    }
}

/**
 * Where the client keeps the license between requests: ['key', 'token', 'checked_at',
 * 'tried_at']. It holds the license key, so treat it like a password and never log it.
 */
interface Storage
{
    public function get(): ?array;

    public function set(array $value): void;

    public function clear(): void;
}

/** A JSON file, mode 600, replaced in one step so a request never reads half a write. Keep it outside the web root. */
final class FileStorage implements Storage
{
    public function __construct(private string $file)
    {
    }

    public function get(): ?array
    {
        $text = @file_get_contents($this->file);
        $value = $text === false ? null : json_decode($text, true);
        return is_array($value) ? $value : null;
    }

    public function set(array $value): void
    {
        self::write($this->file, (string) json_encode($value, JSON_UNESCAPED_SLASHES));
    }

    public function clear(): void
    {
        @unlink($this->file);
    }

    /** @internal Write to a temp file beside the target, then rename over it. */
    public static function write(string $file, string $data): void
    {
        $dir = dirname($file);
        if (!is_dir($dir) && !@mkdir($dir, 0700, true) && !is_dir($dir)) {
            throw new \RuntimeException("Can't create the folder for $file");
        }
        $tmp = $file . '.' . bin2hex(random_bytes(4)) . '.tmp';
        if (file_put_contents($tmp, $data) === false) {
            throw new \RuntimeException("Can't write $file");
        }
        @chmod($tmp, 0600);
        if (!rename($tmp, $file)) {
            @unlink($tmp);
            throw new \RuntimeException("Can't write $file");
        }
    }
}

/** Keeps the license in memory only: for tests and one-off scripts. */
final class MemoryStorage implements Storage
{
    public function __construct(private ?array $value = null)
    {
    }

    public function get(): ?array
    {
        return $this->value;
    }

    public function set(array $value): void
    {
        $this->value = $value;
    }

    public function clear(): void
    {
        $this->value = null;
    }
}

final class LicenseClient
{
    private const DAY = 86400;
    private const RETRY = 6 * 3600; // after a failed re-check

    private string $base;
    private \Closure $http;

    /**
     * @param string $serverUrl Your account's server URL from the console, e.g.
     *   https://api.example.com/t/acme (append /sandbox while developing).
     * @param string $publicKey The live public key, 64 hex characters, written into your code.
     *   Never fetch it at runtime, and never read it from a file or setting the buyer can edit.
     * @param ?callable $http Optional transport: fn(string $method, string $url, ?string $json,
     *   int $timeout, array $headers): array{0: ?int, 1: string}, the status (null on a network
     *   error) and the body. $headers maps names to values to send as well, possibly empty.
     *   Defaults to curl.
     */
    public function __construct(
        string $serverUrl,
        private string $product,
        private string $publicKey,
        private Instance $instance,
        private Storage $storage,
        ?callable $http = null,
        private int $timeout = 10,
    ) {
        $u = parse_url($serverUrl) ?: [];
        $scheme = strtolower($u['scheme'] ?? '');
        $local = in_array(strtolower($u['host'] ?? ''), ['localhost', '127.0.0.1', '[::1]'], true);
        if ($scheme !== 'https' && !($scheme === 'http' && $local)) {
            throw new \InvalidArgumentException('serverUrl must use https (http is allowed for localhost only)');
        }
        if (!function_exists('sodium_crypto_sign_verify_detached')) {
            throw new \LogicException('Checking licenses needs ext-sodium, or paragonie/sodium_compat from Composer');
        }
        if ($http === null && !function_exists('curl_init')) {
            throw new \LogicException('The curl extension is needed, or pass your own $http transport');
        }
        Token::key($publicKey);
        // Append to the URL as given: resolving against the host would lose /t/<account>.
        $this->base = rtrim($serverUrl, '/');
        $this->http = $http !== null ? \Closure::fromCallable($http) : self::curl(...);
    }

    /**
     * The re-check table from the spec, as a pure function so the test vectors can drive it.
     * $status null = network error. An answer that can't be verified is no answer: only three
     * definitive verdicts ever remove a license.
     *
     * @param callable(string): array $verify
     * @return array{action: 'replace'|'keep'|'drop', claims?: array}
     */
    public static function decideValidate(?int $status, mixed $body, callable $verify): array
    {
        if ($status === 200 && is_array($body)) {
            $s = $body['status'] ?? null;
            if ($s === 'revoked' || $s === 'refunded') {
                return ['action' => 'drop'];
            }
            if ($s === 'ok' && is_string($body['token'] ?? null)) {
                $v = $verify($body['token']);
                if ($v['valid']) {
                    return ['action' => 'replace', 'claims' => $v['claims']];
                }
            }
            return ['action' => 'keep'];
        }
        if ($status === 404 && is_array($body)
            && in_array($body['detail'] ?? null, ['Instance not activated', 'Unknown license key for this product'], true)) {
            return ['action' => 'drop'];
        }
        return ['action' => 'keep'];
    }

    /**
     * Activate this site or machine and store the license. Throws LicenseError with a
     * sentence to show the user; nothing is stored then.
     *
     * @return array the verified claims (plan, entitlements, expires_at...)
     */
    public function activate(#[\SensitiveParameter] string $key, #[\SensitiveParameter] ?string $email = null): array
    {
        $key = trim($key);
        [$status, $body] = $this->call('POST', '/v1/activate', $this->body($key, $email));
        if ($status !== 200) {
            throw self::refusal($status, $body);
        }
        $token = is_array($body) ? ($body['token'] ?? null) : null;
        $v = is_string($token) ? $this->verify($token) : ['valid' => false];
        if (!$v['valid']) {
            throw new LicenseError(200, "The server's answer couldn't be verified. Nothing was stored.");
        }
        $t = time();
        $this->storage->set(['key' => $key, 'token' => $token, 'checked_at' => $t, 'tried_at' => $t]);
        return $v['claims'];
    }

    /**
     * The stored license, checked offline. Call it on every request; it never touches the network.
     *
     * @return array{state: 'active'|'grace'|'expired'|'none', claims: ?array, reason: ?string}
     */
    public function status(): array
    {
        $s = $this->storage->get();
        if (!is_string($s['token'] ?? null)) {
            return ['state' => 'none', 'claims' => null, 'reason' => null];
        }
        $v = $this->verify($s['token']);
        if ($v['valid']) {
            return ['state' => $v['in_grace'] ? 'grace' : 'active', 'claims' => $v['claims'], 'reason' => null];
        }
        return ['state' => $v['reason'] === 'expired' ? 'expired' : 'none', 'claims' => null, 'reason' => $v['reason']];
    }

    /** Gate features on entitlements from a verified token, never on a flag the user can edit. */
    public function hasEntitlement(string $name): bool
    {
        $e = $this->status()['claims']['entitlements'] ?? null;
        return is_array($e) && in_array($name, $e, true);
    }

    /**
     * The background re-check. Replaces the token, keeps it, or drops the license exactly as
     * the spec's table says. Never throws on server trouble.
     *
     * @return 'replace'|'keep'|'drop'|'none'
     */
    public function revalidate(): string
    {
        $s = $this->storage->get();
        if (!is_string($s['key'] ?? null)) {
            return 'none';
        }
        $t = time();
        // Claim the attempt first, so requests arriving during a slow check don't all re-check.
        $this->storage->set(['tried_at' => $t] + $s);
        [$status, $body] = $this->call('POST', '/v1/validate', $this->body($s['key']));
        $action = self::decideValidate($status, $body, fn (string $token): array => $this->verify($token))['action'];
        if ($action === 'replace') {
            $this->storage->set(['token' => $body['token'], 'checked_at' => $t, 'tried_at' => $t] + $s);
        } elseif ($action === 'drop') {
            $this->storage->clear();
        }
        return $action;
    }

    /**
     * Call on requests or from a scheduled job: re-checks once $everyDays have passed since the
     * last success, and retries a failed attempt after 6 hours. Cheap when nothing is due.
     *
     * @return 'replace'|'keep'|'drop'|'none'|'not-due'
     */
    public function revalidateIfDue(int $everyDays = 5): string
    {
        $s = $this->storage->get();
        if (!is_string($s['key'] ?? null)) {
            return 'none';
        }
        $t = time();
        if ($t - (int) ($s['checked_at'] ?? 0) < $everyDays * self::DAY || $t - (int) ($s['tried_at'] ?? 0) < self::RETRY) {
            return 'not-due';
        }
        return $this->revalidate();
    }

    /**
     * Free this seat. The local license is removed when the server confirms (or says it wasn't
     * active); a network failure throws LicenseError and keeps it, so the user can retry.
     */
    public function deactivate(): void
    {
        $s = $this->storage->get();
        if (!is_string($s['key'] ?? null)) {
            return;
        }
        [$status, $body] = $this->call('POST', '/v1/deactivate', $this->body($s['key']));
        if ($status !== 200 && $status !== 404) {
            throw self::refusal($status, $body);
        }
        $this->storage->clear();
    }

    /**
     * The newest release when it is newer than $currentVersion, else null. Its download_url is
     * absolute and valid for 15 minutes, so download right away. Pass $target (for example
     * 'linux-x86_64') to get that platform's build and its `signature`. Throws LicenseError when
     * the license can't get updates (expired, revoked, refunded).
     */
    public function checkForUpdate(string $currentVersion, string $channel = 'stable', ?string $target = null): ?array
    {
        $s = $this->storage->get();
        if (!is_string($s['key'] ?? null)) {
            return null;
        }
        $query = http_build_query(['product' => $this->product,
            'version' => $currentVersion, 'channel' => $channel] + ($target !== null ? ['target' => $target] : []));
        [$status, $body] = $this->call('GET', '/v1/update?' . $query, null, ['X-License-Key' => $s['key']]);
        if ($status === 404) {
            return null; // nothing published yet, or no build for this platform
        }
        if ($status !== 200) {
            throw self::refusal($status, $body);
        }
        if (!is_array($body) || !is_string($body['latest'] ?? null) || !is_string($body['download_url'] ?? null)
            || version_compare($body['latest'], $currentVersion, '<=')) {
            return null;
        }
        // Relative to the account URL: appended like every path here, never resolved against the host.
        if (!preg_match('#^https?://#i', $body['download_url'])) {
            $body['download_url'] = $this->base . $body['download_url'];
        }
        return $body;
    }

    private function verify(string $token): array
    {
        return Token::verify($token, $this->publicKey, $this->product, $this->instance->id);
    }

    private function body(string $key, ?string $email = null): array
    {
        return ['license_key' => $key, 'product' => $this->product, 'instance' => $this->instance->toArray()]
            + ($email !== null && $email !== '' ? ['email' => $email] : []);
    }

    /** @return array{0: ?int, 1: mixed} the status (null = network error) and the JSON body, or its raw text */
    private function call(string $method, string $path, ?array $body = null, array $headers = []): array
    {
        $json = $body === null ? null : (string) json_encode($body, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
        try {
            [$status, $text] = ($this->http)($method, $this->base . $path, $json, $this->timeout, $headers);
        } catch (\Throwable) {
            return [null, null];
        }
        if ($status === null) {
            return [null, null];
        }
        $parsed = json_decode((string) $text, true);
        return [(int) $status, json_last_error() === JSON_ERROR_NONE ? $parsed : $text];
    }

    /** @return array{0: ?int, 1: string} */
    private static function curl(string $method, string $url, ?string $json, int $timeout, array $headers): array
    {
        $lines = ['Accept: application/json'];
        if ($json !== null) {
            $lines[] = 'Content-Type: application/json';
        }
        foreach ($headers as $name => $value) {
            $lines[] = $name . ': ' . $value;
        }
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_CONNECTTIMEOUT => $timeout,
            CURLOPT_TIMEOUT => $timeout,
            CURLOPT_HTTPHEADER => $lines,
        ]);
        if ($json !== null) {
            curl_setopt($ch, CURLOPT_POSTFIELDS, $json);
        }
        $text = curl_exec($ch);
        return $text === false ? [null, ''] : [(int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE), (string) $text];
    }

    private static function refusal(?int $status, mixed $body): LicenseError
    {
        $detail = is_array($body) && is_string($body['detail'] ?? null) ? $body['detail'] : '';
        if ($status === null) {
            return new LicenseError(null, "Couldn't reach the license server. Try again later.");
        }
        if ($status === 429) {
            return new LicenseError(429, $detail !== '' ? $detail : 'Too many attempts. Wait a minute and try again.');
        }
        if ($status >= 500) {
            return new LicenseError($status, 'The license server is having trouble. Try again later.');
        }
        return new LicenseError($status, $detail !== '' ? $detail : "The license server refused ($status).");
    }
}
