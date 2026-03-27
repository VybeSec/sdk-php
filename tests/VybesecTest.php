<?php

declare(strict_types=1);

require __DIR__ . '/../src/Scrubber.php';
require __DIR__ . '/../src/Vybesec.php';

use RuntimeException;
use Throwable;
use Vybesec\Vybesec;

function assertTrue(bool $condition, string $message): void
{
    if (!$condition) {
        throw new RuntimeException($message);
    }
}

Vybesec::resetForTests();
Vybesec::init([
    'key' => 'pk_test_key',
    'platform' => 'laravel',
    'environment' => 'production',
]);

$payload = Vybesec::buildPayload(
    new RuntimeException('checkout failed'),
    [
        'route' => '/api/checkout',
        'method' => 'POST',
        'status_code' => 500,
        'request_body' => '{"email":"person@example.com","token":"abc"}',
        'tags' => ['component' => 'payments'],
    ]
);

assertTrue(($payload['source'] ?? null) === 'server', 'source should be server');
assertTrue(($payload['serverMethod'] ?? null) === 'POST', 'method mismatch');
assertTrue(($payload['serverRoute'] ?? null) === '/api/checkout', 'route mismatch');
assertTrue(($payload['serverStatusCode'] ?? null) === 500, 'status mismatch');
assertTrue(!str_contains((string) ($payload['requestBody'] ?? ''), 'person@example.com'), 'request body should be scrubbed');
assertTrue(($payload['sdkVersion'] ?? null) === Vybesec::SDK_VERSION, 'sdk version mismatch');

$transportCalls = 0;
Vybesec::setTransport(static function (array $captured) use (&$transportCalls): void {
    $transportCalls++;
    if (($captured['type'] ?? null) !== 'error') {
        throw new RuntimeException('invalid payload type');
    }
});

Vybesec::captureException(new RuntimeException('boom'), [
    'route' => '/boom',
    'method' => 'GET',
    'status_code' => 500,
]);

assertTrue($transportCalls === 1, 'captureException should call transport once');

Vybesec::setTransport(static function (): void {
    throw new RuntimeException('transport failure');
});

try {
    Vybesec::captureException(new RuntimeException('still should not throw'));
} catch (Throwable $e) {
    throw new RuntimeException('captureException should swallow transport failures');
}

echo "sdk-php tests passed\n";
