# vybesec/sdk (PHP)

PHP server SDK for VybeSec.

Composer package: `vybesec/sdk`

## Install

```bash
composer require vybesec/sdk
```

## Initialize

```php
<?php

use Vybesec\Vybesec;

Vybesec::init([
    'key' => 'pk_live_YOUR_KEY',
    'platform' => 'other',
    'environment' => 'production',
    'release' => 'api@1.0.0',
]);
```

## Manual capture

```php
try {
    processCheckout();
} catch (\Throwable $e) {
    Vybesec::captureException($e, [
        'route' => '/api/checkout',
        'method' => 'POST',
        'status_code' => 500,
        'request_body' => '{"email":"person@example.com","token":"abc"}',
        'tags' => ['component' => 'payments'],
    ]);

    throw $e;
}
```

## PSR-15 middleware

```php
use Vybesec\Middleware\Psr15Middleware;

$middleware = new Psr15Middleware();
```

The middleware captures thrown exceptions and 5xx responses, then preserves normal error propagation.
