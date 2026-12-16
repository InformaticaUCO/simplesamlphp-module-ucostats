# SimpleSAMLphp Usage Statistics Module (`ucostats`)

A SimpleSAMLphp 2.5+ module for unified **SAML 2.0**, **OIDC**, and **multi-source authentication** usage statistics, built on SimpleSAMLphp's native `SimpleSAML\Stats::log()` / `statistics.out` pipeline.

- **Long-term SQL aggregation** (`ucostats:Sql`): stores daily counters and privacy-preserving unique user hashes (HMAC-SHA256) in MariaDB/MySQL (or SQLite), unifying multi-node IdP deployments with minimal storage.
- **Compatible with log pipelines**: combine `ucostats:Sql` with SimpleSAMLphp's built-in `core:File` output in `statistics.out` to also emit daily JSON-lines for Loki/ELK.
- **Built-in Admin viewer**: `/simplesaml/module.php/ucostats/stats` (linked under *Admin → Configuration*) with period, protocol, and auth method filters plus CSV export.
- **Auth-source agnostic**: automatically resolves the delegated auth source when using `multiauth:MultiAuth`, and accepts generic failure events (`ucostats:auth_failure`) from any custom auth source.

## Requirements

- PHP `^8.3` with `ext-mbstring`, `ext-pdo`
- SimpleSAMLphp `^2.5`

## Installation & Configuration

```bash
composer require informaticauco/simplesamlphp-module-ucostats
```

1. Enable the module and add `ucostats:Sql` to `statistics.out` in `config/config.php`:

```php
'module.enable' => [
    // ...
    'ucostats' => true,
],

'statistics.out' => [
    [
        'class' => 'ucostats:Sql',
        'table_prefix' => 'ssp_stats_',
        'auto_migrate' => true,
        'track_unique_users' => true,
    ],
    // Optional: daily JSON-lines for Loki / ELK
    [
        'class' => 'core:File',
        'directory' => __DIR__ . '/../var/logs',
    ],
],
```

2. Add `ucostats:RecordLogin` to `authproc.idp` in `config/config.php` (before `core:AttributeLimit`):

```php
95 => [
    'class' => 'ucostats:RecordLogin',
    'protocol' => 'saml2',
    // Optional: exclude internal bridge SPs (e.g. if OIDC uses a local SAML SP)
    'ignore_sps' => [],
],
```

3. *(Optional, for `simplesamlphp-module-oidc`)* Add `ucostats:RecordLogin` to `config/module_oidc.php`:

```php
ModuleConfig::OPTION_AUTH_PROCESSING_FILTERS => [
    95 => [
        'class' => 'ucostats:RecordLogin',
        'protocol' => 'oidc',
        // Optional: if OIDC delegates through a local SAML SP, set your MultiAuth source ID
        // 'multiauth_id' => 'multi',
    ],
],
```

4. *(Optional, for custom auth sources)* Record authentication failures from any auth source:

```php
\SimpleSAML\Stats::log('ucostats:auth_failure', [
    'auth' => 'x509',
    'reason' => 'no_cert',
]);
```

## Development, Sandbox & E2E

```bash
composer install
vendor/bin/phpunit
vendor/bin/phpcs
vendor/bin/phpstan analyse -c phpstan.neon
```

Start the local sandbox ([informaticauco/simplesamlphp-sandbox](https://github.com/InformaticaUCO/simplesamlphp-sandbox)) with MariaDB and run the E2E suite:

```bash
vendor/bin/sandbox up
# Viewer at http://localhost:8080/simplesaml/module.php/ucostats/stats (admin / admin)
./tests/e2e/sandbox.sh
vendor/bin/sandbox down
```

## License

EUPL-1.2 — see [LICENSE](LICENSE).
