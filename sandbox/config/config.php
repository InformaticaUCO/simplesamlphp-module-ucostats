<?php

// Runs after the sandbox's config.php, as informaticauco/simplesamlphp-sandbox describes.
$dsn = getenv('UCOSTATS_DB_DSN');
$config['database.dsn'] = (is_string($dsn) && $dsn !== '') ? $dsn : 'sqlite:/tmp/ucostats.sqlite';
$config['database.username'] = getenv('UCOSTATS_DB_USER') ?: null;
$config['database.password'] = getenv('UCOSTATS_DB_PASS') ?: null;
$config['database.persistent'] = false;

$config['statistics.out'] = [
    [
        'class' => 'ucostats:Sql',
        'table_prefix' => 'ssp_stats_',
        'auto_migrate' => true,
        'track_unique_users' => true,
    ],
    [
        'class' => 'core:File',
        'directory' => $config['loggingdir'] ?? '/tmp',
    ],
];

$config['authproc.idp'][95] = [
    'class' => 'ucostats:RecordLogin',
    'protocol' => 'saml2',
];
