<?php

declare(strict_types=1);

$projectRoot = dirname(__DIR__);
require_once $projectRoot . '/vendor/autoload.php';

// Symlink the module into the SimpleSAMLphp library so templates, routes and assets resolve during tests.
$linkPath = $projectRoot . '/vendor/simplesamlphp/simplesamlphp/modules/ucostats';
if (!is_link($linkPath)) {
    @symlink('../../../..', $linkPath);
}
