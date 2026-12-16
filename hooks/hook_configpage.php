<?php

declare(strict_types=1);

use SimpleSAML\Locale\Translate;
use SimpleSAML\Module;
use SimpleSAML\XHTML\Template;

/**
 * Adds a link to the Usage Statistics viewer under Admin -> Configuration.
 */
function ucostats_hook_configpage(Template &$template): void
{
    $template->getLocalization()->addModuleDomain('ucostats');
    Translate::addDefaultDomain('ucostats');
    $template->data['links'][] = [
        'href' => Module::getModuleURL('ucostats/stats'),
        'text' => Translate::noop('Usage statistics'),
    ];
}
