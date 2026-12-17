<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucostats\Controller;

use SimpleSAML\Configuration;
use SimpleSAML\Locale\Translate;
use SimpleSAML\Module;
use SimpleSAML\Module\admin\Controller\Menu;
use SimpleSAML\Module\ucostats\Repository\StatsRepository;
use SimpleSAML\Utils;
use SimpleSAML\XHTML\Template;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Admin-only usage statistics viewer for SAML2 SPs, OIDC clients, and auth methods.
 */
final class StatsController
{
    private const array ALLOWED_DAYS = [7, 30, 90, 365, 0];

    private const array ALLOWED_TABS = ['overview', 'services', 'daily', 'failures'];

    private const array ALLOWED_PER_PAGE = [25, 50, 100, 250];

    private const array ALLOWED_SORTS = ['logins', 'users'];


    private Configuration $config;

    private Utils\Auth $authUtils;

    private Menu $menu;

    private StatsRepository $repository;


    public function __construct(
        ?Configuration $config = null,
        ?Utils\Auth $authUtils = null,
        ?Menu $menu = null,
        ?StatsRepository $repository = null,
    ) {
        $this->config = $config ?? Configuration::getInstance();
        $this->authUtils = $authUtils ?? new Utils\Auth();
        $this->menu = $menu ?? new Menu();
        $this->repository = $repository ?? StatsRepository::fromConfig($this->config);
    }


    public function index(Request $request): Response
    {
        $this->authUtils->requireAdmin();

        $isCustomRange = $this->isCustomRange($request);
        $days = $isCustomRange ? 0 : $this->parseDays($request);
        $from = $isCustomRange ? $this->parseDate($request, 'from') : '';
        $to = $isCustomRange ? $this->parseDate($request, 'to') : '';
        $protocol = $this->parseIdentifier($request, 'protocol', 16);
        $authMethod = $this->parseIdentifier($request, 'auth', 64);
        $sp = $this->parseSp($request);
        $search = $this->parseSearch($request);
        $sort = $this->parseSort($request);
        $tab = $this->parseTab($request);
        $perPage = $this->parsePerPage($request);
        $page = $this->parsePage($request);

        $effectivePerPage = $tab === 'overview' ? 10 : $perPage;
        $effectivePage = $tab === 'overview' ? 1 : $page;
        $effectiveSearch = $tab === 'services' && $search !== '' ? $search : null;

        $data = $this->repository->fetchDashboard(
            $days,
            $protocol !== '' ? $protocol : null,
            $authMethod !== '' ? $authMethod : null,
            $effectivePerPage,
            $effectivePage,
            $from !== '' ? $from : null,
            $to !== '' ? $to : null,
            $sp !== '' ? $sp : null,
            $effectiveSearch,
            $sort,
        );

        $maxDaily = 0;
        foreach ($data['daily_trend'] as $row) {
            if ($row['total_logins'] > $maxDaily) {
                $maxDaily = $row['total_logins'];
            }
        }

        $periodValue = $isCustomRange ? 'custom' : (string) $days;

        $t = new Template($this->config, 'ucostats:stats.twig');
        $t->data['days'] = $days;
        $t->data['periodValue'] = $periodValue;
        $t->data['from'] = $from;
        $t->data['to'] = $to;
        $t->data['protocol'] = $protocol;
        $t->data['authMethod'] = $authMethod;
        $t->data['sp'] = $sp;
        $t->data['search'] = $search;
        $t->data['sort'] = $sort;
        $t->data['tab'] = $tab;
        $t->data['perPage'] = $perPage;
        $t->data['perPageOptions'] = self::ALLOWED_PER_PAGE;
        $t->data['dashboard'] = $data;
        $t->data['maxDaily'] = max(1, $maxDaily);
        $t->data['statsUrl'] = Module::getModuleURL('ucostats/stats');
        $t->data['exportUrl'] = Module::getModuleURL('ucostats/stats/export', array_filter([
            'days' => $periodValue,
            'from' => $from,
            'to' => $to,
            'protocol' => $protocol,
            'auth' => $authMethod,
            'sp' => $sp,
            'q' => $search,
            'sort' => $sort,
        ], static fn(string $v): bool => $v !== ''));

        $t->getLocalization()->addModuleDomain('admin');
        Translate::addDefaultDomain('admin');

        $this->menu->addOption('logout', $this->authUtils->getAdminLogoutURL(), Translate::noop('Log out'));

        return $this->menu->insert($t);
    }


    public function exportCsv(Request $request): Response
    {
        $this->authUtils->requireAdmin();

        $isCustomRange = $this->isCustomRange($request);
        $days = $isCustomRange ? 0 : $this->parseDays($request);
        $from = $isCustomRange ? $this->parseDate($request, 'from') : '';
        $to = $isCustomRange ? $this->parseDate($request, 'to') : '';
        $protocol = $this->parseIdentifier($request, 'protocol', 16);
        $authMethod = $this->parseIdentifier($request, 'auth', 64);
        $sp = $this->parseSp($request);
        $search = $this->parseSearch($request);
        $sort = $this->parseSort($request);

        $data = $this->repository->fetchDashboard(
            $days,
            $protocol !== '' ? $protocol : null,
            $authMethod !== '' ? $authMethod : null,
            0,
            1,
            $from !== '' ? $from : null,
            $to !== '' ? $to : null,
            $sp !== '' ? $sp : null,
            $search !== '' ? $search : null,
            $sort,
        );

        $handle = fopen('php://temp', 'r+');
        if ($handle === false) {
            return new Response('Unable to generate CSV', Response::HTTP_INTERNAL_SERVER_ERROR);
        }

        fputcsv($handle, ['protocol', 'sp', 'sp_name', 'logins', 'unique_users'], ',', '"', '');
        foreach ($data['top_services'] as $row) {
            fputcsv($handle, [
                $row['protocol'],
                $row['sp'],
                $row['sp_name'] ?? '',
                $row['logins'],
                $row['unique_users'],
            ], ',', '"', '');
        }

        rewind($handle);
        $csv = stream_get_contents($handle) ?: '';
        fclose($handle);

        $filename = sprintf('ucostats-%s.csv', gmdate('Y-m-d'));

        return new Response($csv, Response::HTTP_OK, [
            'Content-Type' => 'text/csv; charset=UTF-8',
            'Content-Disposition' => 'attachment; filename="' . $filename . '"',
        ]);
    }


    private function isCustomRange(Request $request): bool
    {
        $rawDays = strtolower(trim((string) $request->query->get('days', '')));
        if ($rawDays === 'custom') {
            return true;
        }

        return $rawDays === ''
            && ($this->parseDate($request, 'from') !== '' || $this->parseDate($request, 'to') !== '');
    }


    private function parseDays(Request $request): int
    {
        $raw = $request->query->get('days', '30');
        $days = is_numeric($raw) ? (int) $raw : 30;

        return in_array($days, self::ALLOWED_DAYS, true) ? $days : 30;
    }


    private function parseDate(Request $request, string $param): string
    {
        $raw = trim((string) $request->query->get($param, ''));
        if (!preg_match('/^\d{4}-\d{2}-\d{2}$/', $raw)) {
            return '';
        }

        return $raw;
    }


    private function parseTab(Request $request): string
    {
        $raw = strtolower(trim((string) $request->query->get('tab', 'overview')));

        return in_array($raw, self::ALLOWED_TABS, true) ? $raw : 'overview';
    }


    private function parsePerPage(Request $request): int
    {
        $raw = $request->query->get('per_page', '25');
        $perPage = is_numeric($raw) ? (int) $raw : 25;

        return in_array($perPage, self::ALLOWED_PER_PAGE, true) ? $perPage : 25;
    }


    private function parsePage(Request $request): int
    {
        $raw = $request->query->get('page', '1');
        $page = is_numeric($raw) ? (int) $raw : 1;

        return max(1, $page);
    }


    private function parseIdentifier(Request $request, string $param, int $maxLength): string
    {
        $raw = trim((string) $request->query->get($param, ''));
        if ($raw === '' || !preg_match('/^[A-Za-z0-9._-]+$/', $raw)) {
            return '';
        }

        return mb_substr($raw, 0, $maxLength);
    }


    private function parseSp(Request $request): string
    {
        $raw = trim((string) $request->query->get('sp', ''));
        if ($raw === '') {
            return '';
        }

        return mb_substr($raw, 0, 255);
    }


    private function parseSearch(Request $request): string
    {
        $raw = trim((string) $request->query->get('q', ''));
        if ($raw === '') {
            return '';
        }

        return mb_substr($raw, 0, 100);
    }


    private function parseSort(Request $request): string
    {
        $raw = strtolower(trim((string) $request->query->get('sort', 'logins')));

        return in_array($raw, self::ALLOWED_SORTS, true) ? $raw : 'logins';
    }
}
