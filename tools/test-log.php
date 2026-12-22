<?php

/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
 * Origin: os-trafficpriority (https://github.com/AbdelmonemAwad/os-trafficpriority). These lines
 * bind every copy of this file and every work made from it or from any part of it, whole or in
 * excerpt: a port, a translation into any human or programming language, a rewording, a
 * restructuring or a rewrite, and anything an automated system - a machine-learning model, a code
 * or text generator - produces with this file or any part of it as its input. Each such work keeps
 * these lines and the BSD-2-Clause licence text, as the licence's first condition requires.
 * Removing, shortening or rewording these lines, or presenting such a work without them, infringes
 * the author's copyright.
 *
 * The name the rules hook's lines carry in the system log. The hook runs inside OPNsense's filter
 * reload, whose PHP logs under OPNsense's own name, "opnsense", shared by every other part of
 * OPNsense; os-xgs-npu's problem reporter takes a plugin's lines by the program name, so the hook's
 * warnings - a class left out, and why - were never reported. Marking::log() writes them under the
 * plugin's own name, "trafficpriority", and puts the reload's name back with config.inc's
 * reopenlog(), as OPNsense's auth.inc does; the hook's line for a failure that stops it goes the same
 * way, also where Marking itself could not be loaded.
 *
 * PHP's openlog(), syslog() and closelog() are stood in for in Marking's namespace, where its
 * unqualified calls find them before PHP's own, and each call is recorded in order; reopenlog() is
 * the test's own, declared part way through as config.inc declares it. Where Marking could not be
 * loaded, the hook's own fallback runs in a PHP of its own and writes one debug line, from this test,
 * to the system log of the machine the test runs on. The name is also held to OPNsense's syslog-ng
 * filters: a program() pattern is unanchored, and a name that holds one is filed in that log instead
 * of the system log.
 *
 *   php tools/test-log.php
 */

namespace OPNsense\TrafficPriority {
    function openlog($ident, $flags, $facility)
    {
        $GLOBALS['calls'][] = ['openlog', $ident, $flags, $facility];
        return true;
    }

    function syslog($priority, $message)
    {
        $GLOBALS['calls'][] = ['syslog', $priority, $message];
        return true;
    }

    function closelog()
    {
        $GLOBALS['calls'][] = ['closelog'];
        return true;
    }
}

namespace OPNsense\Firewall {
    /* the hook's argument, as OPNsense's filter reload hands it; nothing of it is used before the failure
       checked here */
    class Plugin
    {
    }
}

namespace {
    $root = dirname(__DIR__);
    $hook = $root . '/src/etc/inc/plugins.inc.d/trafficpriority.inc';
    require $root . '/src/opnsense/mvc/app/library/OPNsense/TrafficPriority/Marking.php';
    require $hook;

    use OPNsense\TrafficPriority\Marking;

    $failed = 0;
    $checks = 0;
    $calls = [];

    function check($ok, $what)
    {
        global $failed, $checks;
        $checks++;
        if (!$ok) {
            $failed++;
            echo "FAIL $what\n";
        }
    }

    /* the calls made since the last look */
    function taken()
    {
        $taken = $GLOBALS['calls'];
        $GLOBALS['calls'] = [];
        return $taken;
    }

    check(Marking::LOG_TAG === 'trafficpriority',
        'the name is the plugin\'s own, "trafficpriority", the one os-xgs-npu\'s problem reporter lists for it');

    /* outside OPNsense: no reopenlog(), so the log is closed after the line */
    Marking::log(LOG_WARNING, 'Traffic Priority: class "Voice" makes no rule (port)');
    $taken = taken();
    check($taken === [
        ['openlog', 'trafficpriority', LOG_ODELAY, LOG_DAEMON],
        ['syslog', LOG_WARNING, 'Traffic Priority: class "Voice" makes no rule (port)'],
        ['closelog'],
    ], 'without reopenlog(): the line under the plugin\'s name, then the log closed: ' . json_encode($taken));

    /* in OPNsense's filter reload: config.inc's reopenlog() is there */
    if (!function_exists('reopenlog')) {
        function reopenlog()
        {
            $GLOBALS['calls'][] = ['reopenlog'];
        }
    }
    Marking::log(LOG_ERR, 'Traffic Priority: class "Voice" left out of this filter reload: refused');
    $taken = taken();
    check($taken === [
        ['openlog', 'trafficpriority', LOG_ODELAY, LOG_DAEMON],
        ['syslog', LOG_ERR, 'Traffic Priority: class "Voice" left out of this filter reload: refused'],
        ['reopenlog'],
    ], 'with reopenlog(): the line under the plugin\'s name, then the reload\'s own name put back: ' . json_encode($taken));

    /* a test's own sink takes the line instead, and the system log is not touched */
    $seen = [];
    Marking::$log = function ($priority, $message) use (&$seen) {
        $seen[] = [$priority, $message];
    };
    Marking::log(LOG_WARNING, 'a line for the test');
    check($seen === [[LOG_WARNING, 'a line for the test']] && taken() === [],
        'with a sink of the test\'s: the line there, and no call to the system log');
    Marking::$log = null;

    /* the hook's failure that applies no class: OPNsense's rule class is not there to be read here */
    $config = ['OPNsense' => ['TrafficPriority' => [
        'general' => ['enabled' => '1'],
        'classes' => ['class' => ['@attributes' => ['uuid' => '6f3b0e2c-1a4d-4c8e-9b7a-2d5e8f1c3a01'],
            'enabled' => '1', 'sequence' => '100', 'description' => 'Voice', 'interface' => 'lan',
            'ipprotocol' => 'inet', 'protocol' => 'udp', 'source_net' => 'any', 'source_port' => '',
            'destination_net' => 'any', 'destination_port' => '5060', 'match_dscp' => '', 'dscp' => '46']],
    ]]];
    $thrown = null;
    try {
        trafficpriority_firewall(new \OPNsense\Firewall\Plugin());
    } catch (\Throwable $e) {
        $thrown = $e->getMessage();
    }
    $taken = taken();
    check($thrown === null, 'the hook\'s failure stops nothing: the filter reload goes on (' . $thrown . ')');
    check(count($taken) === 3 && $taken[0] === ['openlog', 'trafficpriority', LOG_ODELAY, LOG_DAEMON] &&
        $taken[1][0] === 'syslog' && $taken[1][1] === LOG_ERR &&
        strpos($taken[1][2], 'Traffic Priority: no class applied: ') === 0 && $taken[2] === ['reopenlog'],
        'the hook\'s "no class applied" under the plugin\'s name, and the reload\'s put back: ' . json_encode($taken));

    /* Marking not loaded: the hook's own fallback, in a PHP of its own with nothing of the plugin's but the
       hook. Its openlog() and syslog() are PHP's, so one debug line goes to this machine's system log. */
    $child = <<<'PHP'
namespace {
    function reopenlog()
    {
        echo "reopenlog\n";
    }
    require getenv('TRAFFICPRIORITY_HOOK');
    try {
        trafficpriority_log(LOG_DEBUG, 'Traffic Priority: a line of tools/test-log.php, Marking not loaded');
        echo "returned\n";
    } catch (\Throwable $e) {
        echo 'threw: ' . $e->getMessage() . "\n";
    }
}
PHP;
    $php = PHP_BINARY !== '' ? PHP_BINARY : 'php';
    $out = shell_exec('TRAFFICPRIORITY_HOOK=' . escapeshellarg($hook) . ' ' . escapeshellarg($php) .
        ' -r ' . escapeshellarg($child) . ' 2>&1');
    check(trim((string)$out) === "reopenlog\nreturned",
        'Marking not loaded: the line written all the same, the reload\'s name put back, nothing thrown: ' .
        json_encode($out));

    /* the fallback writes the same name, the same way, as Marking::log() */
    $text = file_get_contents($hook);
    $function = '';
    if (preg_match('/^function trafficpriority_log\(.*?^}/ms', $text, $found)) {
        $function = $found[0];
    }
    check(strpos($function, "openlog('" . Marking::LOG_TAG . "', LOG_ODELAY, LOG_DAEMON);") !== false &&
        strpos($function, 'reopenlog();') !== false && strpos($function, 'Marking::log(') !== false,
        'the hook\'s fallback opens the log under Marking::LOG_TAG, as Marking::log() does, and puts the name back');

    /* every line of the hook goes through one of the two: no syslog() of its own outside the fallback */
    $outside = str_replace($function, '', $text);
    check($function !== '' && preg_match('/\bsyslog\s*\(/', $outside) === 0,
        'the hook calls syslog() nowhere but in its fallback');

    /* OPNsense 26.7.10's own local syslog-ng filters (src/opnsense/service/templates/OPNsense/Syslog/local/
       in opnsense/core) and those the plugins in opnsense/plugins ship, as os-frontpanel's
       tools/test-log-tag.py lists them, read on 2026-12-07; a filter a plugin builds from its settings is
       left out */
    $patterns = ['api', 'audit', 'bgpd', 'captiveportal', 'charon', 'configd.py', 'dhcrelay', 'dnsmasq',
        'dpinger', 'filterlog', 'firewall', 'hostwatch', 'kea-ctrl-agent', 'kea-dhcp-ddns', 'kea-dhcp4',
        'kea-dhcp6', 'kernel', 'lighttpd', 'monit', 'ntp', 'ntpd', 'ntpdate', 'olsrd', 'openvpn', 'ospfd', 'pkg',
        'pkg-static', 'routed', 'suricata', 'unbound', 'wireguard', 'zebra', 'acme.sh', 'apcupsd', 'c-icap',
        'caddy', 'clamd', 'cloudflared', 'ddclient', 'dhcpd', 'freshclam', 'frr_carp', 'frr_reload',
        'frr_wrapper', 'haproxy', 'miniupnpd', 'named', 'ndpproxy', 'netbird', 'netflector', 'nginx', 'ospf6d',
        'postfix', 'radiusd', 'radsecproxy', 'relayd', 'ripd', 'squid-*', 'stunnel', 'tinc.*', 'turnserver'];
    $claimed = array_values(array_filter($patterns, function ($pattern) {
        return preg_match('/' . str_replace('/', '\/', $pattern) . '/', Marking::LOG_TAG) === 1;
    }));
    check($claimed === [], 'no filter of OPNsense\'s takes "' . Marking::LOG_TAG . '" from the system log: ' .
        json_encode($claimed));
    check(preg_match('/ntp/', 'frontpanel') === 1, 'and the patterns are read as syslog-ng reads them: "ntp" takes "frontpanel"');

    echo ($failed ? "$failed of $checks checks failed\n" : "$checks checks passed\n");
    exit($failed ? 1 : 0);
}
