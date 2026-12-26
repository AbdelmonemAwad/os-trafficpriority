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
 * The classes' rules, registered at every filter reload from config.xml - the way os-blocklists
 * registers its own. They are never among the owner's rules in Firewall: Rules, so turning Traffic
 * Priority off or removing it leaves nothing behind there; Firewall: Shaper and Firewall: Settings:
 * Normalization are neither read nor written.
 *
 * Each class switched on is one pf match rule for each interface, IP version and pair of addresses it
 * names, read where connections come in, which sets the class's DSCP on them, both ways
 * (OPNsense\TrafficPriority\Marking says what the rule is and why it is so). Off by default: nothing
 * is registered until Enabled is on and a class is applied.
 *
 * On an XGS 3300 whose switch os-xgs-npu sets, while a class has a place in the switch's queues
 * (OPNsense\TrafficPriority\Hardware), every IPv4 connection's DSCP is first set to 0, both ways - the
 * switch queues every frame by its DSCP, whoever marked it - by one rule, registered before every
 * class's rule, so that the classes' own marks come after it and are the ones their connections keep.
 *
 * A class that names groups and users of os-useridentity, or applications and categories of
 * os-appcontrol, takes their pf tables as its source or destination, as config.xml holds them at this
 * reload (OPNsense\TrafficPriority\Sources) - and makes no rule while one side has none, which the
 * system log says, and which the rules file records by a line pf never reads (Marking::idleRecord()),
 * for apply.py to keep the class's switch place as this reload keeps it. Neither plugin's settings or
 * tables are written here.
 *
 * A hook that throws stops the filter reload: OPNsense calls it with nothing around it
 * (plugins.inc:244-259), and the reload is what loads every rule of the owner's. So nothing here may
 * throw: whatever goes wrong is said in the system log, and the reload goes on without the class it
 * concerns.
 */

use OPNsense\Firewall\Plugin;
use OPNsense\TrafficPriority\Hardware;
use OPNsense\TrafficPriority\Marking;
use OPNsense\TrafficPriority\Sources;

/*
 * A line of the hook's for the system log where the hook cannot go on: through Marking::log(), under
 * the plugin's own name (Marking::LOG_TAG), and written the same way here where Marking itself could
 * not be loaded, so that the reason still reaches the log and the filter reload still goes on.
 */
function trafficpriority_log($priority, $message)
{
    try {
        Marking::log($priority, $message);
    } catch (\Throwable $e) {
        openlog('trafficpriority', LOG_ODELAY, LOG_DAEMON);
        syslog($priority, $message);
        if (function_exists('reopenlog')) {
            reopenlog();
        } else {
            closelog();
        }
    }
}

function trafficpriority_firewall(Plugin $fw)
{
    global $config;

    try {
        $own = $config['OPNsense']['TrafficPriority'] ?? [];
        if (!is_array($own) || (($own['general']['enabled'] ?? '0') !== '1')) {
            return;
        }
        $classes = array_filter(Marking::classes($own['classes']['class'] ?? []), function ($class) {
            return ($class['enabled'] ?? '1') === '1';
        });
        if (empty($classes)) {
            return;
        }
        $key = Marking::markKey();
        if ($key === null) {
            /* the self-check's dry run fails on it, as on what the hook catches */
            $GLOBALS['trafficpriority_selfcheck_error'] = 'this OPNsense\'s FilterRule writes no pf scrub option';
            Marking::log(LOG_ERR, 'Traffic Priority: this OPNsense\'s FilterRule writes no pf scrub option; no class applied');
            return;
        }
        $clearing = Hardware::switchInUse() ? Hardware::clearing(Hardware::dscps($classes), $key) : [];
        $classes = Marking::ordered($classes);
    } catch (\Throwable $e) {
        $GLOBALS['trafficpriority_selfcheck_error'] = $e->getMessage();
        trafficpriority_log(LOG_ERR, 'Traffic Priority: no class applied: ' . $e->getMessage());
        return;
    }

    /* the other plugins' tables as config.xml holds them now, read once for every class; none when they
       cannot be read, so a class that names them makes no rule and every other is written as before */
    try {
        $aliases = Sources::aliases($config);
        $rows = Sources::rows($config);
        $plugins = Sources::plugins($config);
    } catch (\Throwable $e) {
        Marking::log(LOG_ERR, 'Traffic Priority: the tables of User Identity and Application Control not read: ' .
            $e->getMessage());
        $aliases = $rows = [];
        $plugins = ['identity' => null, 'appcontrol' => null];
    }

    /* while a class has a place, every IPv4 connection's DSCP set to 0 first; the classes' marks after it */
    foreach ($clearing as $rule) {
        try {
            $fw->registerFilterRule(Marking::PRIORITY, $rule);
        } catch (\Throwable $e) {
            $GLOBALS['trafficpriority_selfcheck_error'] = $e->getMessage();
            Marking::log(LOG_ERR, sprintf('Traffic Priority: "%s" left out of this filter reload: %s', $rule['descr'],
                $e->getMessage()));
        }
    }

    foreach ($classes as $uuid => $class) {
        $name = preg_replace('/[\r\n]+/', ' ', (string)($class['description'] ?? ''));
        try {
            $tables = Sources::resolve($class, $aliases, $rows, $plugins);
            $rules = Marking::rules($class, (string)$uuid, $key, $tables);
            if (empty($rules)) {
                $why = Marking::problem($class, (string)$uuid);
                $idle = $why === null && Sources::idle($tables);
                if ($idle) {
                    /* the side with no table, and the first reason the page gives of it */
                    $users = $tables['from'] !== null && empty($tables['from']);
                    $first = '';
                    foreach ($tables['items'] as $item) {
                        if (in_array($item['kind'], $users ? ['group', 'user'] : ['application', 'category'], true)) {
                            $first = $item['why'];
                            break;
                        }
                    }
                    $why = sprintf('no table for its %s now: %s', $users ? 'groups and users' : 'applications and categories', $first);
                }
                Marking::log(LOG_WARNING, sprintf('Traffic Priority: class "%s" makes no rule (%s)', $name, $why ?? 'unknown'));
                /* an idle class keeps its place in the switch (Hardware::places()): this reload says so in the
                   rules file it writes, by a line pf never reads, which apply.py takes its places from */
                $record = $idle ? Marking::idleRecord($class, (string)$uuid, $why) : null;
                if ($record !== null) {
                    $fw->registerFilterRule(Marking::PRIORITY, $record);
                }
                continue;
            }
            foreach ($rules as $rule) {
                $fw->registerFilterRule(Marking::PRIORITY, $rule);
            }
        } catch (\Throwable $e) {
            $GLOBALS['trafficpriority_selfcheck_error'] = $e->getMessage();
            Marking::log(LOG_ERR, sprintf('Traffic Priority: class "%s" left out of this filter reload: %s', $name,
                $e->getMessage()));
        }
    }
}
