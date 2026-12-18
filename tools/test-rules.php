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
 * The rules plugins.inc.d/trafficpriority.inc registers for sample configurations, written out by
 * OPNsense's own classes - the Plugin, FilterRule, Rule and Util of the OPNsense tree OPNSENSE_CORE
 * names (its opnsense/mvc/app/library/OPNsense/Firewall/ is read: /usr/local on a firewall, or the
 * src/ of an opnsense/core checkout) - with stand-ins only for what they reach outside themselves:
 * the configuration (Config, or the Filter model's settings on opnsense/core's main branch), the
 * aliases (Alias) and the well-known ports (PortField). Each rule is the line OPNsense would write
 * into /tmp/rules.debug, checked against what pfctl takes on FreeBSD 15.1 (Marking.php cites the
 * grammar). checks.yml runs it on OPNsense 26.7 and 26.7.9: the first has no key of its own for pf's
 * scrub options, the second has.
 *
 *   OPNSENSE_CORE=<core checkout>/src php tools/test-rules.php
 */

namespace OPNsense\Core {
    /* Plugin's constructor reads system settings (Plugin.php:52-71), each with empty(); none is set */
    class Config
    {
        private static $instance = null;

        public static function getInstance()
        {
            if (self::$instance === null) {
                self::$instance = new Config();
            }
            return self::$instance;
        }

        public function object()
        {
            return (object)['system' => (object)[]];
        }
    }
}

namespace OPNsense\Base\FieldTypes {
    /* Rule::mapAddressInfo() asks it for a port it cannot otherwise place (Rule.php:122-130) */
    class PortField
    {
        public static function getWellKnown($search = null)
        {
            $known = ['https' => '443', 'sip' => '5060'];
            if ($search === null) {
                return $known;
            }
            return isset($known[$search]) ? [$search => $known[$search]] : [];
        }
    }
}

namespace OPNsense\Firewall {
    /* the aliases: Rule's address map (Rule.php:61-66) and Util::isAlias() (Util.php:217-249) */
    class AliasList
    {
        public function iterateItems()
        {
            foreach (Alias::$given as $i => $alias) {
                yield 'uuid-' . $i => (object)$alias;
            }
        }
    }

    /* opnsense/core after 26.7 (its main branch): Plugin's constructor reads the filter's settings from
       the Filter model; none is set here */
    class Filter
    {
        public $settings;

        public function __construct()
        {
            $this->settings = new class {
                public function getNodeContent()
                {
                    return [];
                }
            };
        }
    }

    class Alias
    {
        public static $given = [
            ['name' => 'phones', 'type' => 'host', 'content' => '192.168.1.20'],
            ['name' => 'voip_ports', 'type' => 'port', 'content' => '5060'],
        ];
        public $aliases;

        public function __construct($lazy = false)
        {
            $this->aliases = (object)['alias' => new AliasList()];
        }

        public function flushCache()
        {
        }

        public function getByName($name)
        {
            foreach (self::$given as $alias) {
                if ($alias['name'] === $name) {
                    return (object)$alias;
                }
            }
            return null;
        }
    }
}

namespace {
    $root = dirname(__DIR__);
    $core = rtrim((string)getenv('OPNSENSE_CORE'), '/');
    $lib = $core . '/opnsense/mvc/app/library/OPNsense/Firewall';
    if ($core === '' || !is_file($lib . '/FilterRule.php')) {
        echo "FAIL OPNSENSE_CORE must name an OPNsense tree holding opnsense/mvc/app/library/OPNsense/Firewall/\n";
        exit(1);
    }
    foreach (['Util', 'Rule', 'FilterRule', 'Plugin'] as $class) {
        require $lib . '/' . $class . '.php';
    }
    require $root . '/src/opnsense/mvc/app/library/OPNsense/TrafficPriority/Marking.php';
    require $root . '/src/opnsense/mvc/app/library/OPNsense/TrafficPriority/Hardware.php';
    require $root . '/src/opnsense/mvc/app/library/OPNsense/TrafficPriority/Sources.php';
    require $root . '/src/etc/inc/plugins.inc.d/trafficpriority.inc';

    use OPNsense\TrafficPriority\Hardware;
    use OPNsense\TrafficPriority\Marking;
    use OPNsense\TrafficPriority\Sources;

    /* no switch tool here unless a test says so */
    Hardware::$tool = false;

    $failed = 0;
    $checks = 0;
    $logged = [];
    Marking::$log = function ($priority, $message) {
        global $logged;
        $logged[] = $message;
    };

    function check($ok, $what)
    {
        global $failed, $checks;
        $checks++;
        if (!$ok) {
            $failed++;
            echo "FAIL $what\n";
        }
    }

    const U1 = '6f3b0e2c-1a4d-4c8e-9b7a-2d5e8f1c3a01';
    const U2 = '6f3b0e2c-1a4d-4c8e-9b7a-2d5e8f1c3a02';
    const U3 = '6f3b0e2c-1a4d-4c8e-9b7a-2d5e8f1c3a03';

    /* the filter's interface mapping, as filter_core_get_initialized_plugin_system() builds it
       (filter.lib.inc:54-84) */
    function net()
    {
        return [
            'wan' => ['if' => 'igb0', 'descr' => 'WAN', 'ipaddr' => 'dhcp', 'ipaddrv6' => 'dhcp6',
                'gateway' => '198.51.100.1', 'gatewayv6' => 'fe80::1'],
            'lan' => ['if' => 'igb1', 'descr' => 'LAN', 'ipaddr' => '192.168.1.1', 'subnet' => '24',
                'ipaddrv6' => 'track6', 'gateway' => null, 'gatewayv6' => null],
            'opt1' => ['if' => 'igb2', 'descr' => 'VOIP', 'ipaddr' => '10.0.0.1', 'subnet' => '24',
                'gateway' => null, 'gatewayv6' => null],
        ];
    }

    /* a class as config.xml's legacy array carries it, the model's defaults beneath - and the LAN as
       its interface, since a class that narrows nothing is not written (Marking::narrows()) */
    function cls($uuid, $fields = [])
    {
        return array_merge(['@attributes' => ['uuid' => $uuid], 'enabled' => '1', 'sequence' => '100',
            'description' => 'Voice', 'interface' => 'lan', 'ipprotocol' => 'inet', 'protocol' => 'any',
            'source_net' => 'any', 'source_port' => '', 'destination_net' => 'any', 'destination_port' => '',
            'match_dscp' => '', 'dscp' => '46'], $fields);
    }

    /* what the log says of the last configuration rendered */
    function logged()
    {
        return implode(' ', $GLOBALS['logged']);
    }

    /* $enabled null: no Enabled saved at all, as before the General tab was ever saved */
    function cfg($classes, $enabled = '1')
    {
        return ['OPNsense' => ['TrafficPriority' => ['general' => $enabled === null ? [] : ['enabled' => $enabled],
            'classes' => ['class' => $classes]]]];
    }

    /* Rule keeps its address map in a static the first rule fills (Rule.php:48-67); emptied for each
       configuration, as each filter reload is a process of its own */
    function fresh_rule_statics()
    {
        $map = new ReflectionProperty(\OPNsense\Firewall\Rule::class, 'aliasMap');
        if (PHP_VERSION_ID < 80100) {
            $map->setAccessible(true);
        }
        $map->setValue(null, []);
    }

    /* the lines OPNsense writes for what the hook registered, with $before registered first */
    function render($config, $before = null, $fw = null)
    {
        global $logged;
        $GLOBALS['config'] = $config;
        $logged = [];
        fresh_rule_statics();
        $fw = $fw ?? new \OPNsense\Firewall\Plugin();
        $mapping = net();
        $fw->setInterfaceMapping($mapping);
        if ($before !== null) {
            $fw->registerFilterRule(1, $before);
        }
        trafficpriority_firewall($fw);
        $lines = [];
        foreach (explode("\n", $fw->outputFilterRules()) as $line) {
            if ($line !== '' && strpos($line, '# [prio:') !== 0) {
                $lines[] = $line;
            }
        }
        return $lines;
    }

    /* the plugin's rules: every line of its labels but the records of a class left idle */
    function ours($lines)
    {
        return array_values(array_filter($lines, function ($line) {
            return strpos($line, 'label "trafficpriority-') !== false && strpos($line, 'label "trafficpriority-idle-') === false;
        }));
    }

    /* the lines recording a class the reload left idle (Marking::idleRecord()) */
    function records($lines)
    {
        return array_values(array_filter($lines, function ($line) {
            return strpos($line, 'label "trafficpriority-idle-') !== false;
        }));
    }

    /*
     * One line as pfctl takes it for a match rule of this plugin (parse.y:2350 pfrule, 3109 match,
     * 2797 tos, 2932 scrub, 1516 set-tos): the direction in, never quick, no state, no route-to or
     * reply-to, the DSCP's two low bits (ECN) clear, the label within the 63 characters FilterRule
     * keeps (FilterRule.php:71).
     */
    function pf_shape($line)
    {
        $list = '(\{[^{}]+\}|\$[A-Za-z_][A-Za-z0-9_]*)';
        $shape = '/^match in( on [A-Za-z0-9_.]+)? (inet|inet6)( proto (tcp|udp|\{tcp udp\}))? from ' . $list .
            '( port ' . $list . ')? to ' . $list . '( port ' . $list . ')?' .
            '((?: tos 0x[0-9a-f]{2})?) scrub \( set-tos 0x[0-9a-f][048c] \)((?: tos 0x[0-9a-f]{2})?)' .
            ' label "trafficpriority-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}" # Traffic Priority: [^\n]*$/';
        if (!preg_match($shape, $line, $m)) {
            return false;
        }
        $label = [];
        preg_match('/label "([^"]*)"/', $line, $label);
        return substr_count($line, 'set-tos') === 1 && !($m[11] !== '' && $m[12] !== '') &&
            strlen($label[1]) <= 63 && strpos($line, ' quick') === false && strpos($line, 'state') === false &&
            strpos($line, 'route-to') === false && strpos($line, 'reply-to') === false;
    }

    $hasScrub = method_exists(\OPNsense\Firewall\FilterRule::class, 'parseScrub');
    echo 'OPNsense at ' . $core . ': FilterRule ' . ($hasScrub ? 'with' : 'without') . " a scrub key\n";

    /* off */
    check(count(render([])) === 0, 'no settings at all: no rule');
    check(count(ours(render(cfg([cls(U1)], '0')))) === 0, 'Traffic Priority off: no rule');
    check(count(ours(render(cfg([cls(U1)], null)))) === 0, 'Enabled never saved, a class there: no rule (off by default)');
    check(count(ours(render(cfg([])))) === 0, 'on, no class: no rule');

    /* one class: UDP to the SIP port, coming in on the LAN, EF */
    $one = ours(render(cfg([cls(U1, ['interface' => 'lan', 'protocol' => 'udp', 'destination_port' => '5060'])])));
    check(count($one) === 1, 'one class on one interface: one rule (' . count($one) . ')');
    $want = 'match in on igb1 inet proto udp from {any} to {any} port {5060} scrub ( set-tos 0xb8 ) label "trafficpriority-'
        . U1 . '" # Traffic Priority: Voice';
    check(($one[0] ?? '') === $want, "the rule as OPNsense writes it:\n      want $want\n      got  " . ($one[0] ?? '-'));
    check(pf_shape($one[0] ?? ''), 'its shape is one pfctl takes');
    check(strpos($one[0] ?? '', ' quick') === false, 'not quick: the owner\'s rules still decide');
    /* OPNsense 26.7 to 26.7.2 note "Gateway not allowed" above every rule that is not a pass, its own
       block rules too (FilterRule.php:195-198 in 26.7); from 26.7.3 only above one given a gateway or a
       reply-to (FilterRule.php:214-219), which FilterRule adds on an interface with a gateway unless
       told not to (FilterRule.php:157) */
    $wan = render(cfg([cls(U1, ['interface' => 'wan'])]), ['type' => 'block', 'descr' => 'a control block rule',
        'ipprotocol' => 'inet', 'interface' => 'lan']);
    $control = array_search(true, array_map(function ($l) {
        return strpos($l, 'a control block rule') !== false;
    }, $wan), true);
    $always = $control !== false && strpos($wan[$control - 1] ?? '', 'Gateway not allowed') !== false;
    check(count(ours($wan)) === 1 && strpos(ours($wan)[0], 'reply-to') === false &&
        ($always || strpos(implode("\n", $wan), 'Gateway not allowed') === false),
        'no reply-to on a WAN class' . ($always ? ' (this OPNsense notes "Gateway not allowed" above every non-pass rule)' :
        ', and no debug line from FilterRule about one'));
    check(strpos($one[0] ?? '', 'dnpipe') === false && strpos($one[0] ?? '', 'dnqueue') === false &&
        !class_exists('OPNsense\TrafficShaper\TrafficShaper', false), 'nothing of Firewall: Shaper read or written');

    /* before OPNsense's own rules: priority 0 */
    $all = render(cfg([cls(U1)]), ['type' => 'pass', 'descr' => 'an early quick pass', 'ipprotocol' => 'inet']);
    $at = array_search(ours($all)[0] ?? '', $all, true);
    $early = array_search(true, array_map(function ($l) {
        return strpos($l, 'an early quick pass') !== false;
    }, $all), true);
    check($at !== false && $early !== false && $at < $early, 'written before a rule OPNsense registers at priority 1');

    /* interfaces */
    $two = ours(render(cfg([cls(U1, ['interface' => 'lan,opt1'])])));
    check(count($two) === 2 && strpos($two[0], 'match in on igb1 ') === 0 && strpos($two[1], 'match in on igb2 ') === 0,
        'two interfaces: a rule on each');
    $any = ours(render(cfg([cls(U1, ['interface' => '', 'protocol' => 'udp', 'destination_port' => '5060'])])));
    check(count($any) === 1 && strpos($any[0], ' on ') === false, 'no interface chosen: one rule, on every interface');
    foreach (['lan,,opt1', '0', 'lan,0', ' ', 'lan opt1', "lan\n", "lan,opt1\n"] as $bad) {
        $none = ours(render(cfg([cls(U1, ['interface' => $bad])])));
        check(count($none) === 0 && strpos(implode(' ', $GLOBALS['logged']), '(interface)') !== false,
            'interface field ' . json_encode($bad) . ': no rule, never one on every interface, and the log says why');
    }
    $gone = render(cfg([cls(U1, ['interface' => 'opt9'])]));
    check(count(ours($gone)) === 1 && strpos(ours($gone)[0], '#') === 0,
        'an interface no longer there: the rule written commented out by OPNsense, not on every interface');

    /* IP versions and addresses */
    $both = ours(render(cfg([cls(U1, ['ipprotocol' => 'inet46'])])));
    check(count($both) === 2 && strpos($both[0], 'match in on igb1 inet ') === 0 &&
        strpos($both[1], 'match in on igb1 inet6 ') === 0, 'IPv4 and IPv6, no address: a rule for each');
    $v4 = ours(render(cfg([cls(U1, ['interface' => '', 'ipprotocol' => 'inet46', 'source_net' => '192.168.1.20'])])));
    check(count($v4) === 1 && strpos($v4[0], 'match in inet from {192.168.1.20} ') === 0,
        'IPv4 and IPv6 with an IPv4 source: the IPv4 rule only');
    $mixed = ours(render(cfg([cls(U1, ['ipprotocol' => 'inet46', 'source_net' => '192.168.1.20',
        'destination_net' => '2001:db8::5'])])));
    check(count($mixed) === 0 && strpos(implode(' ', $GLOBALS['logged']), '(family)') !== false,
        'an IPv4 source to an IPv6 destination: no rule (pfctl would refuse the whole rule set), and the log says why');
    check(count(ours(render(cfg([cls(U1, ['source_net' => '2001:db8::/64'])])))) === 0,
        'an IPv4 class with an IPv6 source: no rule');
    $pairs = ours(render(cfg([cls(U1, ['ipprotocol' => 'inet46', 'source_net' => '192.168.1.20,2001:db8::20'])])));
    check(count($pairs) === 2 && strpos($pairs[0], 'inet from {192.168.1.20}') !== false &&
        strpos($pairs[1], 'inet6 from {2001:db8::20}') !== false, 'one source of each version: a rule each, in its own version');
    $alias = ours(render(cfg([cls(U1, ['source_net' => 'phones'])])));
    check(count($alias) === 1 && strpos($alias[0], ' from $phones to ') !== false, 'an alias as source: its table, by name');
    $lan = ours(render(cfg([cls(U1, ['destination_net' => 'lan'])])));
    check(count($lan) === 1 && strpos($lan[0], ' to {(igb1:network)} ') !== false, 'an interface\'s network as destination');
    $self = ours(render(cfg([cls(U1, ['destination_net' => '(self)', 'protocol' => 'tcp', 'destination_port' => '443'])])));
    check(count($self) === 1 && strpos($self[0], ' to {(self)} port {443} ') !== false, 'the firewall itself as destination');
    foreach (['0', 'lan net', 'a"b'] as $bad) {
        check(count(ours(render(cfg([cls(U1, ['source_net' => $bad])])))) === 0 &&
            strpos(implode(' ', $GLOBALS['logged']), '(address)') !== false,
            'source ' . json_encode($bad) . ': no rule, never one from any address');
    }
    $anyto = ours(render(cfg([cls(U1, ['destination_net' => 'any,192.168.1.30'])])));
    check(count($anyto) === 1 && strpos($anyto[0], ' to {any} ') !== false, 'any among other destinations: any');

    /* protocols and ports */
    $tu = ours(render(cfg([cls(U1, ['protocol' => 'tcp/udp', 'destination_port' => '10000-20000'])])));
    check(count($tu) === 1 && strpos($tu[0], ' proto {tcp udp} ') !== false && strpos($tu[0], ' port {10000:20000} ') !== false,
        'TCP/UDP and a range: both protocols, the range as pf writes it');
    $sp = ours(render(cfg([cls(U1, ['protocol' => 'udp', 'source_port' => '3074'])])));
    check(count($sp) === 1 && strpos($sp[0], ' from {any} port {3074} to {any} ') !== false, 'a source port');
    $pa = ours(render(cfg([cls(U1, ['protocol' => 'udp', 'destination_port' => 'voip_ports'])])));
    check(count($pa) === 1 && strpos($pa[0], ' port $voip_ports ') !== false, 'an alias of ports');
    foreach (['any', ''] as $protocol) {
        check(count(ours(render(cfg([cls(U1, ['protocol' => $protocol, 'destination_port' => '5060'])])))) === 0 &&
            strpos(implode(' ', $GLOBALS['logged']), '(ports)') !== false,
            'a port with protocol ' . json_encode($protocol) . ': no rule (pfctl refuses a port without TCP or UDP)');
    }
    check(count(ours(render(cfg([cls(U1, ['protocol' => 'icmp'])])))) === 0, 'a protocol the model does not offer: no rule');
    $anyport = ours(render(cfg([cls(U1, ['destination_port' => 'any'])])));
    check(count($anyport) === 1 && strpos($anyport[0], ' port ') === false, 'port any, as the port field offers it: no port, any protocol');

    /* a port field from config.xml written by other means: only what OPNsense writes as a port into a
       line pfctl reads; of anything else no line at all, not even a comment */
    $broken = render(cfg([cls(U1, ['protocol' => 'udp', 'destination_port' => "5060\npass in quick all\n#"])]));
    check(count(ours($broken)) === 0 && strpos(implode("\n", $broken), 'pass in quick all') === false &&
        strpos(logged(), '(port)') !== false, 'a port holding a line break: no line of it written, and the log says why');
    $phones = render(cfg([cls(U1, ['protocol' => 'udp', 'destination_port' => 'phones'])]));
    check(count(ours($phones)) === 0 && strpos(implode("\n", $phones), '$phones') === false &&
        strpos(logged(), '(port)') !== false, 'an alias of addresses as a port: no rule (26.7 to 26.7.7 write port $phones)');
    foreach (['20000-10000', '20000:10000', '0', '65536', '05060', '5060 5061', '5060,5061', '{5060}', 'sip:https', 'SIP!'] as $bad) {
        check(count(ours(render(cfg([cls(U1, ['protocol' => 'tcp', 'destination_port' => $bad])])))) === 0 &&
            strpos(logged(), '(port)') !== false, 'port ' . json_encode($bad) . ': no rule, and the log says why');
    }
    foreach (['5060', '10000-20000', '10000:20000', '5060-5060', 'sip', 'https', 'voip_ports', " 5060\n"] as $good) {
        check(Marking::port($good) === trim($good), 'port ' . json_encode($good) . ': taken');
    }
    $sip = ours(render(cfg([cls(U1, ['protocol' => 'udp', 'destination_port' => 'sip'])])));
    check(count($sip) === 1 && pf_shape($sip[0]) && strpos($sip[0], ' port {') !== false, 'a port by its name: written');

    /* a class that narrows nothing would mark every connection: not written */
    foreach ([[], ['protocol' => 'tcp'], ['ipprotocol' => 'inet46'], ['destination_net' => 'any,192.168.1.30'],
        ['destination_port' => 'any'], ['source_net' => '']] as $fields) {
        check(count(ours(render(cfg([cls(U1, ['interface' => ''] + $fields)])))) === 0 &&
            strpos(logged(), '(everything)') !== false,
            'nothing narrowing it but ' . json_encode($fields) . ': no rule, and the log says why');
    }
    foreach ([['source_net' => '192.168.1.20'], ['destination_net' => 'lan'], ['protocol' => 'udp', 'source_port' => '3074'],
        ['protocol' => 'udp', 'destination_port' => '5060'], ['match_dscp' => '46']] as $fields) {
        check(count(ours(render(cfg([cls(U1, ['interface' => ''] + $fields)])))) === 1,
            'narrowed by ' . json_encode($fields) . ' alone: written');
    }

    /* DSCPs */
    $match = ours(render(cfg([cls(U1, ['match_dscp' => '10'])])));
    check(count($match) === 1 && substr_count($match[0], ' tos 0x28') === 1 && pf_shape($match[0]),
        'arriving with AF11: tos 0x28 matched, the mark set');
    check(count(ours(render(cfg([cls(U1, ['match_dscp' => '0'])])))) === 0 &&
        strpos(implode(' ', $GLOBALS['logged']), '(match)') !== false, 'matching DSCP 0: no rule (pf cannot match 0)');
    $zero = ours(render(cfg([cls(U1, ['dscp' => '0'])])));
    check(count($zero) === 1 && strpos($zero[0], 'scrub ( set-tos 0x00 )') !== false, 'Best Effort (0) set: set-tos 0x00');
    foreach (['8' => '0x20', '34' => '0x88', '56' => '0xe0', '63' => '0xfc'] as $dscp => $tos) {
        $r = ours(render(cfg([cls(U1, ['dscp' => (string)$dscp])])));
        check(count($r) === 1 && strpos($r[0], 'scrub ( set-tos ' . $tos . ' )') !== false, "DSCP $dscp: set-tos $tos");
    }
    foreach (['64', '-1', 'ef', ''] as $bad) {
        check(count(ours(render(cfg([cls(U1, ['dscp' => $bad])])))) === 0 &&
            strpos(implode(' ', $GLOBALS['logged']), '(dscp)') !== false, 'DSCP ' . json_encode($bad) . ': no rule');
    }

    /* the classes together */
    $order = ours(render(cfg([cls(U1, ['description' => 'Voice', 'sequence' => '10', 'dscp' => '46']),
        cls(U2, ['description' => 'Bulk', 'sequence' => '200', 'dscp' => '8']),
        cls(U3, ['description' => 'Video', 'sequence' => '50', 'dscp' => '34'])])));
    $names = array_map(function ($l) {
        return substr($l, strrpos($l, ': ') + 2);
    }, $order);
    check($names === ['Bulk', 'Video', 'Voice'], 'the highest sequence first, so the lowest is applied last and its DSCP kept: '
        . implode(', ', $names));
    $tie = ours(render(cfg([cls(U1, ['description' => 'First']), cls(U2, ['description' => 'Second'])])));
    check(strpos($tie[1] ?? '', 'First') !== false, 'the same sequence: the one first in the list applied last');
    $unread = array_map(function ($l) {
        return substr($l, strrpos($l, ': ') + 2);
    }, ours(render(cfg([cls(U1, ['description' => 'X', 'sequence' => 'x']),
        cls(U2, ['description' => 'Last', 'sequence' => '9999'])]))));
    check($unread === ['X', 'Last'], 'a sequence that cannot be read: applied first, so any other wins: ' . implode(', ', $unread));
    $off = ours(render(cfg([cls(U1, ['enabled' => '0']), cls(U2, ['description' => 'On'])])));
    check(count($off) === 1 && strpos($off[0], U2) !== false, 'a class switched off: no rule of its');
    $unflagged = cls(U1);
    unset($unflagged['enabled']);
    check(count(ours(render(cfg([$unflagged])))) === 1, 'a class with no Enabled element: on, the model\'s default');
    check(count(ours(render(cfg([cls('', ['description' => 'no id'])])))) === 0 &&
        strpos(implode(' ', $GLOBALS['logged']), '(id)') !== false, 'a class without a UUID: no rule');
    check(count(ours(render(cfg([cls(U1 . "\n")])))) === 0 && strpos(logged(), '(id)') !== false,
        'a UUID with a line break after it: no rule');
    check(count(ours(render(cfg(cls(U1))))) === 1, 'one class, as config.xml\'s array holds a single one: its rule');
    $nl = ours(render(cfg([cls(U1, ['description' => "two\nlines"])])));
    check(count($nl) === 1 && count(explode("\n", $nl[0])) === 1, 'a description with a new line: still one line');

    /* a backslash ending a line joins the next line to it in pfctl, a comment's too: a class whose
       description ends in one is not written, and the next class's rule is written whole */
    $bs = chr(92);
    foreach (['Voice ' . $bs, 'Voice' . $bs . '  ', 'Voice' . $bs . "\n", 'Voice' . $bs . "\r\n\t"] as $descr) {
        $lines = ours(render(cfg([cls(U1, ['description' => $descr, 'sequence' => '20', 'interface' => 'lan,opt1']),
            cls(U2, ['description' => 'Video', 'sequence' => '10'])])));
        check(count($lines) === 1 && strpos($lines[0], U2) !== false && strpos(logged(), '(description)') !== false,
            'description ' . json_encode($descr) . ': no rule of its, the next class written, and the log says why');
    }
    $inside = ours(render(cfg([cls(U1, ['description' => 'a' . $bs . 'b'])])));
    check(count($inside) === 1 && substr($inside[0], -3) === 'a' . $bs . 'b', 'a backslash inside a description: written');

    /* a rule refused: the reload goes on, the other classes with it */
    $refusing = new class extends \OPNsense\Firewall\Plugin {
        public function registerFilterRule($prio, $conf, $defaults = null, ...$more)
        {
            if (strpos($conf['descr'] ?? '', 'Refused') !== false) {
                throw new \RuntimeException('refused');
            }
            parent::registerFilterRule($prio, $conf, $defaults, ...$more);
        }
    };
    $kept = [];
    try {
        $kept = ours(render(cfg([cls(U1, ['description' => 'Refused', 'sequence' => '1']),
            cls(U2, ['description' => 'Kept', 'sequence' => '2'])]), null, $refusing));
        $threw = false;
    } catch (\Throwable $e) {
        $threw = true;
    }
    check(!$threw, 'a rule OPNsense refuses: the hook does not throw, so the reload goes on');
    check(count($kept) === 1 && strpos($kept[0], 'Kept') !== false && strpos(implode(' ', $GLOBALS['logged']), 'refused') !== false,
        'the other class still registered, and the refusal logged');

    /* every line written above passes pfctl's shape */
    $every = ours(render(cfg([cls(U1, ['interface' => 'lan,opt1', 'ipprotocol' => 'inet46', 'protocol' => 'tcp',
        'destination_port' => '443', 'match_dscp' => '46', 'source_net' => 'phones,192.168.1.0/24'])])));
    check(count($every) === 6, 'two interfaces, two sources, both versions: 6 rules (' . count($every) . ')');
    foreach ($every as $line) {
        check(pf_shape($line), "pfctl's shape: $line");
    }

    /*
     * The switch's places (Hardware): on an XGS 3300 with os-xgs-npu's switch tool, while a class has a
     * place, one rule sets every IPv4 connection's DSCP to 0, both ways, before every class's rule - so
     * that pf, keeping the last match rule's mark, leaves a DSCP on the classes' connections alone: the
     * switch queues every frame by its DSCP, whoever marked it.
     */
    Hardware::$tool = true;
    Hardware::$serial = 'X AMDA0202-0004 Y';
    $clearing = function ($lines) {
        return array_values(array_filter($lines, function ($l) {
            return strpos($l, 'label "trafficpriority-clear') !== false;
        }));
    };
    $mine = ours(render(cfg([cls(U1, ['description' => 'Voice', 'sequence' => '100']),
        cls(U2, ['description' => 'Video', 'sequence' => '200', 'dscp' => '34']),
        cls(U3, ['description' => 'Scavenger', 'sequence' => '10', 'dscp' => '8'])])));
    $clear = $clearing($mine);
    check(count($clear) === 1 && count($mine) === 4,
        'two places, EF and AF41: one rule setting DSCP 0, not one for each, and the three classes\' own: ' .
        json_encode($mine));
    check(($mine[0] ?? '') === ($clear[0] ?? null),
        'the rule setting DSCP 0 comes before the rule of every class, whose mark pf keeps: ' . json_encode($mine));
    $one = $clear[0] ?? '';
    $clear_shape = '/^match in inet from \{any\} to \{any\} scrub \( set-tos 0x00 \) label "trafficpriority-clear" ' .
        '# Traffic Priority: DSCP set to 0 on every IPv4 connection no class marks$/';
    /* the rule itself, its description (after " # ") aside */
    $rule = (string)strstr($one, ' # ', true);
    check(preg_match($clear_shape, $one) === 1 && strpos($rule, ' tos ') === false && strpos($rule, ' on ') === false &&
        strpos($rule, ' quick') === false && strpos($rule, 'state') === false && strpos($rule, 'route-to') === false &&
        strpos($rule, 'reply-to') === false,
        'the rule: every interface, IPv4, every connection - no DSCP to match - its DSCP set to 0, not quick: ' . $one);
    /* a third DSCP, and a class of IPv4 and IPv6: still the one rule, first, and IPv4's alone */
    $three = ours(render(cfg([cls(U1), cls(U2, ['dscp' => '34', 'ipprotocol' => 'inet46']),
        cls(U3, ['dscp' => '24'])])));
    check(count($clearing($three)) === 1 && ($three[0] ?? '') === $one && count(array_filter($three, function ($l) {
        return strpos($l, ' inet6 ') !== false && strpos($l, 'set-tos 0x00') !== false;
    })) === 0, 'three DSCPs and a class of both versions: the one rule, first, none for IPv6 - the switch picks out ' .
        'IPv4 alone: ' . json_encode($three));
    /* a class making no rule (Marking::problem()) takes no place; the next DSCP does, and the rule comes */
    $nothing = ours(render(cfg([cls(U1, ['interface' => '']), cls(U2, ['dscp' => '34', 'sequence' => '200'])])));
    check(count($nothing) === 2 && $nothing[0] === $one,
        'a class that narrows nothing - no rule - has no place; AF41 has, and the rule setting DSCP 0 comes first: ' .
        json_encode($nothing));
    /* no class with a place: no rule setting DSCP 0 */
    check(count(ours(render(cfg([cls(U1, ['interface' => ''])])))) === 0,
        'a class that makes no rule, alone: no place, and no rule setting DSCP 0 either');
    $none = ours(render(cfg([cls(U1, ['dscp' => '0']), cls(U2, ['ipprotocol' => 'inet6', 'dscp' => '34']),
        cls(U3, ['dscp' => '8'])])));
    check(count($none) === 3 && count($clearing($none)) === 0,
        'Best Effort, IPv6 alone and CS1: no place, so no rule setting DSCP 0 - the classes\' own alone: ' .
        json_encode($none));
    /* not the XGS 3300, or no switch tool: none */
    Hardware::$serial = 'X AMDA0201-0003 Y';
    check(count($clearing(ours(render(cfg([cls(U1)]))))) === 0,
        'the XGS 136: no rule setting DSCP 0 - the switch is not set there');
    Hardware::$serial = 'X AMDA0202-0004 Y';
    Hardware::$tool = false;
    check(count($clearing(ours(render(cfg([cls(U1)]))))) === 0, 'no os-xgs-npu switch tool: no rule setting DSCP 0');
    Hardware::$serial = null;
    /* the key that writes the mark */
    check(Marking::markKey() === ($hasScrub ? 'scrub' : 'dn'), "this OPNsense's key: " . Marking::markKey());
    check(Marking::markKey(['scrub' => 'parseScrub', 'dn' => 'parsePlain']) === 'scrub', 'a FilterRule with scrub: scrub');
    check(Marking::markKey(['dn' => 'parsePlain']) === 'dn', 'one with dn written as given only: dn');
    check(Marking::markKey(['dn' => 'parsePlain,dnpipe ']) === null && Marking::markKey([]) === null,
        'neither: none, so no rule rather than one pfctl refuses');
    check(Marking::rules(cls(U1), U1, null) === [] && Marking::rules(cls(U1), U1, 'tos') === [], 'no key: no rule');
    $keys = new class extends \OPNsense\Firewall\Plugin {
        public $seen = [];

        public function registerFilterRule($prio, $conf, $defaults = null, ...$more)
        {
            $this->seen[] = array_values(array_intersect(['scrub', 'dn'], array_keys($conf)));
            parent::registerFilterRule($prio, $conf, $defaults, ...$more);
        }
    };
    render(cfg([cls(U1)]), null, $keys);
    check($keys->seen === [[Marking::markKey()]], 'the hook writes the mark with markKey()\'s key: ' . json_encode($keys->seen));

    /*
     * Groups and users of os-useridentity, applications and categories of os-appcontrol (svc-2-12, top-08):
     * their tables - aliases of type External those plugins write, found here in config.xml - as a class's
     * source and destination, written by OPNsense's Rule as the aliases' macros; nothing while one side has
     * no table, never a rule widened to every source or destination. The same cases as
     * tools/test-sources.py gives sources.py, which the page and the switch read.
     */
    const G_STAFF = '7a1c2e30-5b6d-4e8f-9a0b-1c2d3e4f5a01';
    const U_ALICE = '7a1c2e30-5b6d-4e8f-9a0b-1c2d3e4f5a02';
    const U_BOB = '7a1c2e30-5b6d-4e8f-9a0b-1c2d3e4f5a03';
    const U_OFF = '7a1c2e30-5b6d-4e8f-9a0b-1c2d3e4f5a04';
    const U_UNAPPLIED = '7a1c2e30-5b6d-4e8f-9a0b-1c2d3e4f5a05';
    const U_STRANGER = '7a1c2e30-5b6d-4e8f-9a0b-1c2d3e4f5a06';
    const U_GONE = '7a1c2e30-5b6d-4e8f-9a0b-1c2d3e4f5a07';

    /* the aliases the other plugins wrote, as config.xml holds them - and as OPNsense's Alias model gives
       them to Rule, which writes an alias it knows as its macro */
    $aliasesGiven = [
        ['name' => 'uid_staff', 'type' => 'external', 'enabled' => '1', 'description' => 'User Identity: group Staff'],
        ['name' => 'uid_alice', 'type' => 'external', 'enabled' => '1', 'description' => 'User Identity: user alice'],
        ['name' => 'uid_bob', 'type' => 'external', 'enabled' => '0', 'description' => 'User Identity: user bob'],
        /* an alias of the name a row gives that the owner made: not User Identity's */
        ['name' => 'uid_stranger', 'type' => 'host', 'enabled' => '1', 'description' => 'my own list'],
        ['name' => 'appcontrol_Zoom', 'type' => 'external', 'enabled' => '1', 'description' => 'Application Control: Zoom'],
        ['name' => 'appcontrol_Teams', 'type' => 'external', 'enabled' => '1', 'description' => 'Application Control: Teams'],
        ['name' => 'appcontrol_YouTube', 'type' => 'external', 'enabled' => '0', 'description' => 'Application Control: YouTube'],
        ['name' => 'appcontrol_cat_VoIP', 'type' => 'external', 'enabled' => '1',
            'description' => 'Application Control: category VoIP'],
    ];
    \OPNsense\Firewall\Alias::$given = array_merge(\OPNsense\Firewall\Alias::$given, array_map(function ($a) {
        return ['name' => $a['name'], 'type' => $a['type'], 'content' => ''];
    }, $aliasesGiven));

    /* both plugins installed - their model files there - unless a case says otherwise (Sources::installed()) */
    const BOTH = ['identity' => true, 'appcontrol' => true];
    Sources::$installed = BOTH;

    /* the configuration with User Identity's and Application Control's settings and the aliases beside the
       classes; $identity / $classify '' leave that plugin's settings out, as where it was never set */
    function withTables($classes, $identity = '1', $classify = '1', $aliases = null)
    {
        global $aliasesGiven;
        $config = cfg($classes);
        $config['OPNsense']['Firewall'] = ['Alias' => ['aliases' => ['alias' => $aliases ?? $aliasesGiven]]];
        if ($identity !== '') {
            $config['OPNsense']['UserIdentity'] = [
                'general' => ['enabled' => $identity],
                'groups' => ['group' => [['@attributes' => ['uuid' => G_STAFF], 'enabled' => '1', 'name' => 'Staff',
                    'alias' => 'uid_staff']]],
                'users' => ['user' => [
                    ['@attributes' => ['uuid' => U_ALICE], 'enabled' => '1', 'name' => 'alice', 'alias' => 'uid_alice'],
                    ['@attributes' => ['uuid' => U_BOB], 'enabled' => '1', 'name' => 'bob', 'alias' => 'uid_bob'],
                    ['@attributes' => ['uuid' => U_OFF], 'enabled' => '0', 'name' => 'carol', 'alias' => 'uid_carol'],
                    ['@attributes' => ['uuid' => U_UNAPPLIED], 'enabled' => '1', 'name' => 'dave', 'alias' => 'uid_dave'],
                    ['@attributes' => ['uuid' => U_STRANGER], 'enabled' => '1', 'name' => 'erin', 'alias' => 'uid_stranger'],
                ]],
            ];
        }
        if ($classify !== '') {
            $config['OPNsense']['AppControl'] = ['general' => ['classify' => $classify]];
        }
        return $config;
    }

    $staff = ours(render(withTables([cls(U1, ['interface' => 'lan', 'users' => G_STAFF])])));
    $want = 'match in on igb1 inet from $uid_staff to {any} scrub ( set-tos 0xb8 ) label "trafficpriority-' . U1 .
        '" # Traffic Priority: Voice';
    check(($staff[0] ?? '') === $want && count($staff) === 1,
        "a group: its table the source, as OPNsense writes an alias:\n      want $want\n      got  " . json_encode($staff));
    $zoom = ours(render(withTables([cls(U1, ['interface' => '', 'application' => 'Zoom'])])));
    check(count($zoom) === 1 && strpos($zoom[0], 'match in inet from {any} to $appcontrol_Zoom scrub ( set-tos 0xb8 )') === 0,
        'an application alone, on every interface: its table the destination: ' . json_encode($zoom));
    $both = ours(render(withTables([cls(U1, ['users' => G_STAFF, 'application' => 'Zoom', 'protocol' => 'udp',
        'destination_port' => '8801'])])));
    check(count($both) === 1 && strpos($both[0], 'match in on igb1 inet proto udp from $uid_staff to $appcontrol_Zoom port {8801} ') === 0 &&
        pf_shape($both[0]), 'a group, an application and a port together: one rule, every condition of it: ' . json_encode($both));
    $four = ours(render(withTables([cls(U1, ['users' => G_STAFF . ',' . U_ALICE, 'application' => 'Zoom,Teams'])])));
    check(count($four) === 4 && count(array_unique($four)) === 4 && strpos(implode("\n", $four), 'from $uid_alice to $appcontrol_Teams') !== false,
        'two groups and users, two applications: a rule for each pair: ' . json_encode($four));
    $cat = ours(render(withTables([cls(U1, ['application' => 'Zoom', 'categories' => 'VoIP'])])));
    check(count($cat) === 2 && strpos($cat[1] ?? '', ' to $appcontrol_cat_VoIP ') !== false,
        'an application and a category: a rule to each table: ' . json_encode($cat));
    $v46 = ours(render(withTables([cls(U1, ['users' => U_ALICE, 'ipprotocol' => 'inet46'])])));
    check(count($v46) === 2 && strpos($v46[0], ' inet from $uid_alice ') !== false && strpos($v46[1], ' inet6 from $uid_alice ') !== false,
        'a table holds either version: IPv4 and IPv6, a rule each: ' . json_encode($v46));
    $twice = ours(render(withTables([cls(U1, ['users' => U_ALICE . ',' . strtoupper(U_ALICE)])])));
    check(count($twice) === 1, 'a user named twice: one table, one rule');
    foreach ($four as $line) {
        check(pf_shape($line), "pfctl's shape: $line");
    }

    /* no table on one side: no rule at all - and the log says why */
    /* User Identity's settings as its removal leaves them (P6): Enabled 1, the rows, and no alias of theirs */
    $leftByRemoval = withTables([cls(U1, ['users' => U_ALICE])], '1', '1', array_values(array_filter($aliasesGiven, function ($a) {
        return strpos($a['name'], 'uid_') !== 0;
    })));
    $cases = [
        'User Identity off' => [withTables([cls(U1, ['users' => U_ALICE])], '0'), 'groups and users now: identity-off'],
        'User Identity installed and never set - off, its default' => [withTables([cls(U1, ['users' => U_ALICE])], ''),
            'groups and users now: identity-off'],
        'User Identity removed, its settings left as its removal leaves them' => [$leftByRemoval,
            'groups and users now: no-identity', ['identity' => false, 'appcontrol' => true]],
        'User Identity not installed, its aliases still there' => [withTables([cls(U1, ['users' => U_ALICE])]),
            'groups and users now: no-identity', ['identity' => false, 'appcontrol' => true]],
        'a row switched off' => [withTables([cls(U1, ['users' => U_OFF])]), 'groups and users now: row-off'],
        'a row no longer there' => [withTables([cls(U1, ['users' => U_GONE])]), 'groups and users now: row-gone'],
        'a row not applied in User Identity yet' => [withTables([cls(U1, ['users' => U_UNAPPLIED])]), 'groups and users now: no-table'],
        'a row whose alias is the owner\'s' => [withTables([cls(U1, ['users' => U_STRANGER])]), 'groups and users now: not-its'],
        'a user\'s table switched off' => [withTables([cls(U1, ['users' => U_BOB])]), 'groups and users now: table-off'],
        'Application Control not installed, its settings and an alias of its left' => [withTables([cls(U1, ['application' => 'Zoom'])]),
            'applications and categories now: no-appcontrol', ['identity' => true, 'appcontrol' => false]],
        'Application Control not classifying' => [withTables([cls(U1, ['application' => 'Zoom'])], '1', '0'),
            'applications and categories now: appcontrol-off'],
        'an application without a table' => [withTables([cls(U1, ['application' => 'Netflix'])]),
            'applications and categories now: no-table'],
        'an application\'s table switched off' => [withTables([cls(U1, ['application' => 'YouTube'])]),
            'applications and categories now: table-off'],
        'a category named as an application' => [withTables([cls(U1, ['application' => 'VoIP'])]),
            'applications and categories now: no-table'],
        'an application named as a category' => [withTables([cls(U1, ['categories' => 'Zoom'])]),
            'applications and categories now: no-table'],
        'a user with a table, but no application with one' => [withTables([cls(U1, ['users' => U_ALICE, 'application' => 'Netflix'])]),
            'applications and categories now: no-table'],
    ];
    foreach ($cases as $what => $case) {
        Sources::$installed = $case[2] ?? BOTH;
        $lines = render($case[0]);
        Sources::$installed = BOTH;
        check(count(ours($lines)) === 0 && strpos(logged(), $case[1]) !== false,
            $what . ': no rule - none from every source or to every destination - and the log says why: ' . logged());
        /* the reload records that it left the class idle, in the rules file, by a line pf never reads */
        $want = '# match in inet from {any} to {any} label "trafficpriority-idle-' . U1 . '" # Traffic Priority: Voice - ' .
            'makes no rule: no table for its ' . $case[1];
        check(records($lines) === [$want], $what . ": the reload's record of the class left idle, commented out:\n" .
            "      want $want\n      got  " . json_encode(records($lines)));
    }
    $never = ours(render(withTables([cls(U1, ['interface' => '', 'application' => 'Zoom'])], '1', '')));
    check(count($never) === 1 && strpos($never[0], ' to $appcontrol_Zoom ') !== false,
        'Application Control installed and never set - classifying, its default - its table there: taken: ' . json_encode($never));
    $recorded = records(render(withTables([cls(U1, ['users' => U_GONE, 'description' => "Calls\nnow"])])));
    check(count($recorded) === 1 && count(explode("\n", $recorded[0])) === 1 && strpos($recorded[0], '# ') === 0 &&
        strpos($recorded[0], '# Traffic Priority: Calls now - makes no rule: ') !== false,
        'a record\'s description with a line break: still one line, a comment: ' . json_encode($recorded));
    check(records(render(withTables([cls(U1, ['users' => U_ALICE])]))) === [] &&
        records(render(withTables([cls(U1, ['users' => U_GONE, 'enabled' => '0'])]))) === [] &&
        records(render(cfg([cls(U1, ['users' => U_GONE])], '0'))) === [],
        'no record for a class with its tables, for one switched off, or with Traffic Priority off');
    $part = ours(render(withTables([cls(U1, ['users' => U_ALICE . ',' . U_OFF . ',' . U_GONE, 'application' => 'Zoom,Netflix'])])));
    check(count($part) === 1 && strpos($part[0], 'from $uid_alice to $appcontrol_Zoom') !== false,
        'of several, the ones with a table: one rule for them: ' . json_encode($part));
    $idleAll = render(withTables([cls(U1, ['users' => U_ALICE]), cls(U2, ['description' => 'Port', 'users' => U_GONE])], '0'));
    check(count(ours($idleAll)) === 0 && count(array_filter($idleAll, function ($l) {
        return strpos($l, '#') !== 0 && (strpos($l, ' from any ') !== false || strpos($l, 'from {any}') !== false);
    })) === 0 && count(records($idleAll)) === 2,
        'no table for any of them: not one rule of the classes, none from any pf reads - their two records commented out');

    /* the model's refusals, written by other means: no rule */
    foreach ([
        ['users' => U_ALICE, 'source_net' => '192.0.2.10', 'interface' => '', 'why' => '(sources)'],
        ['application' => 'Zoom', 'destination_net' => '198.51.100.0/24', 'why' => '(destinations)'],
        ['users' => 'not-a-uuid', 'why' => '(users)'],
        ['application' => "Zoom\npass in quick all", 'why' => '(application)'],
        ['categories' => "Vo\nIP", 'why' => '(application)'],
    ] as $fields) {
        $why = $fields['why'];
        unset($fields['why']);
        $lines = render(withTables([cls(U1, $fields)]));
        check(count(ours($lines)) === 0 && strpos(logged(), $why) !== false && strpos(implode("\n", $lines), 'pass in quick all') === false &&
            records($lines) === [], json_encode($fields) . ': no rule, no record of a class left idle, and the log says ' . $why);
    }
    /* tables alone narrow a class; a name that could break a line never reaches the rules file */
    check(count(ours(render(withTables([cls(U1, ['interface' => '', 'users' => U_ALICE])])))) === 1,
        'a user alone, on every interface: written - the table narrows it');
    $odd = $aliasesGiven;
    $odd[] = ['name' => "appcontrol_Bad\nname", 'type' => 'external', 'enabled' => '1', 'description' => 'Application Control: Bad'];
    check(count(ours(render(withTables([cls(U1, ['application' => 'Bad'])], '1', '1', $odd)))) === 0 &&
        strpos(logged(), 'no-table') !== false, 'an alias named with a line break: no table, no rule');
    $long = 'uid_' . str_repeat('x', 28);
    $longConfig = ['OPNsense' => [
        'UserIdentity' => ['general' => ['enabled' => '1'], 'users' => ['user' => ['@attributes' => ['uuid' => U_ALICE],
            'enabled' => '1', 'name' => 'alice', 'alias' => $long]]],
        'Firewall' => ['Alias' => ['aliases' => ['alias' => ['name' => $long, 'type' => 'external', 'enabled' => '1',
            'description' => 'User Identity: user alice']]]]]];
    $found = Sources::resolveIn(['users' => U_ALICE], $longConfig);
    check($found['from'] === [] && ($found['items'][0]['why'] ?? '') === 'not-its',
        'an alias name of 32 characters, one row and one alias as config.xml\'s array holds them alone: not taken, as pf could ' .
        'not hold it: ' . json_encode($found));
    $ownConfig = ['OPNsense' => [
        'UserIdentity' => ['general' => ['enabled' => '1'], 'users' => ['user' => ['@attributes' => ['uuid' => U_ALICE],
            'enabled' => '1', 'name' => 'alice', 'alias' => 'uid_alice']]],
        'Firewall' => ['Alias' => ['aliases' => ['alias' => ['name' => 'uid_alice', 'type' => 'external', 'enabled' => '1',
            'description' => 'my own list']]]]]];
    $found = Sources::resolveIn(['users' => U_ALICE], $ownConfig);
    check($found['from'] === [] && ($found['items'][0]['why'] ?? '') === 'not-its',
        'an External alias of the row\'s name, described as the owner\'s and not as User Identity\'s: not taken: ' .
        json_encode($found));
    /* config.inc's parser reads a row's <alias> as a list of one, alias being one of its list tags (for
       Firewall: Aliases): the lab on the second XGS 3300 found every group and user without a table so */
    $parsedConfig = ['OPNsense' => [
        'UserIdentity' => ['general' => ['enabled' => '1'],
            'groups' => ['group' => ['@attributes' => ['uuid' => G_STAFF], 'enabled' => '1', 'name' => 'Staff',
                'alias' => ['uid_staff']]],
            'users' => ['user' => [
                ['@attributes' => ['uuid' => U_ALICE], 'enabled' => '1', 'name' => 'alice', 'alias' => ['uid_alice']],
                ['@attributes' => ['uuid' => U_BOB], 'enabled' => '1', 'name' => 'bob', 'alias' => ['uid_bob']]]]],
        'Firewall' => ['Alias' => ['aliases' => ['alias' => [
            ['name' => 'uid_staff', 'type' => 'external', 'enabled' => '1', 'description' => 'User Identity: group Staff'],
            ['name' => 'uid_alice', 'type' => 'external', 'enabled' => '1', 'description' => 'User Identity: user alice'],
            ['name' => 'uid_bob', 'type' => 'external', 'enabled' => '1', 'description' => 'User Identity: user bob']]]]]]];
    $found = Sources::resolveIn(['users' => G_STAFF . ',' . U_ALICE], $parsedConfig);
    check($found['from'] === ['uid_staff', 'uid_alice'] && ($found['items'][0]['why'] ?? 'x') === '' &&
        ($found['items'][1]['why'] ?? 'x') === '',
        'a row\'s alias as config.inc parses it, a list of one: its table taken, for a group and a user: ' . json_encode($found));
    check(Marking::rules(cls(U1, ['users' => U_ALICE]), U1, Marking::markKey()) === [] &&
        Marking::rules(cls(U1, ['users' => U_ALICE]), U1, Marking::markKey(), ['from' => ["uid_a\nb"], 'to' => null]) === [],
        'rules(): no tables given, or one no table could be named: no rule');

    /* the switch: a class with users keeps its place whatever the tables are - the rule setting DSCP 0 is
       written while it has one, so the switch's entry, set by Apply, never meets an unmarked DSCP */
    Hardware::$tool = true;
    Hardware::$serial = 'X AMDA0202-0004 Y';
    $placed = render(withTables([cls(U1, ['users' => U_ALICE])], '0'));
    check(count(array_filter($placed, function ($l) {
        return strpos($l, 'label "trafficpriority-clear"') !== false;
    })) === 1 && count(ours($placed)) === 1 && count(records($placed)) === 1,
        'a class of users with no table now: the rule setting DSCP 0 alone - its place kept - and the record of it, for apply.py');
    /* the review's P1: a class with no table and something else wrong with it - a source port no rule could
       hold, written by other means - has no place: neither the hook gives it one nor its record is written,
       so apply.py, which takes the idle classes from the records, gives the next classes 7 and 6 too */
    $p1 = [cls(U1, ['description' => 'Calls', 'sequence' => '10', 'users' => U_GONE, 'source_port' => '5o6O']),
        cls(U2, ['description' => 'Games', 'sequence' => '20', 'protocol' => 'udp', 'destination_port' => '3074', 'dscp' => '34']),
        cls(U3, ['description' => 'Video', 'sequence' => '30', 'protocol' => 'udp', 'destination_port' => '8801', 'dscp' => '26'])];
    $lines = render(withTables($p1));
    $byUuid = [];
    foreach ($p1 as $c) {
        $byUuid[$c['@attributes']['uuid']] = $c;
    }
    check(Hardware::places($byUuid) === [U1 => 'rule', U2 => 'hardware', U3 => 'hardware'] && Hardware::dscps($byUuid) === [34, 26] &&
        records($lines) === [] && count(ours($lines)) === 3 && strpos(ours($lines)[0], 'trafficpriority-clear') !== false &&
        strpos(logged(), 'class "Calls" makes no rule (port)') !== false,
        'P1: Calls - no table, and a source port no rule could hold - no place and no record; Games and Video placed, 34 and 26: ' .
        json_encode([Hardware::places($byUuid), records($lines), ours($lines)]));
    $p1[0]['source_port'] = '';
    $byUuid[U1] = $p1[0];
    $lines = render(withTables($p1));
    check(Hardware::places($byUuid) === [U1 => 'hardware', U2 => 'hardware', U3 => 'third'] && count(records($lines)) === 1 &&
        strpos(records($lines)[0], 'trafficpriority-idle-' . U1) !== false,
        'P1 with nothing else wrong: Calls idle keeps its place, 46 first, Video third - and its record written: ' .
        json_encode([Hardware::places($byUuid), records($lines)]));
    Hardware::$tool = false;
    Hardware::$serial = null;

    echo ($failed ? "$failed of $checks checks failed\n" : "$checks checks passed\n");
    exit($failed ? 1 : 0);
}
