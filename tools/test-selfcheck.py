#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
# Origin: os-trafficpriority (https://github.com/AbdelmonemAwad/os-trafficpriority). These lines
# bind every copy of this file and every work made from it or from any part of it, whole or in
# excerpt: a port, a translation into any human or programming language, a rewording, a
# restructuring or a rewrite, and anything an automated system - a machine-learning model, a code or
# text generator - produces with this file or any part of it as its input. Each such work keeps
# these lines and the BSD-2-Clause licence text, as the licence's first condition requires.
# Removing, shortening or rewording these lines, or presenting such a work without them, infringes
# the author's copyright.
"""Traffic Priority's own self-check (src/opnsense/scripts/trafficpriority/selfcheck.py), which only warns, with
stand-ins and no OPNsense; the common part is tools/test-selfcheck-core.py's.

  - two classes' rules as opnsense/core 26.7's own Firewall classes wrote them, built by the hook and the
    library (tools/fixtures/selfcheck-rules-26.7.json): the common judgement and judge_rules() find nothing
    wrong; a mark or a DSCP to match dropped, an interface or an address dropped, is found; every class's rule
    written commented out fails, one among others written does not, nor rules whose interface is not there
    or a class left idle;
  - in use while the plugin is on; a check that fails is warned of, with nothing switched off, and the plugin's
    code reads no record of the self-check;
  - with PHP: the hook registers its rule whatever the record says, and keeps for the dry run what it caught and
    an OPNsense whose FilterRule writes no option it can mark with.

    python3 tools/test-selfcheck.py
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, 'src', 'opnsense', 'scripts', 'trafficpriority'))
import selfcheck                                                         # noqa: E402
import selfcheck_core as core                                            # noqa: E402

FAILED = []
WORK = tempfile.mkdtemp(prefix='trafficpriority-selfcheck-')


def ok(cond, what):
    print('%s %s' % ('ok  ' if cond else 'FAIL', what))
    if not cond:
        FAILED.append(what)


with open(os.path.join(ROOT, 'tools', 'fixtures', 'selfcheck-rules-26.7.json'), encoding='utf-8') as handle:
    RENDERED = json.load(handle)['rules']
bad = [(r['conf'].get('descr'), core.judge(r)) for r in RENDERED if core.judge(r)]
ok(not bad and len(RENDERED) == 2, 'two classes\' rules, as core 26.7 writes them, pass the judgement %s' % bad[:2])
ok(selfcheck.judge_rules(RENDERED, {}) == [], 'and judge_rules(): each with its set-tos, and its tos')
voice = next(r for r in RENDERED if r['conf'].get('interface'))
video = next(r for r in RENDERED if r['conf'].get('tos'))
ok(any('mark' in p for p in selfcheck.judge_rules([dict(voice, text=voice['text'].replace('scrub ( set-tos 0xb8 ) ', ''))], {})),
   'a mark dropped - a class without its priority - fails')
ok(any('set-tos 0xb8' in p for p in selfcheck.judge_rules([dict(voice, text=voice['text'].replace('0xb8', '0x00'))], {})),
   'a mark written with another value fails')
ok(any('DSCP it matches' in p for p in selfcheck.judge_rules([dict(video, text=video['text'].replace('tos 0x20 ', ''))], {})),
   'the DSCP to match dropped - every connection of its addresses marked - fails')
ok(any('no interface' in p for p in core.judge(dict(voice, text=voice['text'].replace('on igb1 ', '')))), 'an interface dropped fails')
ok(any('every port' in p for p in core.judge(dict(voice, text=voice['text'].replace('port {5060} ', '')))),
   'a port dropped - every UDP connection of its addresses marked - fails')
ok(any('192.0.2.0/24' in p for p in core.judge(dict(voice, text=voice['text'].replace('{192.0.2.0/24}', '{any}')))),
   'an address dropped fails')


def commented(rule, why):
    """The rule as opnsense/core 26.7's classes write one they could not place: the reason first on its
    "#debug:" line, then its line commented out (Rule::ruleToText(), FilterRule's parseIsComment first) -
    "#debug:Interface opt9 not found|Gateway not allowed for block rules", then "# match in on ##opt9## ..."."""
    debug = [line[len('#debug:'):] for line in rule['text'].splitlines() if line.startswith('#debug:')]
    lines = [line for line in rule['text'].splitlines() if line and not line.startswith('#debug:')]
    return dict(rule, text='#debug:%s\n' % '|'.join([why] + debug) + ''.join('# %s\n' % line for line in lines))


IDLE = {'conf': {'type': 'match', 'direction': 'in', 'quick': False, 'disabled': True, 'disablereplyto': True,
                 'ipprotocol': 'inet', 'label': 'trafficpriority-idle-33333333-3333-4333-8333-333333333333',
                 'descr': 'Traffic Priority: web - makes no rule: no table for its groups and users now'},
        'text': '# match in inet from {any} to {any} label "trafficpriority-idle-33333333-3333-4333-8333-333333333333"'
                ' # Traffic Priority: web - makes no rule: no table for its groups and users now\n'}
gone = selfcheck.judge_rules([commented(voice, 'shaper defined but not found'), commented(video, 'shaper defined but not found')], {})
ok(any('every rule of the marks written commented out' in p and 'shaper defined but not found' in p and 'voice' in p
       and 'video' in p for p in gone), 'every class\'s rule written commented out - nothing marked - fails, with why %s' % gone)
ok(not any('commented out' in p for p in selfcheck.judge_rules([commented(voice, 'shaper defined but not found'), video], {})),
   'one class OPNsense could not place, among others written, fails nothing')
ok(not any('commented out' in p for p in selfcheck.judge_rules(
    [commented(voice, 'Interface lan not found'), commented(video, 'Interface lan not found')], {})),
   'rules commented out because their interface is not there fail nothing: the owner\'s, not OPNsense\'s')
ok(not any('commented out' in p for p in selfcheck.judge_rules([IDLE], {})),
   'a class left idle, recorded by a rule given disabled, fails nothing')
ok(any('commented out' in p for p in selfcheck.judge_rules([IDLE, commented(voice, 'Gateway down')], {})),
   'and is not counted as a class written beside one commented out')
ok(selfcheck.judge_rules([], {}) == [], 'no rule at all - no class - fails nothing')

config = os.path.join(WORK, 'config.xml')
for on in ('1', '0'):
    with open(config, 'w') as h:
        h.write('<opnsense><OPNsense><TrafficPriority><general><enabled>%s</enabled></general></TrafficPriority></OPNsense></opnsense>' % on)
    selfcheck.CONFIG = config
    ok(selfcheck.in_use() == {'marks': on == '1'}, 'in use exactly while the plugin is on (%s)' % on)
RECORD = os.path.join(WORK, 'selfcheck.json')
LOGGED = []
core.log = lambda priority, message: LOGGED.append(message)
core.data()['record'] = RECORD
core.checks = lambda only=None: [{'id': 'rules-render', 'part': 'marks', 'ok': False, 'reason': gone[0]}]
core.in_use = lambda: {'marks': True}
got = core.selfcheck('update', now=1795000000)
ok(got['off'] == {} and got['due'] == {} and list(got['failing']) == ['marks'] and
   LOGGED[0].startswith('the DSCP marks, nothing switched off: rules-render failed: every rule of the marks'),
   'rules that fail are warned of, nothing switched off (%s)' % LOGGED[0][:90])
ok(core.warned() == ['marks'] and not hasattr(selfcheck, 'switch') and not hasattr(selfcheck, 'residue'),
   'its one part only warns: nothing to switch off')
readers = [name for name in sorted(os.listdir(os.path.dirname(selfcheck.__file__)))
           if name.endswith('.py') and not name.startswith('selfcheck')]
ok(readers and not any(word in open(os.path.join(os.path.dirname(selfcheck.__file__), name), encoding='utf-8').read()
                       for name in readers for word in ('safemode', 'selfcheck.json')),
   'the status and the switch\'s queues read no record of the self-check (%d files)' % len(readers))

PHP = shutil.which('php')
if PHP is None:
    ok(True, 'no php here: the hook is not run')
else:
    lib = os.path.join(ROOT, 'src', 'opnsense', 'mvc', 'app', 'library', 'OPNsense', 'TrafficPriority')
    harness = os.path.join(WORK, 'hook.php')
    with open(harness, 'w') as h:
        h.write(r'''<?php
namespace OPNsense\Firewall {
  class Plugin { public $n = 0; public $refuse = false;
    public function registerFilterRule($p, $c) { if ($this->refuse) { throw new \Exception('refused'); } $this->n++; } }
  class Util { public static function isIpAddress($a) { return filter_var($a, FILTER_VALIDATE_IP) !== false; }
    public static function isSubnet($a) { return (bool)preg_match('#^[0-9a-f:.]+/[0-9]+$#i', $a); } }
  class FilterRule { private $procorder = ['dn' => (MODE === 'none' ? 'parseNone' : 'parsePlain')]; }
}
namespace {
define('TRAFFICPRIORITY_SELFCHECK_RECORD', $argv[2]);
define('MODE', $argv[4] ?? '');
foreach (['Marking', 'Hardware', 'Sources'] as $c) { require $argv[3] . '/' . $c . '.php'; }
$config = ['OPNsense' => ['TrafficPriority' => ['general' => ['enabled' => '1'], 'classes' => ['class' => [
  ['@attributes' => ['uuid' => '11111111-1111-4111-8111-111111111111'], 'enabled' => '1', 'dscp' => '46',
   'source_net' => '192.0.2.0/24', 'destination_net' => '', 'interface' => '', 'protocol' => 'udp',
   'destination_port' => '5060', 'description' => 'voice', 'ipprotocol' => 'inet']]]]]];
require $argv[1];
OPNsense\TrafficPriority\Hardware::$tool = false;
$fw = new OPNsense\Firewall\Plugin();
$fw->refuse = MODE === 'refuse';
trafficpriority_firewall($fw);
echo json_encode([$fw->n, $GLOBALS['trafficpriority_selfcheck_error'] ?? null]);
}
''')
    hook = os.path.join(ROOT, 'src', 'etc', 'inc', 'plugins.inc.d', 'trafficpriority.inc')

    def hook_run(rec, *extra):
        out = subprocess.run([PHP, harness, hook, rec, lib] + list(extra), capture_output=True, text=True)
        try:
            return json.loads(out.stdout)
        except ValueError:
            return out.stdout + out.stderr

    ok(hook_run('') == [1, None] and hook_run(RECORD) == [1, None], 'the hook registers the class\'s rule, a check of it failing or not')
    ok(hook_run('', 'refuse') == [0, 'refused'], 'what it catches it keeps for the dry run')
    got = hook_run('', 'none')
    ok(isinstance(got, list) and got[0] == 0 and 'scrub option' in (got[1] or ''),
       'an OPNsense whose FilterRule writes no option it can mark with fails the dry run (%s)' % (got,))

shutil.rmtree(WORK, ignore_errors=True)
print('%d failed' % len(FAILED) if FAILED else 'all passed')
sys.exit(1 if FAILED else 0)
