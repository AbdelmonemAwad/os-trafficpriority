#!/usr/local/bin/python3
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
"""Traffic Priority's self-check: what is its own. The common part - when it runs, the contract read on this
firewall, the firewall hook's dry run, the record, the warning - is selfcheck_core.py, written here by
os-xgs-npu's tools/selfcheck/generate.py from selfcheck.json (os-xgs-npu's docs/selfcheck.md).

    selfcheck.py [--after boot|update|install|recheck] [--wait] [--status]

THE PART. "marks": the match rules plugins.inc.d/trafficpriority.inc registers - each class's set-tos, and
the clearing of every IPv4 connection's DSCP while a class has a place in the switch - and with them the
switch's queues apply.py gives the classes, which follow the rules file (hardware.py). It only warns: a check
that fails is an error line in the system log and a line in OPNsense's status, and the marks and the queues
stay as they are.

ITS CHECKS, beside the common ones (opnsense-marks, rules-render):
  judge_rules   the dry run's rules beyond the common judgement: each written with the set-tos it was given,
                and with the DSCP it matches (tos) - a mark dropped is a class without its priority, a match
                dropped a class that marks every connection of its addresses - and not every one of them
                written commented out (unwritten()), which marks nothing. The hook itself fails the dry
                run where OPNsense's FilterRule writes no option it can mark with (Marking::markKey()).

Never fails its caller: prints one JSON object and exits 0 (selfcheck_core.main()).
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import selfcheck_core as core                                            # noqa: E402

CONFIG = '/conf/config.xml'
SET_TOS = re.compile(r'set-tos\s+(0x[0-9a-fA-F]+|\d+)')


def unwritten(rules):
    """[a reason] where OPNsense wrote every rule of the marks commented out, else []. A line written so
    (Rule::ruleToText(), after a "#debug:" line of its reasons) marks nothing, and judge_rules() does not look
    at it; the common unplaced() counts block rules only, and the marks have none. One left out among others
    written is a class of the owner's OPNsense could not place, and fails nothing. A rule given disabled is
    not counted - a class left idle, which the hook records so on purpose (Marking::idleRecord()) - nor a line
    commented out because its interface is not there (selfcheck_core.NOT_THERE)."""
    counted, written, why, descr = 0, False, [], []
    for rule in rules:
        conf = rule.get('conf') if isinstance(rule.get('conf'), dict) else {}
        # given disabled as Rule.php reads it, by PHP's empty(): '0' is not
        if bool(conf.get('disabled')) and conf.get('disabled') != '0':
            continue
        lines = [line.strip() for line in str(rule.get('text') or '').splitlines() if line.strip()]
        mine, reasons, debug = False, [], []
        for line in lines:
            if line.startswith('#debug:'):
                debug = [r.strip() for r in line[len('#debug:'):].split('|') if r.strip()]
                continue
            if not line.startswith('#'):
                mine = True
            elif not any(core.NOT_THERE.match(r) for r in debug):
                reasons.extend(debug or ['no reason given'])
            debug = []
        if mine:
            written = True
        elif reasons or not lines:
            counted += 1
            descr.append(str(conf.get('descr') or '?'))
            why.extend(reasons or ['nothing written'])
    if written or not counted:
        return []
    return ['every rule of the marks written commented out, marking nothing (%s): %s' % (
        core.named(dict.fromkeys(why)), core.named(descr))]


def judge_rules(rules, dry):
    out = unwritten(rules)
    for rule in rules:
        conf = rule.get('conf') or {}
        lines = [line for line in str(rule.get('text') or '').splitlines() if line and not line.lstrip().startswith('#')]
        if not lines:
            continue
        descr = conf.get('descr') or '?'
        for key in ('scrub', 'dn'):
            mark = SET_TOS.search(str(conf.get(key) or ''))
            if mark and not all(re.search(r'set-tos\s+%s\b' % re.escape(mark.group(1)), line) for line in lines):
                out.append('%s: written without its mark (set-tos %s)' % (descr, mark.group(1)))
        if conf.get('tos') and not all(re.search(r'\btos\s+%s\b' % re.escape(str(conf['tos'])), line) for line in lines):
            out.append('%s: written without the DSCP it matches (tos %s)' % (descr, conf['tos']))
    return out


def in_use():
    said = core.config(CONFIG).findtext('OPNsense/TrafficPriority/general/enabled')
    return {'marks': (said or '0').strip() == '1'}


if __name__ == '__main__':
    sys.exit(core.main(sys.argv[1:], sys.modules[__name__]))
