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
"""The page's script (index.volt), run under node with a stand-in for jQuery and OPNsense's page helpers, as
os-blocklists' tools/test-page.py runs its own - the groups and users, applications and categories above
all (2026-11-20): the Applied tab's Their tables column drawn from status.py's items - each one's table and
what pf holds in it, or why it has none - the In pf column of a class with no table on one side, the
switch queue of one that keeps its place meanwhile, the model's new refusals worded, and the lines that say
os-useridentity or os-appcontrol is not installed. The card of the switch's queues, for each thing the last
Apply, os-xgs-npu's switch tool or the switch read again can say. Then what the dialog's help tells the
owner (texts()).
The template's texts are put in as their English msgids. No OPNsense, no browser:

    python3 tools/test-page.py

node is needed (GitHub's runners have it); without it this says so and fails.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
VOLT = os.path.join(ROOT, 'src', 'opnsense', 'mvc', 'app', 'views', 'OPNsense', 'TrafficPriority', 'index.volt')
FORM = os.path.join(ROOT, 'src', 'opnsense', 'mvc', 'app', 'controllers', 'OPNsense', 'TrafficPriority', 'forms',
                    'dialogClass.xml')
LANG = re.compile(r"\{\{\s*lang\._\('((?:[^'\\]|\\.)*)'\)\s*\}\}")

# jQuery, OPNsense's page helpers and the DOM, as far as the page's script uses them: elements by id, made
# from a tag, with their text, class and children, shown or hidden; what each grid and request was given
# recorded in R
HARNESS = r'''
const R = {grids: {}, gets: {}, requests: [], timers: 0};
const registry = {};
function decode(v) {
    return String(v).replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#039;/g, "'").replace(/&amp;/g, '&');
}
class El {
    constructor(tag, id) { this.tag = tag; this.id = id || null; this.cls = ''; this.attrs = {};
        this.textValue = null; this.children = []; this.shown = true; }
    getText() { return (this.textValue || '') + this.children.map(c => c.getText()).join(''); }
}
function byId(id) { if (!registry[id]) { registry[id] = new El('div', id); } return registry[id]; }
function make(html) {
    const el = new El((html.match(/^<(\w+)/) || [])[1] || 'div');
    const cls = html.match(/class="([^"]*)"/);
    if (cls) { el.cls = cls[1]; }
    return el;
}
class Q {
    constructor(els) { this.els = els; }
    each(fn) { this.els.forEach(fn); return this; }
    empty() { return this.each(e => { e.children = []; e.textValue = null; }); }
    append(x) { return this.each(e => { (x instanceof Q ? x.els : [x]).forEach(c => e.children.push(c)); }); }
    addClass(c) { return this.each(e => { e.cls = (e.cls + ' ' + c).trim(); }); }
    hasClass(c) { return this.els.some(e => (' ' + e.cls + ' ').indexOf(' ' + c + ' ') >= 0); }
    attr(name) { return this.els.length ? this.els[0].attrs[name] : undefined; }
    text(v) {
        if (v === undefined) { return this.els.map(e => e.getText()).join(''); }
        return this.each(e => { e.textValue = String(v); e.children = []; });
    }
    html(v) {
        if (v === undefined) { return this.els.length ? this.els[0].textValue : ''; }
        return this.each(e => { e.textValue = decode(v); e.children = []; });
    }
    toggle(show) { return this.each(e => { e.shown = show === undefined ? !e.shown : !!show; }); }
    show() { return this.toggle(true); }
    hide() { return this.toggle(false); }
    click(fn) { return this.on('click', fn); }
    on() { return this; }
    tab() { return this; }
    selectpicker() { return this; }
    replaceInputWithSelector() { return this; }
    bootgrid() { return this.each(e => { R.requests.push('reload ' + e.id); }); }
    UIBootgrid(options) { return this.each(e => { R.grids[e.id] = options; }); }
    SimpleActionButton(options) { R.apply = options; return this; }
}
function $(x) {
    if (x instanceof El) { return new Q([x]); }
    if (x === document) { return {ready: fn => fn()}; }
    if (typeof x === 'string' && /^#[\w-]+$/.test(x)) { return new Q([byId(x.slice(1))]); }
    if (typeof x === 'string' && x[0] === '#') { return new Q(x.split(/,\s*/).map(s => byId(s.slice(1)))); }
    if (typeof x === 'string' && x[0] === '<') { return new Q([make(x)]); }
    return new Q([]);
}
$.each = function (list, fn) { (list || []).forEach((v, i) => fn(i, v)); };
const document = {};
const window = {location: {hash: ''}};
const history = {pushState() {}};
function setTimeout() { R.timers++; return R.timers; }
function clearTimeout() {}
function ajaxGet(url, data, cb) { R.requests.push('get ' + url); R.gets[url] = cb; }
function mapDataToFormUI(map) { R.forms = map; return {done: fn => fn()}; }
function saveFormToEndpoint(url, form, cb) { R.requests.push('save ' + form); cb(); }
'''

TESTS = r'''
const out = {};
const f = R.grids['grid-applied'].options.formatters;
const alice = {kind: 'user', key: 'u', name: 'alice', table: 'uid_alice', why: '', count: 1};
const staff = {kind: 'group', key: 'g', name: 'Staff', table: 'uid_staff', why: '', count: 1234};
const zoom = {kind: 'application', key: 'Zoom', name: 'Zoom', table: 'appcontrol_Zoom', why: '', count: null};
const netflix = {kind: 'application', key: 'Netflix', name: 'Netflix', table: '', why: 'no-table', count: null};
const voip = {kind: 'category', key: 'VoIP', name: 'VoIP', table: '', why: 'appcontrol-off', count: null};
const odd = {kind: 'user', key: 'x', name: 'x', table: '', why: 'something new', count: null};
out.tables = f.tables({id: 'tables'}, {tables: [alice, staff, zoom, netflix, voip, odd]});
out.tablesNone = f.tables({id: 'tables'}, {tables: []});
out.tablesMissing = f.tables({id: 'tables'}, {});
out.inpfUsers = f.inpf({id: 'rules'}, {enabled: true, problem: '', idle: 'users', rules: 0});
out.inpfApps = f.inpf({id: 'rules'}, {enabled: true, problem: '', idle: 'apps', rules: 0});
out.inpfProblem = f.inpf({id: 'rules'}, {enabled: true, problem: 'sources', idle: 'users', rules: 0});
out.inpfProblems = ['users', 'application', 'destinations'].map(p => f.inpf({id: 'rules'}, {enabled: true, problem: p, rules: 0}));
out.inpfHeld = f.inpf({id: 'rules'}, {enabled: true, problem: '', idle: '', rules: 2});
/* the review's PG1: pf holds the class's rules from the last reload, and config.xml as saved since makes none */
out.inpfHeldIdle = f.inpf({id: 'rules'}, {enabled: true, problem: '', idle: 'users', rules: 3, written: 3, states: 12});
out.inpfHeldProblem = f.inpf({id: 'rules'}, {enabled: true, problem: 'sources', idle: 'users', rules: 2, written: 2});
out.inpfHeldApps = f.inpf({id: 'rules'}, {enabled: true, problem: '', idle: 'apps', rules: 4, written: 4, not_placed: 1});
out.inpfWrittenIdle = f.inpf({id: 'rules'}, {enabled: true, problem: '', idle: 'users', rules: 0, written: 2});
/* pf, or the status script, could not be asked */
out.inpfUnknown = f.inpf({id: 'rules'}, {enabled: true, known: false, problem: '', idle: '', rules: 0, written: 2});
out.inpfUnknownOff = f.inpf({id: 'rules'}, {enabled: false, known: false, rules: 0});
out.numbers = [{known: false, states: 0}, {known: true, states: 0}, {states: 1234}].map(row => f.number({id: 'states'}, row));
out.queueIdle = f.queue({id: 'queue'}, {switch_not: '', switch: {why: 'hardware', kind: 'strict', queue: 7, idle: true}});
out.queueHeld = f.queue({id: 'queue'}, {switch_not: '', switch: {why: 'hardware', kind: 'strict', queue: 7, idle: false}});
const draw = R.gets['/api/trafficpriority/service/status'];
const base = {enabled: true, pf: true, refused: false, marked: 0, project: true, writes_mark: true,
              classes: [], hardware: {why_not: 'no-project', dscps: [], classes: {}, last: null}};
const copy = v => JSON.parse(JSON.stringify(v));
let s = copy(base);
s.others = {identity: false, appcontrol: true};
draw(s);
out.missingIdentity = {identity: byId('tp-no-identity').shown, appcontrol: byId('tp-no-appcontrol').shown};
s.others = {identity: true, appcontrol: false};
draw(s);
out.missingApps = {identity: byId('tp-no-identity').shown, appcontrol: byId('tp-no-appcontrol').shown};
s.others = {identity: true, appcontrol: true, appcontrol_tables: 0};
draw(s);
out.appsNone = {appcontrol: byId('tp-no-appcontrol').shown, tables: byId('tp-no-appcontrol-tables').shown};
s.others = {identity: true, appcontrol: true, appcontrol_tables: 41};
draw(s);
out.appsSome = byId('tp-no-appcontrol-tables').shown;
s.others = {identity: true, appcontrol: false, appcontrol_tables: 0};
draw(s);
out.appsGone = {appcontrol: byId('tp-no-appcontrol').shown, tables: byId('tp-no-appcontrol-tables').shown};
s = copy(base);
draw(s);
out.noOthers = {identity: byId('tp-no-identity').shown, appcontrol: byId('tp-no-appcontrol').shown,
                tables: byId('tp-no-appcontrol-tables').shown};
/* the fourth card, the switch's queues: its class, value and text */
const queues = function (hardware) {
    s = copy(base);
    s.hardware = Object.assign({why_not: '', said: '', dscps: [{dscp: 46}], classes: {}, last: {status: 'applied', time: 'T'},
        pending: false, check: null}, hardware);
    const timers = R.timers;
    draw(s);
    const c = byId('tp-cards').children[3];
    return [c.cls, c.children[2].getText(), c.children[3].getText(), R.timers - timers];
};
out.queues = {
    set: queues({}),
    kept: queues({check: {ok: true, changed: [], read: true}}),
    pending: queues({pending: true}),
    running: queues({last: {status: 'running', time: 'T'}}),
    failed: queues({last: {status: 'failed', said: 'the run did not get to its end: Apply again', time: 'T'}}),
    refused: queues({last: {status: 'refused', refused: 'rules', said: 'x'}}),
    none: queues({why_not: 'read-only', last: null}),
    changed: queues({check: {ok: false, changed: ['entry:3', 'pause']}}),
    unread: queues({check: {ok: false, changed: [], error: 'no answer from the coprocessor'}}),
    unknown: queues({why_not: 'unknown', said: 'the switch tool did not finish within 60 s', last: null, pending: true}),
};
console.log(JSON.stringify(out));
'''

FAILED = []
CHECKS = [0]


def check(ok, what):
    CHECKS[0] += 1
    if not ok:
        FAILED.append(what)
        print('FAIL ' + what)


def script():
    text = open(VOLT, encoding='utf-8').read()
    body = text.split('<script>', 1)[1].split('</script>', 1)[0]
    # a msgid inside the page's double-quoted strings, as Volt writes it there: its English, JS-escaped
    body = LANG.sub(lambda m: json.dumps(m.group(1).replace("\\'", "'"))[1:-1], body)
    body = body.replace("{{ formGridClass['table_id'] }}", 'grid-class')
    body = re.sub(r'\{#.*?#\}', '', body, flags=re.S)
    if '{{' in body or '{%' in body:
        raise ValueError('a template expression is left in the script')
    return body


def plain(html):
    return re.sub(r'<[^>]+>', '', html)


def texts():
    """What the dialog's help tells the owner of the tables: the limits the design settled, said where he
    chooses them."""
    form = open(FORM, encoding='utf-8').read()
    volt = ' '.join(m.group(1) for m in LANG.finditer(open(VOLT, encoding='utf-8').read()))
    check('take the place of Source' in form and 'take the place of Destination' in form,
          'texts (help): groups and users take the place of Source, applications that of Destination')
    check("os-xgs-npu's cut list holds User Identity's tables" in form and 'keeps the mark it opened with' in form,
          'texts (help): a connection keeps its mark; the cut list where os-xgs-npu has it')
    check('A table holds the addresses User Identity mapped' in form and 'usually IPv4' in form and
          'temporary IPv6 ones among them, are not the class' in form and 'not those opened to such an address' in form,
          'texts (help): a user\'s table holds the addresses User Identity mapped - a device\'s other addresses, IPv6 '
          'among them, not the class\'s - and only what the device opens')
    readme = open(os.path.join(ROOT, 'README.md'), encoding='utf-8').read()
    check('usually IPv4' in readme and 'temporary IPv6' in readme and 'never those opened to it' in readme,
          'README: the same of a user\'s table')
    check('10 to 70 seconds' in form and 'Expire' in form and 'A server two applications share is in both tables' in form,
          'texts (help): when nDPI names a connection, how long a server stays, servers shared')
    check('the first connection to a server new to the table is not marked' in form and
          'a call going on does not keep its server in the table' in form and
          "by the call's own ports, or by an alias of the servers its service publishes" in form and
          'a longer Expire in Application Control' in form,
          'texts (help): the first call to a server new to the table not marked, none after an Expire, and the levers that '
          'mark from the first packet (finding 1)')
    check('or in its Rules tab where it has one' in form and "A blocked application's new connections are blocked" in form,
          'texts (help): the Rules tab where os-appcontrol has one; a blocked application marks only what its block lets through')
    check('the first call to a server new to an application' in volt and 'marks it from its first packet' in volt and
          'pause off' in volt,
          'texts (Applied): the first call not marked, the lever, and what an idle class keeps with its queue')
    readme = open(os.path.join(ROOT, 'README.md'), encoding='utf-8').read()
    check('the first connection to a server new to the table is not marked' in readme and
          'does not keep its server in the table' in readme and 'the first call to a server new to an application' in readme,
          'README: the same, in What it does and in Not yet')
    check('give such a class a minimum' in form and 'a whole port' in form,
          'texts (help): a device naming its own server - a class without a minimum can take a whole port')
    check('makes no rule at all' in form and 'makes no rule' in volt and 'keeps its switch queue' in volt,
          'texts: a class with no table makes no rule, and on an XGS 3300 keeps its queue')
    template = open(VOLT, encoding='utf-8').read()
    check('id="tp-no-identity"' in template and 'User Identity (os-useridentity) is not installed' in volt and
          'id="tp-no-appcontrol"' in template and 'Application Control (os-appcontrol) is not installed' in volt and
          'id="tp-no-appcontrol-tables"' in template and 'keeps no table now - it is not classifying, or not applied' in volt,
          'texts (Classes): the lines the page shows when either plugin is not installed, or Application Control keeps no '
          'table')


def main():
    node = shutil.which('node')
    if node is None:
        print('node is not installed: the page\'s script cannot be run here')
        return 1
    tmp = tempfile.mkdtemp(prefix='trafficpriority-page-')
    try:
        path = os.path.join(tmp, 'page.js')
        with open(path, 'w', encoding='utf-8') as fh:
            fh.write(HARNESS + script() + TESTS)
        run = subprocess.run([node, path], capture_output=True, text=True, encoding='utf-8', timeout=60)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    if run.returncode != 0:
        print('FAIL the page\'s script under node:\n' + run.stderr[-3000:])
        return 1
    out = json.loads(run.stdout.strip().splitlines()[-1])
    check('.tabulator-cell[tabulator-field="dscp"] { unicode-bidi: plaintext; ' in open(VOLT, encoding='utf-8').read(),
          'a DSCP begins as its own words do, so "EF (46)" keeps its order on an Arabic page')
    lines = [plain(x) for x in out['tables'].split('<br/>')]
    check(lines == ['alice (a user): uid_alice (addresses in it now: 1)',
                    'Staff (a group): uid_staff (addresses in it now: 1,234)',
                    'Zoom (an application): appcontrol_Zoom',
                    'Netflix (an application): no table: not applied in its plugin yet - or, an application, not chosen '
                    'there for a table',
                    'VoIP (a category): Application Control is not classifying',
                    'x (a user): something new'],
          'Their tables: each item with its kind, its table and what pf holds in it - none counted when not asked - or '
          'why it has none, a reason the page does not know shown as given: %r' % (lines,))
    check('text-warning' in out['tables'].split('<br/>')[3] and 'text-warning' not in out['tables'].split('<br/>')[0],
          'Their tables: an item with no table marked as a warning, one with a table not')
    check(plain(out['tablesNone']) == '-' and plain(out['tablesMissing']) == '-', 'Their tables: none - a dash')
    check(plain(out['inpfUsers']) == 'no rule: none of its groups and users has a table now' and
          plain(out['inpfApps']) == 'no rule: none of its applications and categories has a table now',
          'In pf: a class with no table on one side - which: %r %r' % (out['inpfUsers'], out['inpfApps']))
    check(plain(out['inpfProblem']) == 'no rule: groups and users beside a source',
          'In pf: a problem of the class before its tables: %r' % (out['inpfProblem'],))
    check([plain(x) for x in out['inpfProblems']] == ['no rule: groups and users field not readable',
                                                      'no rule: application or category field not readable',
                                                      'no rule: applications or categories beside a destination'],
          'In pf: the new refusals worded: %r' % (out['inpfProblems'],))
    check(plain(out['inpfHeld']) == '2 rules', 'In pf: a class held, its rules counted')
    check(plain(out['inpfHeldIdle']) == '3 rules · the next filter reload writes none: none of its groups and users has a '
          'table now', 'In pf: what pf holds first, then that the next filter reload writes none, and why: %r' %
          (out['inpfHeldIdle'],))
    check(plain(out['inpfHeldProblem']) == '2 rules · the next filter reload writes none: groups and users beside a source'
          and plain(out['inpfHeldApps']) == '4 rules · 1 not placed · the next filter reload writes none: none of its '
          'applications and categories has a table now',
          'In pf: the same for a problem, and for applications with a rule not placed: %r %r' %
          (out['inpfHeldProblem'], out['inpfHeldApps']))
    check('text-warning' not in out['inpfHeldIdle'].split(' · ')[0] and 'text-warning' in out['inpfHeldIdle'].split(' · ')[1],
          'In pf: the rules pf holds plain, the next reload\'s none a warning')
    check(plain(out['inpfWrittenIdle']) == 'no rule: none of its groups and users has a table now',
          'In pf: no rule in pf, none written next either - the reason alone: %r' % (out['inpfWrittenIdle'],))
    check(plain(out['queueIdle']) == 'queue 7, strict · kept while it has no table: it marks nothing meanwhile' and
          plain(out['queueHeld']) == 'queue 7, strict',
          'Switch queue: a class with no table keeps its queue, said; one with them, as before: %r' % (out['queueIdle'],))
    check(plain(out['inpfUnknown']) == 'not known' and plain(out['inpfUnknownOff']) == 'off' and
          out['numbers'] == ['-', '0', '1,234'],
          'In pf and the counts where pf could not be asked: not known, and no number - not "written, not loaded" and 0: '
          '%r %r' % (out['inpfUnknown'], out['numbers']))
    cards = out['queues']
    check(cards['set'] == ['xgs-card ok', '1 of 2', 'set by Apply \u2068T\u2069', 0] and cards['kept'] == cards['set'] and
          cards['pending'][:3] == ['xgs-card warn', '1 of 2', 'changed since the last Apply'],
          'Switch queues: set by the last Apply, held by the switch when read again; a change since: %r' % (cards,))
    check(cards['running'] == ['xgs-card', 'being set', 'Apply is setting the switch \u2068T\u2069', 1] and
          cards['failed'] == ['xgs-card bad', 'not set', 'last Apply: the run did not get to its end: Apply again', 0] and
          cards['refused'][:2] == ['xgs-card bad', 'not set'] and 'pf refused the rule set' in cards['refused'][2],
          'Switch queues: a run going on asked for again, one cut short not; a refusal in the page\'s words: %r' % (cards,))
    check(cards['none'][:3] == ['xgs-card', 'none set', 'not applied on this model yet: os-xgs-npu only reads its switch'],
          'Switch queues: a model whose switch is not set: %r' % (cards['none'],))
    check(cards['changed'][:3] == ['xgs-card bad', 'changed',
                                   'the switch no longer holds what Apply set: Apply again (\u2068entry:3, pause\u2069)'],
          'Switch queues: read again and changed, what: %r' % (cards['changed'],))
    check(cards['unread'][:3] == ['xgs-card warn', 'not known', 'no answer from the coprocessor'],
          'Switch queues: a switch that gave no answer when read again - not known, not changed: %r' % (cards['unread'],))
    check(cards['unknown'][:3] == ['xgs-card warn', 'not known', 'the switch tool did not finish within 60 s'],
          'Switch queues: a switch tool that gives no answer - not known, not none set: %r' % (cards['unknown'],))
    check(out['missingIdentity'] == {'identity': True, 'appcontrol': False},
          'Classes: User Identity not installed - its line shown, Application Control\'s hidden: %r' % (out['missingIdentity'],))
    check(out['missingApps'] == {'identity': False, 'appcontrol': True}, 'Classes: Application Control not installed - said')
    check(out['appsNone'] == {'appcontrol': False, 'tables': True} and out['appsSome'] is False and
          out['appsGone'] == {'appcontrol': True, 'tables': False},
          'Classes: Application Control installed and keeping no table - not classifying, or not applied yet - said; with '
          'its tables, not; not installed, that line alone: %r %r %r' % (out['appsNone'], out['appsSome'], out['appsGone']))
    check(out['noOthers'] == {'identity': False, 'appcontrol': False, 'tables': False},
          'Classes: a status without them (an older status script) - no line shown')
    texts()
    print('%d of %d checks failed' % (len(FAILED), CHECKS[0]) if FAILED else '%d checks passed' % CHECKS[0])
    return 1 if FAILED else 0


if __name__ == '__main__':
    sys.exit(main())
