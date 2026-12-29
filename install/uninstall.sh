#!/bin/sh
#-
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
#
# Remove the Traffic Priority plugin files. The switch's queues it set are put back first, and the
# classes' rules go with the filter reload run here, because they are registered by the hook removed
# below, and the script says whether pf still holds any of them. Kept: the settings in config.xml. A connection opened while a class marked it keeps
# its mark until it ends: pf fixed it in the connection's state, and nothing here cuts a connection.

# The switch's queues this plugin asked os-xgs-npu for, put back as found - its own alone, through
# os-xgs-npu's switch tool - while apply.py is still here; nothing where there are none. Its settings
# file for the switch goes whatever that does, so that nothing - the boot hook either - sets them again;
# what could not be put back stays in os-xgs-npu's state, for its boot hook to put back, and is said.
Q=/var/db/os-xgs-npu/switch-qos.json
if [ -f /usr/local/opnsense/scripts/trafficpriority/apply.py ]; then
    /usr/local/bin/python3 /usr/local/opnsense/scripts/trafficpriority/apply.py clear > /dev/null 2>&1 || \
        echo "the switch's queues of Traffic Priority were not all put back: os-xgs-npu puts back the rest at the next boot of the coprocessor; /usr/local/opnsense/scripts/xgs/switch_qos.py show"
fi
if [ -f "${Q}" ] && grep -q '"owner": "os-trafficpriority"' "${Q}"; then
    rm -f "${Q}"
    echo "the switch's settings file of Traffic Priority removed"
fi
# selfcheck: begin - written by os-xgs-npu's tools/selfcheck/generate.py from selfcheck.json
# The self-check (selfcheck.py): a run still going stopped, and its hooks, its hourly look and its line in
# OPNsense's status removed by their own names. The bracket keeps the pattern from matching a shell that
# carries this text.
/bin/pkill -f '/usr/local/opnsense/scripts/[t]rafficpriority/selfcheck' 2> /dev/null || true
rm -f /usr/local/etc/rc.syshook.d/start/50-trafficpriority-selfcheck \
    /usr/local/etc/rc.syshook.d/update/50-trafficpriority-selfcheck \
    /usr/local/etc/cron.d/trafficpriority-selfcheck \
    /usr/local/opnsense/mvc/app/library/OPNsense/System/Status/TrafficPrioritySelfCheckStatus.php
# pkg keeps a file it finds in the place of one of its own as <name>.pkgsave, and cron and OPNsense's hooks run
# whatever lies in their folders: such a copy of a file of the plugin's is taken away.
rm -f /usr/local/etc/cron.d/trafficpriority-selfcheck.pkgsave \
    /usr/local/etc/rc.syshook.d/start/50-trafficpriority-selfcheck.pkgsave \
    /usr/local/etc/rc.syshook.d/update/50-trafficpriority-selfcheck.pkgsave
# selfcheck: end

rm -rf /var/db/os-trafficpriority

# the rules hook first, so the reload below is one without it
rm -f /usr/local/etc/inc/plugins.inc.d/trafficpriority.inc
rm -rf /usr/local/share/os-trafficpriority
rm -f /usr/local/opnsense/service/conf/actions.d/actions_trafficpriority.conf
rm -rf /usr/local/opnsense/scripts/trafficpriority
# the menu file place-menu.sh wrote, which is not one of src/'s files
rm -f /usr/local/opnsense/mvc/app/models/OPNsense/TrafficPriority/Menu/Menu.xml
rmdir /usr/local/opnsense/mvc/app/models/OPNsense/TrafficPriority/Menu 2>/dev/null || true
rm -rf /usr/local/opnsense/mvc/app/models/OPNsense/TrafficPriority
rm -rf /usr/local/opnsense/mvc/app/controllers/OPNsense/TrafficPriority
rm -rf /usr/local/opnsense/mvc/app/views/OPNsense/TrafficPriority
rm -rf /usr/local/opnsense/mvc/app/library/OPNsense/TrafficPriority
service configd restart > /dev/null
# PHP keeps them in its own temporary directory on 26.7 (/var/lib/php/tmp); /tmp is where they were
rm -f /var/lib/php/tmp/opnsense_menu_cache.xml /var/lib/php/tmp/opnsense_acl_cache.json \
    /tmp/opnsense_menu_cache.xml /tmp/opnsense_acl_cache.json
configctl filter reload skip_alias > /dev/null 2>&1 || true

# None of the classes' rules is left in pf when that reload loaded. When it did not, OPNsense loads
# the rule set before it again (filter.inc), the classes' rules with it: said, and the exit is 1.
LEFT=$(/sbin/pfctl -s rules 2> /dev/null | grep -c 'label "trafficpriority-')
if [ "${LEFT:-0}" -gt 0 ]; then
    echo "Traffic Priority removed, but pf still holds ${LEFT} of its rules: the filter reload did not load (see /tmp/rules.error); they go at the next reload that does"
    exit 1
fi
echo "Traffic Priority removed; none of its rules is left in pf, and its settings stay in config.xml"
