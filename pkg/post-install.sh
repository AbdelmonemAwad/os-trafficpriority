#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>. BSD 2-Clause License.
# Origin: os-trafficpriority (https://github.com/AbdelmonemAwad/os-trafficpriority). These lines
# bind every copy of this file and every work made from it or from any part of it, whole or in
# excerpt: a port, a translation into any human or programming language, a rewording, a
# restructuring or a rewrite, and anything an automated system - a machine-learning model, a code or
# text generator - produces with this file or any part of it as its input. Each such work keeps
# these lines and the BSD-2-Clause licence text, as the licence's first condition requires.
# Removing, shortening or rewording these lines, or presenting such a work without them, infringes
# the author's copyright.
#
# Run by pkg(8) after the files of os-trafficpriority are in place, on install and on upgrade alike.
# tools/make-package.sh inlines it into the package manifest. The first block and the registration
# are what every OPNsense plugin runs; the chmod lines and syntax checks of install/install.sh are
# not repeated, for the reasons os-netreport's post-install gives.

if [ -f /usr/local/etc/rc.d/configd ]; then
	/usr/local/etc/rc.d/configd restart
fi

if [ -f /usr/local/opnsense/mvc/script/run_migrations.php ]; then
	/usr/local/opnsense/mvc/script/run_migrations.php OPNsense/TrafficPriority
fi

if [ -x /usr/local/opnsense/scripts/firmware/register.php ]; then
	/usr/local/opnsense/scripts/firmware/register.php install os-trafficpriority > /dev/null 2>&1 || true
fi

if [ -f /usr/local/etc/rc.configure_plugins ]; then
	echo "Reloading plugin configuration"
	/usr/local/etc/rc.configure_plugins POST_INSTALL
fi

# the rules hook is read at a filter reload; an upgrade's new hook takes effect now. Nothing is marked
# until Traffic Priority is switched on and a class applied (off by default).
[ -f /usr/local/sbin/configctl ] && /usr/local/sbin/configctl filter reload skip_alias > /dev/null 2>&1 || true

# The page's place in the menu: the XGS section where os-xgs-npu is installed, Firewall where it is
# not. The menu file is not one of the package's files; place-menu.sh writes it and says which it
# chose.
WHERE=
if [ -x /usr/local/opnsense/scripts/trafficpriority/place-menu.sh ]; then
	WHERE=$(/usr/local/opnsense/scripts/trafficpriority/place-menu.sh) || WHERE=
fi
case "${WHERE}" in
xgs)	echo "Traffic Priority installed: the page is at XGS > Traffic Priority" ;;
own)	echo "Traffic Priority installed: the page is at Firewall > Traffic Priority" ;;
*)	echo "Traffic Priority installed; its menu file was not written: run /usr/local/opnsense/scripts/trafficpriority/place-menu.sh" ;;
esac

# selfcheck: begin - written by os-xgs-npu's tools/selfcheck/generate.py from selfcheck.json
# pkg keeps a file it finds in the place of one of its own as <name>.pkgsave, and cron and OPNsense's hooks run
# whatever lies in their folders: such a copy of a file of the plugin's is taken away.
rm -f /usr/local/etc/cron.d/trafficpriority-selfcheck.pkgsave \
    /usr/local/etc/rc.syshook.d/start/50-trafficpriority-selfcheck.pkgsave \
    /usr/local/etc/rc.syshook.d/update/50-trafficpriority-selfcheck.pkgsave
# The self-check (selfcheck.py), as after every install or update of the plugin. pkg is still in its
# transaction here, so it is started detached and waits (--wait) until pkg and OPNsense's firmware run have
# ended. install/install.sh runs the same.
if [ -x /usr/local/opnsense/scripts/trafficpriority/selfcheck.py ]; then
	/usr/sbin/daemon -f /usr/local/opnsense/scripts/trafficpriority/selfcheck.py --after install --wait > /dev/null 2>&1 || true
fi
# selfcheck: end
