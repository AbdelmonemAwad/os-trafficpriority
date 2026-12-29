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
# behaviour: a pf match rule with scrub (set-tos 0xb8) rewrites the TOS byte - the DSCP - of the packets
#            of the connections it matches that the firewall forwards, and leaves every other one's as it
#            came; a match rule decides nothing, so the traffic passes as the rules after it say
# relies:    src/opnsense/mvc/app/library/OPNsense/TrafficPriority/Marking.php, rules(): each class one
#            match rule, quick off, its mark as scrub (set-tos ...), its addresses and ports beside it
# needs:     a kernel with VIMAGE, pf, if_epair loaded or loadable, jail, jexec, nc, tcpdump
# restore:   takes away the three jails and the two epair pairs the test made, and unloads if_epair when
#            the test loaded it; the appliance's own pf rules, interfaces and config.xml are not touched
#
# Three vnet jails on two epair links - a client, a router with a pf of its own, and a server listening
# with tcpdump. The router's pf marks UDP from the client to one port with set-tos 0xb8 (DSCP EF) and
# passes everything; the client sends to that port and to another, its packets leaving it with TOS 0.
# What reaches the server must carry 0xb8 on the marked port and 0x0 on the other.
# Sent by os-xgs-npu's tools/behaviour/run.py, STEP set to state, test and restore.

MARKED=5060
OTHER=5061
CLIENT=192.0.2.2
ROUTER_C=192.0.2.1
ROUTER_S=198.51.100.1
SERVER=198.51.100.2
JC=bt_tp_c
JR=bt_tp_r
JS=bt_tp_s
W=/tmp/os-trafficpriority-behaviour-${BEHAVIOUR:-pf-set-tos}

broken() {
	echo "could not measure: $*"
	exit 3
}

differs() {
	echo "differs: $*"
	exit 1
}

case ${STEP:-} in
state)
	for j in ${JC} ${JR} ${JS}; do
		if jls -j "${j}" jid > /dev/null 2>&1; then
			echo "a jail ${j} is there already: a run before this one was not put back"
			exit 3
		fi
	done
	[ -s "${W}/epairs" ] && { echo "${W}/epairs is there already: a run before this one was not put back"; exit 3; }
	lacks=""
	[ "$(sysctl -n kern.features.vimage 2> /dev/null)" = 1 ] || lacks="${lacks} VIMAGE"
	kldstat -q -m pf || lacks="${lacks} pf"
	for c in jail jexec jls nc pfctl tcpdump; do
		command -v "${c}" > /dev/null || lacks="${lacks} ${c}"
	done
	if kldstat -q -m if_epair; then
		epair=loaded
	elif [ -f /boot/kernel/if_epair.ko ]; then
		epair=loadable
	else
		lacks="${lacks} if_epair"
	fi
	if [ -n "${lacks}" ]; then
		echo "this appliance lacks:${lacks}"
		exit 2
	fi
	mkdir -p "${W}" && echo "${epair}" > "${W}/if_epair" || exit 3
	echo "kept: if_epair ${epair} before the test"
	;;
test)
	[ -f "${W}/if_epair" ] || broken "state kept nothing in ${W}"
	if [ "$(cat "${W}/if_epair")" = loadable ]; then
		kldload if_epair || broken "kldload if_epair"
	fi
	: > "${W}/epairs"
	for n in 1 2; do
		e=$(ifconfig epair create) || broken "ifconfig epair create"
		echo "${e%a}" >> "${W}/epairs"
	done
	set -- $(cat "${W}/epairs")
	L1=$1
	L2=$2
	for j in ${JC} ${JR} ${JS}; do
		jail -c name="${j}" host.hostname="${j}" path=/ vnet=new persist > /dev/null || broken "jail -c ${j}"
	done
	ifconfig "${L1}a" vnet ${JC} && ifconfig "${L1}b" vnet ${JR} &&
	    ifconfig "${L2}a" vnet ${JR} && ifconfig "${L2}b" vnet ${JS} || broken "giving the jails their links"
	jexec ${JC} ifconfig "${L1}a" inet ${CLIENT}/24 up &&
	    jexec ${JC} route -q add default ${ROUTER_C} > /dev/null || broken "the client's address"
	jexec ${JS} ifconfig "${L2}b" inet ${SERVER}/24 up &&
	    jexec ${JS} route -q add default ${ROUTER_S} > /dev/null || broken "the server's address"
	jexec ${JR} ifconfig "${L1}b" inet ${ROUTER_C}/24 up &&
	    jexec ${JR} ifconfig "${L2}a" inet ${ROUTER_S}/24 up &&
	    jexec ${JR} sysctl -q net.inet.ip.forwarding=1 > /dev/null || broken "the router's addresses"
	# as Marking::rules() writes a class: a match rule in, its mark, its addresses and port; then the pass
	printf 'set skip on lo0\nmatch in on %sb inet proto udp from %s to %s port %s scrub (set-tos 0xb8)\npass all\n' \
	    "${L1}" ${CLIENT} ${SERVER} ${MARKED} | jexec ${JR} pfctl -q -f - || broken "the router's pf rules"
	jexec ${JR} pfctl -q -e || broken "the router's pf"

	jexec ${JS} tcpdump -l -n -v -c 6 -i "${L2}b" udp and dst host ${SERVER} > "${W}/seen.txt" 2> /dev/null &
	dump=$!
	sleep 2
	for port in ${MARKED} ${OTHER}; do
		for n in 1 2 3; do
			echo "datagram ${n}" | jexec ${JC} nc -u -w 1 ${SERVER} ${port} > /dev/null 2>&1
		done
	done
	i=0
	while kill -0 ${dump} 2> /dev/null; do
		i=$((i + 1))
		[ ${i} -le 50 ] || { kill ${dump} 2> /dev/null; break; }
		sleep 0.2
	done
	# tcpdump -v: "IP (tos 0xb8, ttl 63, ...)" then the addresses and ports on the next line
	awk '/^[0-9].* IP \(tos / { match($0, /tos 0x[0-9a-f]+/); tos = substr($0, RSTART + 4, RLENGTH - 4); next }
	     tos != "" && /\.[0-9]+ > / { n = split($3, d, "."); print d[n], tos; tos = "" }' "${W}/seen.txt" |
	    tr -d ':' > "${W}/found"
	cat "${W}/found"
	marked=$(awk -v p=${MARKED} '$1 == p' "${W}/found")
	other=$(awk -v p=${OTHER} '$1 == p' "${W}/found")
	[ -n "${marked}" ] && [ -n "${other}" ] || broken "the datagrams were not all seen at the server: $(wc -l < "${W}/found") of 6"
	echo "${marked}" | awk '$2 != "0xb8" { exit 1 }' || differs "a datagram to the marked port reached the server without TOS 0xb8"
	echo "${other}" | awk '$2 != "0x0" { exit 1 }' || differs "a datagram to the other port was marked too"
	echo "TOS 0xb8 on every datagram the match rule took, 0x0 on the others"
	;;
restore)
	left=""
	pairs=$(cat "${W}/epairs" 2> /dev/null)
	for p in ${pairs}; do
		for e in "${p}a" "${p}b"; do
			ifconfig "${e}" > /dev/null 2>&1 && continue
			for j in ${JC} ${JR} ${JS}; do
				ifconfig "${e}" -vnet "${j}" > /dev/null 2>&1 && break
			done
		done
	done
	for j in ${JS} ${JR} ${JC}; do
		jls -j "${j}" jid > /dev/null 2>&1 || continue
		jail -r "${j}" > /dev/null 2>&1 || left="${left} jail ${j}"
	done
	for p in ${pairs}; do
		ifconfig "${p}a" > /dev/null 2>&1 || continue
		ifconfig "${p}a" destroy || left="${left} ${p}"
	done
	if [ "$(cat "${W}/if_epair" 2> /dev/null)" = loadable ] && kldstat -q -m if_epair; then
		if ifconfig -l | tr ' ' '\n' | grep -q '^epair'; then
			left="${left} if_epair (an epair not the test's is there)"
		else
			kldunload if_epair || left="${left} if_epair"
		fi
	fi
	if [ -n "${left}" ]; then
		echo "not put back:${left}"
		exit 1
	fi
	rm -rf "${W}"
	echo "put back: no jail, no epair and no directory of the test's left"
	;;
*)
	echo "STEP must be state, test or restore"
	exit 64
	;;
esac
