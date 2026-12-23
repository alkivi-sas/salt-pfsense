"""
Restart a routed (VTI) IPsec tunnel, given the name of the gateway that rides it.

Built for the automatic recovery of a Zabbix « Gateway <name> Down » disaster, and safe to run by hand::

    salt gateway.acme pfsense_ipsec.restart_vti VTI_CLOUD_FIBER_VTIV4 test=True

Every check is a step of the result; at the first doubt nothing is run. Routed tunnels only: a policy
based tunnel, or a phase 1 that carries any other phase 2, is refused, since bringing the IKE SA down
would cut it too.

Two generations of pfSense name things differently, and both are checked against the configuration the
IKE daemon actually loaded, never inferred alone:

- **2.4.x (stroke, ``/var/etc/ipsec/ipsec.conf``)**: the VTI interface is ``ipsec<N>`` with
  ``N = ikeid * 1000 + phase 2 index``, its connection ``conn con<N>`` holds ``reqid = N`` and
  ``installpolicy = no``. Down with ``ipsec down 'con<N>[*]'``, up with ``ipsec up con<N>``.
- **2.5 and later, CE and Plus (swanctl, ``/var/etc/ipsec/swanctl.conf``)**: the VTI interface is
  ``ipsec<reqid>`` (the phase 2 reqid), its connection ``con<ikeid>`` holds one child with
  ``reqid = 5000 + reqid`` and ``policies = no``. Down with ``swanctl --terminate --ike``, up with
  ``swanctl --initiate --child``.

Between down and up, the states to and from the peer are killed (``pfctl -k``) so that the next IKE
packets do not ride a stale state. The ``secrets`` section of swanctl.conf is never kept.

Python 3.7 compatible: the oldest firewalls (2.4.5) run Salt 2019.2 on Python 3.7.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
import subprocess
import time
from typing import Any, Dict, List, Optional, Tuple

__virtualname__ = "pfsense_ipsec"

VERSION_FILE = "/etc/version"
IPSEC_CONF = "/var/etc/ipsec/ipsec.conf"
SWANCTL_CONF = "/var/etc/ipsec/swanctl.conf"
IPSEC = "/usr/local/sbin/ipsec"
SWANCTL = "/usr/local/sbin/swanctl"
PFCTL = "/sbin/pfctl"
IFCONFIG = "/sbin/ifconfig"

STROKE = "stroke"
SWANCTL_STACK = "swanctl"
#: On swanctl, the kernel reqid of a VTI child is the phase 2 reqid plus this offset.
SWANCTL_REQID_OFFSET = 5000

#: Seconds to wait for the tunnel to come back, and between two looks.
WAIT_UP = 45
POLL_EVERY = 3
#: Timeout of one IKE command (down / up), in seconds.
COMMAND_TIMEOUT = 30

PHP_CONFIG = 'require_once("config.inc"); global $config; echo json_encode($config);'
PHP_GATEWAYS = 'require_once("gwlb.inc"); echo json_encode(return_gateways_status(true));'

_VTI_IF_RE = re.compile(r"^ipsec(\d+)$")
_VERSION_RE = re.compile(r"^(\d+)\.(\d+)(?:\.(\d+))?")


def __virtual__() -> Any:
    if os.path.isfile("/etc/inc/pfsense-utils.inc"):
        return __virtualname__
    return (False, "pfsense_ipsec: not a pfSense system")


# --- Pure parsing ---------------------------------------------------------------------------------


def parse_version(text: str) -> Optional[Tuple[int, int, int]]:
    """``2.4.5-RELEASE`` → ``(2, 4, 5)``; ``26.07.2-RELEASE`` → ``(26, 7, 2)``; None if unreadable."""
    match = _VERSION_RE.match(text.strip())
    if match is None:
        return None
    return int(match.group(1)), int(match.group(2)), int(match.group(3) or 0)


def stack_of(version: Tuple[int, int, int]) -> str:
    """2.4.x and older drive charon through stroke (ipsec.conf); 2.5 and later through swanctl."""
    return STROKE if version[:2] <= (2, 4) else SWANCTL_STACK


def parse_ipsec_conf(text: str) -> Dict[str, Dict[str, str]]:
    """``conn`` sections of a stroke ipsec.conf: ``{name: {key: value}}``."""
    conns: Dict[str, Dict[str, str]] = {}
    current: Optional[Dict[str, str]] = None
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        if not raw[0].isspace():
            words = line.split()
            current = conns.setdefault(words[1], {}) if words[0] == "conn" and len(words) == 2 else None
            continue
        if current is not None and "=" in line:
            key, value = line.split("=", 1)
            current[key.strip()] = value.strip()
    return conns


def parse_swanctl_conf(text: str) -> Dict[str, Any]:
    """The ``connections`` section of a swanctl.conf as nested dicts. The ``secrets`` section is skipped."""
    root: Dict[str, Any] = {}
    stack: List[Dict[str, Any]] = [root]
    path: List[str] = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.endswith("{"):
            name = line[:-1].strip()
            child: Dict[str, Any] = {}
            if not (path and path[0] == "secrets") and name != "secrets":
                stack[-1][name] = child
            stack.append(child)
            path.append(name)
        elif line == "}":
            if len(stack) == 1:
                raise ValueError("swanctl.conf: unbalanced braces")
            stack.pop()
            path.pop()
        elif "=" in line and not (path and path[0] == "secrets"):
            key, value = line.split("=", 1)
            stack[-1][key.strip()] = value.strip()
    if len(stack) != 1:
        raise ValueError("swanctl.conf: unbalanced braces")
    connections = root.get("connections", {})
    return connections if isinstance(connections, dict) else {}


def sa_is_up(stack: str, connection: str, child: str, output: str) -> bool:
    """Whether the SA listing shows the IKE SA established and the child SA installed."""
    name = re.escape(connection)
    if stack == STROKE:
        ike = re.search(r"^\s*{0}\[\d+\]: ESTABLISHED".format(name), output, re.M)
        installed = re.search(r"^\s*{0}\{{\d+\}}:\s+INSTALLED".format(re.escape(child)), output, re.M)
    else:
        ike = re.search(r"^{0}: #\d+, ESTABLISHED".format(name), output, re.M)
        installed = re.search(r"^\s+{0}: #\d+, reqid \d+, INSTALLED".format(re.escape(child)), output, re.M)
    return ike is not None and installed is not None


def carp_backup(ifconfig_output: str) -> bool:
    """Whether any CARP VIP of this node is in BACKUP state."""
    return re.search(r"^\s*carp: BACKUP\b", ifconfig_output, re.M) is not None


def _items(node: Any) -> List[Dict[str, Any]]:
    """A config.xml list: one item may come back as a dict, none as an empty value."""
    if isinstance(node, dict):
        return [node]
    if isinstance(node, list):
        return [item for item in node if isinstance(item, dict)]
    return []


def _enabled(item: Dict[str, Any]) -> bool:
    return "disabled" not in item


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


class Refused(Exception):
    """A check failed: the tunnel is left alone."""


class NotVti(Exception):
    """The gateway does not ride a routed IPsec tunnel: this function does not apply."""


# --- Plan: everything decided before anything runs ------------------------------------------------


def plan_restart(
    gateway: str,
    version_text: str,
    config: Dict[str, Any],
    daemon_conf: Dict[str, Optional[str]],
) -> Dict[str, Any]:
    """Decide what to do for ``gateway``, from the version, config.xml and the daemon's own configuration.

    ``daemon_conf`` maps :data:`IPSEC_CONF` / :data:`SWANCTL_CONF` to their text (None when absent).
    Returns ``{"version", "stack", "interface", "ikeid", "connection", "child", "remote", "protocol",
    "steps"}``; raises :class:`NotVti` or :class:`Refused`.
    """
    steps: List[str] = []

    version = parse_version(version_text)
    if version is None:
        raise Refused("unreadable pfSense version {0!r}".format(version_text.strip()))
    stack = stack_of(version)
    # /etc/version decides; a stale ipsec.conf left by an upgrade from 2.4 does not matter
    expected_conf = IPSEC_CONF if stack == STROKE else SWANCTL_CONF
    if daemon_conf.get(expected_conf) is None:
        raise Refused(
            "pfSense {0} should use {1} but {2} is missing".format(version_text.strip(), stack, expected_conf)
        )
    steps.append("pfSense {0}: {1} ({2})".format(version_text.strip(), stack, expected_conf))

    gateways_node = config.get("gateways")
    gateways = _items(gateways_node.get("gateway_item") if isinstance(gateways_node, dict) else None)
    matches = [g for g in gateways if g.get("name") == gateway]
    if not matches:
        raise NotVti("no gateway named {0}".format(gateway))
    if len(matches) > 1:
        raise Refused("{0} gateways named {1}".format(len(matches), gateway))
    opt = str(matches[0].get("interface") or "")
    interface = config.get("interfaces", {}).get(opt) if isinstance(config.get("interfaces"), dict) else None
    ifname = str(interface.get("if") or "") if isinstance(interface, dict) else ""
    vti = _VTI_IF_RE.match(ifname)
    if vti is None:
        raise NotVti("gateway {0} is on {1} ({2}), not an IPsec VTI".format(gateway, opt or "?", ifname or "?"))
    if isinstance(interface, dict) and "enable" not in interface:
        raise Refused("interface {0} ({1}) is disabled".format(opt, ifname))
    number = int(vti.group(1))
    steps.append("gateway {0} on {1} ({2})".format(gateway, opt, ifname))

    ipsec_node = config.get("ipsec")
    ipsec: Dict[str, Any] = ipsec_node if isinstance(ipsec_node, dict) else {}
    phase1s = _items(ipsec.get("phase1"))
    phase2s = _items(ipsec.get("phase2"))

    if stack == STROKE:
        ikeid = str(number // 1000)
    else:
        owners = [p2 for p2 in phase2s if str(p2.get("reqid")) == str(number)]
        if len(owners) != 1:
            raise Refused("{0} phase 2 with reqid {1} (expected exactly one)".format(len(owners), number))
        ikeid = str(owners[0].get("ikeid"))

    p1s = [p1 for p1 in phase1s if str(p1.get("ikeid")) == ikeid]
    if len(p1s) != 1:
        raise Refused("{0} phase 1 with ikeid {1} (expected exactly one)".format(len(p1s), ikeid))
    phase1 = p1s[0]
    if not _enabled(phase1):
        raise Refused("phase 1 {0} ({1}) is disabled".format(ikeid, phase1.get("descr", "")))
    if "mobile" in phase1:
        raise Refused("phase 1 {0} is a mobile client tunnel".format(ikeid))
    p2s = [p2 for p2 in phase2s if str(p2.get("ikeid")) == ikeid and _enabled(p2)]
    if len(p2s) != 1:
        raise Refused(
            "phase 1 {0} carries {1} enabled phase 2: bringing it down would cut the others".format(ikeid, len(p2s))
        )
    phase2 = p2s[0]
    if phase2.get("mode") != "vti":
        raise Refused("phase 2 of phase 1 {0} is in {1} mode, not vti".format(ikeid, phase2.get("mode")))
    if stack == SWANCTL_STACK and str(phase2.get("reqid")) != str(number):
        raise Refused("phase 2 reqid {0} does not match {1}".format(phase2.get("reqid"), ifname))
    steps.append(
        "phase 1 {0} « {1} », one phase 2 in vti mode « {2} »".format(
            ikeid, phase1.get("descr", ""), phase2.get("descr", "")
        )
    )

    text = str(daemon_conf[expected_conf])
    if stack == STROKE:
        connection = child = "con{0}".format(number)
        conn = parse_ipsec_conf(text).get(connection)
        if conn is None:
            raise Refused("no conn {0} in {1}".format(connection, IPSEC_CONF))
        if conn.get("reqid") != str(number):
            raise Refused("conn {0} has reqid {1}, expected {2}".format(connection, conn.get("reqid"), number))
        if conn.get("installpolicy") != "no":
            raise Refused("conn {0} installs policies: not a routed tunnel".format(connection))
    else:
        connection = "con{0}".format(ikeid)
        conn_node = parse_swanctl_conf(text).get(connection)
        if not isinstance(conn_node, dict):
            raise Refused("no connection {0} in {1}".format(connection, SWANCTL_CONF))
        children = conn_node.get("children")
        if not isinstance(children, dict) or len(children) != 1:
            count = len(children) if isinstance(children, dict) else 0
            raise Refused("connection {0} has {1} children, expected one".format(connection, count))
        child, child_node = next(iter(children.items()))
        expected_reqid = str(SWANCTL_REQID_OFFSET + number)
        if not isinstance(child_node, dict) or child_node.get("reqid") != expected_reqid:
            found = child_node.get("reqid") if isinstance(child_node, dict) else None
            raise Refused("child {0} has reqid {1}, expected {2}".format(child, found, expected_reqid))
        if child_node.get("policies") != "no" or child_node.get("mode", "tunnel") != "tunnel":
            raise Refused("child {0} is not a routed (VTI) child".format(child))
    steps.append("{0} has {1} for {2}".format(expected_conf, connection, ifname))

    return {
        "version": version_text.strip(),
        "stack": stack,
        "interface": ifname,
        "ikeid": ikeid,
        "connection": connection,
        "child": child,
        "remote": str(phase1.get("remote-gateway") or ""),
        "protocol": str(phase1.get("protocol") or "inet"),
        "other_remotes": [
            (str(p1.get("ikeid")), str(p1.get("remote-gateway") or ""), str(p1.get("protocol") or "inet"))
            for p1 in phase1s
            if str(p1.get("ikeid")) != ikeid and _enabled(p1) and "mobile" not in p1
        ],
        "steps": steps,
    }


def commands(stack: str, connection: str, child: str, peer: str) -> List[List[str]]:
    """Down, kill the states to and from the peer, up."""
    kill = [[PFCTL, "-k", "0.0.0.0/0", "-k", peer], [PFCTL, "-k", peer, "-k", "0.0.0.0/0"]]
    if ":" in peer:
        kill = [[PFCTL, "-k", "::/0", "-k", peer], [PFCTL, "-k", peer, "-k", "::/0"]]
    if stack == STROKE:
        down = [IPSEC, "down", "{0}[*]".format(connection)]
        up = [IPSEC, "up", child]
    else:
        down = [SWANCTL, "--terminate", "--ike", connection, "--timeout", str(COMMAND_TIMEOUT)]
        up = [SWANCTL, "--initiate", "--child", child, "--timeout", str(COMMAND_TIMEOUT)]
    return [down] + kill + [up]


def status_command(stack: str, connection: str) -> List[str]:
    if stack == STROKE:
        return [IPSEC, "status", connection]
    return [SWANCTL, "--list-sas", "--ike", connection]


# --- System seams (replaced in the tests) ---------------------------------------------------------


def _read_text(path: str) -> Optional[str]:
    if not os.path.isfile(path):
        return None
    with open(path, "r") as handle:
        return handle.read()


def _php_json(code: str) -> Any:
    result = subprocess.run(["php", "-r", code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
    if result.returncode != 0:
        raise RuntimeError("php failed: {0}".format(result.stderr.decode(errors="replace").strip()))
    return json.loads(result.stdout.decode())


def _resolve(host: str, protocol: str) -> List[str]:
    family = socket.AF_INET6 if protocol == "inet6" else socket.AF_INET
    return sorted({str(info[4][0]) for info in socket.getaddrinfo(host, None, family)})


def _exists(path: str) -> bool:
    return os.path.isfile(path)


def _sleep(seconds: float) -> None:
    time.sleep(seconds)


def _run(cmd: List[str], timeout: int = COMMAND_TIMEOUT + 15) -> Dict[str, Any]:
    result = __salt__["cmd.run_all"](cmd, python_shell=False, timeout=timeout)
    return {
        "cmd": " ".join(cmd),
        "retcode": result.get("retcode"),
        "stdout": (result.get("stdout") or "").strip(),
        "stderr": (result.get("stderr") or "").strip(),
    }


# --- Public -----------------------------------------------------------------------------------------


def _peer_ip(remote: str, protocol: str) -> str:
    if _is_ip(remote):
        return remote
    if protocol not in ("inet", "inet6"):
        raise Refused("phase 1 protocol {0}: cannot tell which address family to kill".format(protocol))
    try:
        addresses = _resolve(remote, protocol)
    except OSError as error:
        raise Refused("cannot resolve {0}: {1}".format(remote, error))
    if len(addresses) != 1:
        raise Refused("{0} resolves to {1}: cannot tell which states belong to the tunnel".format(remote, addresses))
    return addresses[0]


def restart_vti(gateway: str, test: bool = False) -> Dict[str, Any]:
    """Restart the routed IPsec tunnel under ``gateway`` (a gateway name, e.g. ``VTI_CLOUD_FIBER_VTIV4``).

    ``result``: True (tunnel back up), False (commands run, still down or a command failed), None (nothing
    run: refused, ``test=True``, or the gateway is already online). ``applicable`` is False when the
    gateway does not ride an IPsec VTI.
    """
    ret: Dict[str, Any] = {"result": None, "applicable": True, "gateway": gateway, "test": test, "steps": []}
    steps: List[Dict[str, Any]] = ret["steps"]
    ran = False
    try:
        version_text = _read_text(VERSION_FILE) or ""
        daemon_conf = {IPSEC_CONF: _read_text(IPSEC_CONF), SWANCTL_CONF: _read_text(SWANCTL_CONF)}
        plan = plan_restart(gateway, version_text, _php_json(PHP_CONFIG), daemon_conf)
        steps.extend({"check": text} for text in plan.pop("steps"))
        ret.update({k: v for k, v in plan.items() if k != "other_remotes"})
        binary = IPSEC if plan["stack"] == STROKE else SWANCTL
        if not _exists(binary):
            raise Refused("{0} is missing".format(binary))

        peer = _peer_ip(plan["remote"], plan["protocol"])
        for ikeid, remote, protocol in plan["other_remotes"]:
            try:
                others = [remote] if _is_ip(remote) else _resolve(remote, protocol)
            except OSError:
                continue  # an unresolvable peer cannot share the address
            if peer in others:
                raise Refused(
                    "phase 1 {0} ({1}) also goes to {2}: its states would be killed".format(ikeid, remote, peer)
                )
        ret["peer"] = peer
        steps.append({"check": "peer {0} ({1}), no other phase 1 goes to it".format(plan["remote"], peer)})

        if carp_backup(_run([IFCONFIG])["stdout"]):
            raise Refused("this node is CARP BACKUP: the tunnel lives on the master")
        steps.append({"check": "not a CARP backup"})

        try:
            status = _php_json(PHP_GATEWAYS)
        except (RuntimeError, ValueError, subprocess.SubprocessError) as error:
            status = None
            steps.append({"check": "gateway status unreadable ({0}), going on".format(error)})
        gw_status = status.get(gateway) if isinstance(status, dict) else None
        if isinstance(gw_status, dict):
            state = str(gw_status.get("status") or "")
            steps.append({"check": "dpinger status of {0}: {1}".format(gateway, state or "?")})
            # loss / delay: the tunnel carries traffic; online: back by itself; force_down: an admin's choice
            if state != "down":
                ret["comment"] = "gateway {0} is {1}, not down: nothing to do".format(gateway, state or "?")
                return ret
        elif status is not None:
            steps.append({"check": "dpinger has no status for {0}, going on".format(gateway)})

        planned = commands(plan["stack"], plan["connection"], plan["child"], peer)
        if test:
            ret["commands"] = [" ".join(cmd) for cmd in planned]
            ret["comment"] = "test: nothing run"
            return ret

        ran = True
        for cmd in planned:
            run = _run(cmd)
            steps.append(run)
            # A failing down or pfctl -k (no state to kill) does not stop the restart; only the end state counts

        status_cmd = status_command(plan["stack"], plan["connection"])
        waited = 0
        while True:
            listing = _run(status_cmd)
            if sa_is_up(plan["stack"], plan["connection"], plan["child"], listing["stdout"]):
                steps.append({"check": "{0} established after {1} s".format(plan["connection"], waited)})
                ret["result"] = True
                ret["comment"] = "tunnel {0} back up".format(plan["connection"])
                return ret
            if waited >= WAIT_UP:
                steps.append(listing)
                ret["result"] = False
                ret["comment"] = "tunnel {0} still down after {1} s".format(plan["connection"], waited)
                return ret
            _sleep(POLL_EVERY)
            waited += POLL_EVERY
    except NotVti as error:
        ret["applicable"] = False
        ret["comment"] = str(error)
        return ret
    except Refused as error:
        ret["comment"] = "refused: {0}".format(error)
        return ret
    except Exception as error:  # the caller writes a ticket note: an error must come back as data
        ret["result"] = False if ran else None
        ret["comment"] = "error: {0}: {1}".format(type(error).__name__, error)
        return ret
