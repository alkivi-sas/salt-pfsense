# -*- coding: utf-8 -*-
"""
Module for running pfsense module via fauxapi
"""
from __future__ import absolute_import

# Import Python libs
import os
import re
import base64
import hashlib
import time
import binascii
import logging
import json

# Import Salt libs
import salt.utils.files
import salt.utils.stringutils
import pfsense
try:
    import pfrest_module
    import pfsense_local
except SyntaxError:  # Python 2 (pfSense 2.4.4): FauxAPI only
    import pfrest_disabled as pfrest_module
from salt.exceptions import (
    CommandExecutionError,
    SaltInvocationError,
)

logger = logging.getLogger(__name__)

def __virtual__():
    if os.path.isfile('/etc/pf.os'):
        return True
    else:
        return False

def _get_client():
    return pfsense.FauxapiLib(debug=True)


def _config():
    # Read only module: on pfrest the local config.xml gives the same data
    if pfrest_module.enabled(__salt__, 'pfsense_openvpn'):
        return pfsense_local.read_config()
    return _get_client().config_get()


def list_servers(all_data=False):
    """Return dict of crls."""
    config = _config()

    ret = {}
    if 'openvpn' not in config:
        return ret

    config = config['openvpn']
    if 'openvpn-server' not in config:
        return ret

    for server in config['openvpn-server']:
        vpnid = str(server['vpnid'])
        if all_data:
            data = server
        else:
            data = {
                'vpnid': vpnid,
                'description': server['description'],
                'caref': server['caref'],
                'mode': server['mode'],
                'protocol': server['protocol'],
                'dev_mode': server['dev_mode'],
                'interface': server['interface'],
                'local_port': server['local_port'],
            }
            if 'auth_mode' in server:
                data['auth_mode'] = server['auth_mode']
            if 'crlref' in server:
                data['crlref'] = server['crlref']
        ret[vpnid] = data
    return ret


def get_server(vpnid, all_data=False):
    """Return specific server."""
    vpnid = str(vpnid)
    servers = list_servers(all_data)
    if vpnid not in servers:
        return None
    return servers[vpnid]


def get_server_hostname(vpnid):
    """Return default settings if presents."""
    ret = None

    vpnid = str(vpnid)
    servers = list_servers(False)
    if vpnid not in servers:
        return None

    config = _config()

    if 'installedpackages' not in config:
        return ret

    config = config['installedpackages']
    if 'vpn_openvpn_export' not in config:
        return ret

    config = config['vpn_openvpn_export']
    if 'serverconfig' not in config:
        return ret

    for server in config['serverconfig']['item']:
        if server['server'] == vpnid:
            return server['useaddr_hostname']
    return ret

