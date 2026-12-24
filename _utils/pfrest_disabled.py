# -*- coding: utf-8 -*-
"""
Stand-in for pfrest_module on Python 2 (pfSense 2.4.4), where the pfrest _utils do not parse.

The pfsense_* modules import it when importing pfrest_module raises a SyntaxError: they stay on FauxAPI,
whatever the pillar pfsense:api_backend says.
"""


def enabled(salt, module):
    return False
