import re

from Utils.file_utils import find_regex_in_file
from globals.system_related_globals import system_globals

_KERNEL_BUG_STATUS_RE_TEMPLATE = r"Kernel bug '{bug_name}'.*?: (BUG_STATUS_\w+)"


def get_kernel_bug_status_from_owlsm_log(bug_name: str):
    regex = _KERNEL_BUG_STATUS_RE_TEMPLATE.format(bug_name=re.escape(bug_name))
    return find_regex_in_file(regex, system_globals.OWLSM_LOGGER_LOG)


def is_kernel_affected_by_bug(bug_name: str) -> bool:
    return get_kernel_bug_status_from_owlsm_log(bug_name) == "BUG_STATUS_AFFECTED"
