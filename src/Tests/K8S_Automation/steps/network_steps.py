import base64
import shlex
import time

from pytest_bdd import given, parsers, then, when

from Utils.cluster_utils import get_cluster, get_pod, get_service, run_kubectl
from Utils.logger_utils import logger


_CONNECT_ATTEMPTS = 20
_CONNECT_PAUSE_SECONDS = 0.25


@given(parsers.parse('I connect from pod "{client_alias}" to pod "{server_alias}" on port "{port}"'))
@when(parsers.parse('I connect from pod "{client_alias}" to pod "{server_alias}" on port "{port}"'))
@then(parsers.parse('I connect from pod "{client_alias}" to pod "{server_alias}" on port "{port}"'))
def i_connect_from_pod_to_pod(client_alias, server_alias, port):
    client = get_pod(client_alias)
    server = get_pod(server_alias)
    if not server.ip:
        raise RuntimeError(f"pod {server_alias} has no pod IP")
    _connect(client, server.ip, port)


@given(parsers.parse('I connect from pod "{client_alias}" to service "{service_alias}" on port "{port}"'))
@when(parsers.parse('I connect from pod "{client_alias}" to service "{service_alias}" on port "{port}"'))
@then(parsers.parse('I connect from pod "{client_alias}" to service "{service_alias}" on port "{port}"'))
def i_connect_from_pod_to_service(client_alias, service_alias, port):
    client = get_pod(client_alias)
    service = get_service(service_alias)
    _connect(client, service.cluster_ip, port)


@given(parsers.parse('I start a TCP listener on main_node on port "{port}"'))
@when(parsers.parse('I start a TCP listener on main_node on port "{port}"'))
@then(parsers.parse('I start a TCP listener on main_node on port "{port}"'))
def i_start_a_tcp_listener_on_main_node(port):
    start_main_node_tcp_listener(port)


@given(parsers.parse('I connect from pod "{client_alias}" to main_node on port "{port}"'))
@when(parsers.parse('I connect from pod "{client_alias}" to main_node on port "{port}"'))
@then(parsers.parse('I connect from pod "{client_alias}" to main_node on port "{port}"'))
def i_connect_from_pod_to_main_node(client_alias, port):
    client = get_pod(client_alias)
    node = get_cluster().main_node
    if not node.internal_ip:
        raise RuntimeError(f"node {node.name} has no InternalIP")
    _connect(client, node.internal_ip, port)


@given("I stop the TCP listener on main_node")
@when("I stop the TCP listener on main_node")
@then("I stop the TCP listener on main_node")
def i_stop_the_tcp_listener_on_main_node():
    stop_main_node_tcp_listener()


def _connect(client, address: str, port: str) -> None:
    command = f"echo owlsm | nc -w 2 {shlex.quote(address)} {shlex.quote(port)}"
    logger.log_info(f"Connecting from {client.namespace}/{client.name} to {address}:{port}")
    last_error = ""
    for attempt in range(1, _CONNECT_ATTEMPTS + 1):
        result = run_kubectl(_exec_args(client, command), check=False)
        if result.returncode == 0:
            logger.log_info(f"Connected to {address}:{port} on attempt {attempt}")
            return
        last_error = (result.stderr or result.stdout or "").strip()
        logger.log_info(f"Connect attempt {attempt} failed: {last_error}")
        time.sleep(_CONNECT_PAUSE_SECONDS)
    raise RuntimeError(
        f"failed to connect from {client.namespace}/{client.name} to {address}:{port}: {last_error}"
    )


_LISTENER_SCRIPT = "/tmp/owlsm-node-listen.py"
_LISTENER_PID = "/tmp/owlsm-node-listen.pid"
_LISTENER_LOG = "/tmp/owlsm-node-listen.log"
_listener_started = False


def start_main_node_tcp_listener(port: str) -> None:
    global _listener_started
    port_num = int(port)
    script = (
        "import socket\n"
        "s = socket.socket()\n"
        "s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
        f"s.bind(('0.0.0.0', {port_num}))\n"
        "s.listen(1)\n"
        "c, _ = s.accept()\n"
        "c.recv(64)\n"
        "c.close()\n"
    )
    encoded = base64.b64encode(script.encode()).decode()
    command = (
        "set -e; "
        "if ! command -v python3 >/dev/null 2>&1; then echo python3-not-installed >&2; exit 1; fi; "
        f"printf %s {shlex.quote(encoded)} | base64 -d > {_LISTENER_SCRIPT}; "
        f"if [ -f {_LISTENER_PID} ]; then kill $(cat {_LISTENER_PID}) 2>/dev/null || true; fi; "
        f"setsid python3 {_LISTENER_SCRIPT} </dev/null >{_LISTENER_LOG} 2>&1 & "
        f"echo $! > {_LISTENER_PID}; "
        f"hex=$(printf '%04X' {port_num}); "
        "for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do "
        "grep -q \":$hex \" /proc/net/tcp && exit 0; "
        "sleep 0.25; "
        "done; "
        f"echo listener-failed; cat {_LISTENER_LOG}; exit 1"
    )
    get_cluster().main_node.run_ssh_command(command)
    _listener_started = True
    logger.log_info(f"TCP listener on main_node port {port_num}")


def stop_main_node_tcp_listener() -> None:
    global _listener_started
    if not _listener_started:
        return
    cluster = get_cluster()
    node = cluster.main_node
    if node.live_ssh_connection_to_node is None:
        _listener_started = False
        return
    node.run_ssh_command(
        f"if [ -f {_LISTENER_PID} ]; then kill $(cat {_LISTENER_PID}) 2>/dev/null || true; fi; "
        f"rm -f {_LISTENER_PID} {_LISTENER_SCRIPT} {_LISTENER_LOG}",
        check=False,
    )
    _listener_started = False
    logger.log_info("Stopped TCP listener on main_node")


def _exec_args(pod, command: str) -> list[str]:
    args = ["exec", "-n", pod.namespace, pod.name]
    if pod.container_name:
        args.extend(["-c", pod.container_name])
    args.extend(["--", "sh", "-c", command])
    return args
