"""An ephemeral IPv4 fixture and an exclusive IPv6 guard on its assigned port."""
from contextlib import contextmanager, ExitStack
import errno
import os
from pathlib import Path
import socket

from .native_sandbox import run, hash_bytes

def bound_socket(stack, address, port, *, listen=False):
    family = socket.AF_INET6 if ':' in address else socket.AF_INET
    sock = stack.enter_context(socket.socket(family, socket.SOCK_STREAM))
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 0)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 0)
    if family == socket.AF_INET6:
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    try:
        sock.bind((address, port))
    except OSError as error:
        error.endpoint = (address, port)
        raise
    if listen:
        sock.listen()
    return sock


def reserved_pair(stack, port):
    with ExitStack() as acquiring:
        active = bound_socket(acquiring, '127.0.0.1', port)
        guard = bound_socket(acquiring, '::1', active.getsockname()[1])
        active.listen()
        stack.enter_context(acquiring.pop_all())
        return active, guard


def owned_endpoints(active, guard):
    def listening(sock):
        try:
            return bool(sock.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN))
        except OSError as error:
            if error.errno != errno.ENOPROTOOPT:
                raise
        # Darwin exposes SO_ACCEPTCONN in headers without implementing it.
        # An empty listener returns EAGAIN, a bound-only socket returns EINVAL.
        import fcntl
        flags = fcntl.fcntl(sock, fcntl.F_GETFL)
        try:
            fcntl.fcntl(sock, fcntl.F_SETFL, flags | os.O_NONBLOCK)
            try:
                pending, _ = sock.accept()
            except BlockingIOError:
                return True
            except OSError as error:
                if error.errno == errno.EINVAL:
                    return False
                raise
            pending.close()
            raise RuntimeError('Unexpected connection pending at an ownership checkpoint')
        finally:
            fcntl.fcntl(sock, fcntl.F_SETFL, flags)
    def state(sock):
        address, port = sock.getsockname()[:2]
        return dict(address=address, port=port, listening=listening(sock),
                    reuse_address=bool(sock.getsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR)),
                    reuse_port=bool(sock.getsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT)))
    v4, v6 = state(active), state(guard)
    v6['ipv6_only'] = bool(guard.getsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY))
    if not (v4['address'] == '127.0.0.1' and v6['address'] == '::1' and v4['port'] == v6['port']
            and v4['listening'] and not v6['listening'] and v6['ipv6_only']
            and not any(x['reuse_address'] or x['reuse_port'] for x in (v4, v6))):
        raise RuntimeError('Fixture endpoint ownership failed')
    return [v4, v6]


def occupied_ipv6_control():
    with ExitStack() as foreign:
        occupied = bound_socket(foreign, '::1', 0, listen=True)
        port = occupied.getsockname()[1]
        try:
            with ExitStack() as launch:
                reserved_pair(launch, port)
        except OSError as error:
            if error.errno == errno.EADDRINUSE and getattr(error, 'endpoint', None) == ('::1', port):
                return dict(address='::1', port=port, refused='EADDRINUSE', target_invoked=False)
            raise
        raise RuntimeError('Preflight accepted a port occupied by a different IPv6 listener')


@contextmanager
def assigned(work, node, original):
    with ExitStack() as stack:
        occupied = occupied_ipv6_control()
        active, guard = reserved_pair(stack, 0)
        ports = owned_endpoints(active, guard)
        port = active.getsockname()[1]
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as competitor:
            competitor.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            competitor.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            competitor.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            try:
                competitor.bind(('::1', port))
            except OSError as error:
                if error.errno != errno.EADDRINUSE:
                    raise
            else:
                raise RuntimeError('Another listener could take the reserved IPv6 address')
        foreign = bound_socket(stack, '127.0.0.1', 0, listen=True)
        canary = foreign.getsockname()[1]
        # Own the negative alias endpoint before probing it. An occupied alias
        # blocks admission. macOS may not have 127.0.0.2 configured locally.
        try:
            bound_socket(stack, '127.0.0.2', port, listen=True)
            alias = 'owned canary'
        except OSError as error:
            if error.errno != errno.EADDRNOTAVAIL:
                raise
            alias = 'address unavailable'
        evidence = dict(owned_endpoints=ports, occupied_ipv6_control=occupied, competing_ipv6_bind='EADDRINUSE',
                        alternate_ipv4_address=alias)
        harness = Path(__file__).with_suffix('.cjs')
        control = run(work, [node, str(harness), str(active.fileno()), str(port), str(canary), str(original), alias],
                      tool_files=(harness,), port=port, fds=(active.fileno(),), timeout=15)
        evidence.update(control=control, fixture_sha256=hash_bytes(harness.read_bytes()))
        if control['exit_code'] != 0 or control['termination']:
            raise ValueError('The isolated loopback fixture failed its network or filesystem control.')
        yield active, guard, evidence
        if owned_endpoints(active, guard) != ports:
            raise ValueError('Fixture endpoint ownership changed during execution.')
