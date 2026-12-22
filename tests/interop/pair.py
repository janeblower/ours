"""One description of a proxy configuration, written out for sing-box and for ours.

The two take different formats, and a case runs either binary in either role. An inbound or
outbound is described once: its protocol members are the same in both formats, and what differs
— where the address, TLS and the detour go — is laid out here.
"""
import json
import os
import pathlib
import re
import subprocess

HOST = '127.0.0.1'
# INTEROP_LOG=trace shows a failing case in full.
LEVEL = os.environ.get('INTEROP_LOG', 'debug')
DOCKERFILE = pathlib.Path(__file__).resolve().parents[1] / 'e2e/Dockerfile'


def check_sing_box(path):
    """Refuses a sing-box older than the one the e2e image pins: an older one fails cases for its
    own bugs, such as 1.13's HTTPUpgrade server dropping bytes that follow the upgrade at once."""
    pinned = re.search(r'sing-box:v(\d+)\.(\d+)\.(\d+)', DOCKERFILE.read_text())
    found = re.search(r'version (\d+)\.(\d+)\.(\d+)', subprocess.check_output([path, 'version'], text=True))
    if not found or tuple(map(int, found.groups())) < tuple(map(int, pinned.groups())):
        raise SystemExit(f'{path}: sing-box {".".join(found.groups()) if found else "of unknown version"}, '
                         f'older than the pinned {".".join(pinned.groups())}')


class Entity:
    def __init__(self, kind, port=None, name=None, tls=None, detour=None, transport=None, mux=None, sing_box=None, native=None, **members):
        """`port` is the listen port of an inbound or the server port of an outbound; `tls` holds
        the members both formats share plus `sni`, with `reality` and `utls` present when on;
        `transport` is its kind and members; `mux` holds multiplexing's members, with `protocol`
        on an outbound; `sing_box` and `native` hold the members only that format spells so."""
        self.kind, self.port, self.name = kind, port, name or kind
        self.tls, self.detour, self.members = tls, detour, members
        self.transport, self.mux = transport, mux
        self.only = {'sing_box': sing_box or {}, 'native': native or {}}


def sing_box(inbounds, outbounds):
    def tls(entity):
        value = {'enabled': True, **entity.tls}
        if 'sni' in value:
            value['server_name'] = value.pop('sni')
        for block in ('reality', 'utls'):
            if block in value:
                value[block] = {'enabled': True, **value[block]}
        # The REALITY site is `host:port` natively and two members in sing-box.
        if 'handshake' in value.get('reality', {}):
            host, port = value['reality']['handshake']['server'].rsplit(':', 1)
            value['reality']['handshake'] = {'server': host, 'server_port': int(port)}
        return value

    def entity(item, address, port):
        value = {'type': item.kind, 'tag': item.name, **item.members, **item.only['sing_box']}
        if item.port is not None:
            value.update({address: HOST, port: item.port})
        if item.tls is not None:
            value['tls'] = tls(item)
        if item.detour is not None:
            value['detour'] = item.detour
        if item.transport is not None:
            value['transport'] = {'type': item.transport[0], **item.transport[1]}
        if item.mux is not None:
            value['multiplex'] = {'enabled': True, **item.mux}
            if 'brutal' in item.mux:
                value['multiplex']['brutal'] = {'enabled': True, **item.mux['brutal']}
        return value

    return {'log': {'level': LEVEL},
            'inbounds': [entity(item, 'listen', 'listen_port') for item in inbounds],
            'outbounds': [entity(item, 'server', 'server_port') for item in outbounds]}


def native(inbounds, outbounds):
    def entity(item, address):
        members = {**item.members, **item.only['native']}
        if item.port is not None:
            members = {address: f'{HOST}:{item.port}', **members}
        # An inbound's detour is a member of its protocol; an outbound's is how it dials.
        if item.detour is not None and address == 'listen':
            members['detour'] = item.detour
        if item.tls is not None:
            members['tls'] = item.tls
        if item.transport is not None:
            members['transport'] = {item.transport[0]: item.transport[1] or None}
        if item.mux is not None:
            # An outbound's multiplexing is keyed by its protocol; an inbound takes them all.
            rest = {key: member for key, member in item.mux.items() if key != 'protocol'}
            members['mux'] = {item.mux['protocol']: rest or None} if 'protocol' in item.mux else rest or None
        value = {item.kind: members or None}
        if item.detour is not None and address == 'server':
            value['dial'] = {'detour': item.detour}
        return value

    return {'log': {'level': LEVEL},
            'inbounds': {item.name: entity(item, 'listen') for item in inbounds},
            'outbounds': {item.name: entity(item, 'server') for item in outbounds},
            'route': {'final': {'outbound': outbounds[0].name}}}


def write(directory, role, ours, inbounds, outbounds):
    """Writes the configuration the binary in this role runs and returns its path. YAML takes
    JSON's flow syntax, so ours is dumped the same way."""
    path = directory / (role + ('.yaml' if ours else '.json'))
    path.write_text(json.dumps((native if ours else sing_box)(inbounds, outbounds)))
    return path
