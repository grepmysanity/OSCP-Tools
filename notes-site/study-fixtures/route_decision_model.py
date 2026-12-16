#!/usr/bin/env python3
"""Route-decision model for the isolated routing lab (standard library only).

A teaching model, not a network stack: it applies longest-prefix route lookup,
on-link next hops, per-family forwarding switches and the return path to three
fixed namespaces. It sends no packets and changes nothing on this host. Use it to
predict each step before running the real namespace procedure in your own VM.
"""
import ipaddress
import json
import sys

def net(text):
    return ipaddress.ip_network(text)

def addr(text):
    return ipaddress.ip_address(text)

def baseline():
    # name -> interfaces (address/prefix), routes [(prefix, next hop or None)], forwarding flags
    return {
        'rt-client': {'ifs': ['10.10.1.2/24', '10.10.3.2/24', 'fd00:1::2/64'], 'routes': [], 'forward': {4: False, 6: False}},
        'rt-router': {'ifs': ['10.10.1.1/24', '10.10.2.1/24', 'fd00:1::1/64', 'fd00:2::1/64'], 'routes': [], 'forward': {4: False, 6: False}},
        'rt-server': {'ifs': ['10.10.2.2/24', 'fd00:2::2/64'], 'routes': [], 'forward': {4: False, 6: False}},
        'rt-alt':    {'ifs': ['10.10.3.1/24'], 'routes': [], 'forward': {4: False, 6: False}},
    }

def connected(node):
    return [(ipaddress.ip_interface(i).network, None) for i in node['ifs']]

def local(node, ip):
    return any(ipaddress.ip_interface(i).ip == ip for i in node['ifs'])

def lookup(node, ip):
    """Longest prefix wins among connected and static routes of the same family."""
    table = [(n, hop) for n, hop in connected(node) + [(net(p), h and addr(h)) for p, h in node['routes']]
             if n.version == ip.version and ip in n]
    return max(table, key=lambda r: r[0].prefixlen) if table else None

def owner(lab, ip):
    return next((name for name, node in lab.items() if local(node, ip)), None)

def deliver(lab, src_name, dst, src):
    """Follow one direction hop by hop; return the hop list and outcome."""
    here, path = src_name, [src_name]
    for _ in range(8):
        node = lab[here]
        if local(node, dst):
            return path, 'delivered'
        if here != src_name and not node['forward'][dst.version]:
            return path, f'dropped at {here}: IPv{dst.version} forwarding off'
        route = lookup(node, dst)
        if route is None:
            return path, f'{here}: network unreachable (no route)'
        prefix, hop = route
        nxt = owner(lab, hop) if hop else owner(lab, dst)
        if nxt is None:
            return path, f'{here}: no neighbour answers for {hop or dst}'
        here = nxt
        path.append(here)
    return path, 'loop'

def probe(lab, dst_text):
    dst = addr(dst_text)
    src = addr('10.10.1.2' if dst.version == 4 else 'fd00:1::2')
    fwd, outcome = deliver(lab, 'rt-client', dst, src)
    result = {'to': dst_text, 'route_get': describe(lookup(lab['rt-client'], dst)), 'forward_path': fwd, 'outcome': outcome}
    if outcome == 'delivered':
        result['server_saw_source'] = str(src)
        back, back_outcome = deliver(lab, fwd[-1], src, dst)
        result['return_path'] = back
        if back_outcome == 'delivered':
            # Only forwarding routers decrement TTL/hop limit, not the endpoints.
            result['reply_ttl'] = 64 - (len(back) - 2)
            result['outcome'] = 'reply received'
        else:
            result['outcome'] = 'request delivered; reply lost (' + back_outcome + ')'
    return result

def describe(route):
    if route is None:
        return 'unreachable'
    prefix, hop = route
    return f'{prefix} via {hop}' if hop else f'{prefix} connected'

def snapshot(lab):
    return json.dumps({k: {'routes': sorted(v['routes']), 'forward': v['forward']} for k, v in lab.items()}, sort_keys=True)

def main():
    lab = baseline()
    before = snapshot(lab)
    applied, steps = [], []

    def add_route(name, prefix, hop):
        lab[name]['routes'].append((prefix, hop))
        applied.append(('route', name, prefix, hop))

    def set_forward(name, family):
        lab[name]['forward'][family] = True
        applied.append(('forward', name, family))

    def undo(change):
        if change[0] == 'route':
            lab[change[1]]['routes'].remove((change[2], change[3]))
        else:
            lab[change[1]]['forward'][change[2]] = False

    steps.append(('1 baseline: no route on the client', probe(lab, '10.10.2.2')))
    add_route('rt-client', '10.10.2.0/24', '10.10.1.1')
    add_route('rt-server', '10.10.1.0/24', '10.10.2.1')
    steps.append(('2 routes added, router forwarding still off', probe(lab, '10.10.2.2')))
    set_forward('rt-router', 4)
    steps.append(('3 IPv4 forwarding on at the router', probe(lab, '10.10.2.2')))
    add_route('rt-client', '10.10.2.2/32', '10.10.3.1')
    steps.append(('4 more-specific /32 via rt-alt (server address)', probe(lab, '10.10.2.2')))
    steps.append(('4b same change, neighbouring address', probe(lab, '10.10.2.3')))
    undo(applied.pop())
    steps.append(('5 /32 removed', probe(lab, '10.10.2.2')))
    add_route('rt-client', 'fd00:2::/64', 'fd00:1::1')
    add_route('rt-server', 'fd00:1::/64', 'fd00:2::1')
    steps.append(('6 IPv6 routes added, only IPv4 forwarding on', probe(lab, 'fd00:2::2')))
    set_forward('rt-router', 6)
    steps.append(('7 IPv6 forwarding on', probe(lab, 'fd00:2::2')))
    lab['rt-server']['routes'].remove(('10.10.1.0/24', '10.10.2.1'))
    steps.append(('8 server return route removed', probe(lab, '10.10.2.2')))
    lab['rt-server']['routes'].append(('10.10.1.0/24', '10.10.2.1'))

    # An incomplete rollback (routes only) must not match; the exact inverse must.
    partial = [c for c in reversed(applied) if c[0] == 'route']
    for change in partial:
        undo(change)
    partial_matches = snapshot(lab) == before
    for change in reversed([c for c in applied if c[0] == 'forward']):
        undo(change)
    report = {'model': 'route-decision teaching model; no packets sent',
              'steps': [{'step': name, **result} for name, result in steps],
              'routes_only_rollback_matches_baseline': partial_matches,
              'exact_inverse_rollback_matches_baseline': snapshot(lab) == before}
    json.dump(report, sys.stdout, indent=1)
    print()

if __name__ == '__main__':
    main()
