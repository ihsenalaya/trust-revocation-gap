"""Verify the integrated trial and a one-way signed routing hint, never a grant."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import types
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

PIN = '037c4a7b056fe8ee2b4c94165707fc56114e3d65cf8a935f7759034a20e48bfc'
DOMAIN = b'TRG32/route39/v1|'


def require(ok, why):
    if not ok:
        raise ValueError(why)


def prior():
    path = Path(__file__).resolve().parents[1] / 'regrant38' / 'authority_check.py'
    source = path.read_bytes().replace(b'\r\n', b'\n')
    require(hashlib.sha256(source).hexdigest() == PIN, 'authority38 changed')
    # 391 uses the same parallel reads as 382, with a serial opening grant.
    for old, new in ((b'38[123][a-z]', b'39[123][a-z]'),
                     (b" or (a is release and run[-2]=='1')", b'')):
        require(source.count(old) == 1, 'reader projection')
        source = source.replace(old, new)
    module = types.ModuleType('authority38_for39')
    module.__file__ = str(path)
    exec(compile(source, str(path), 'exec'), module.__dict__)
    return module


def digest(value):
    return hashlib.sha256(value.encode('utf8')).hexdigest()


def compact(obj):
    return json.dumps(obj, separators=(',', ':'), allow_nan=False)


def decode(value):
    raw = base64.b64decode(value, validate=True)
    require(base64.b64encode(raw).decode() == value, 'noncanonical base64')
    return raw


def verify_public(auth):
    """Check the notice against the projection. Its key is anchored by the private report replay."""
    r = auth['route39']
    pkt = r['packet']
    require(set(pkt) == {'data', 'signature'} and
            digest(compact(dict(data=pkt['data'],signature=pkt['signature']))) == r['packet_sha'],
            'receipt hash')
    public = decode(r['public'])
    raw = decode(pkt['data'])
    Ed25519PublicKey.from_public_bytes(public).verify(decode(pkt['signature']), DOMAIN + raw)
    expected = dict(run=auth['run'],client=r['client_sha256'],target=r['target_sha256'],
                    at=auth['at_ns'],prev=auth['decisions_verified']-2,
                    denied=auth['decisions_verified']-1,generation=auth['decisions_verified'],
                    active=auth['allow_hi_ns'],sent=auth['sent_ns'],
                    until=r['deadline_boot_ns'],record=r['record_sha256'])
    require(raw == compact(expected).encode(), 'signed route or generation')
    require(re.fullmatch('trg32-rx-[ab]39[123][a-z]', auth['run'])
            and auth['run'][-5].upper() == auth['worker'] and expected['prev'] > 0
            and expected['client'] != expected['target']
            and all(re.fullmatch('[a-f0-9]{64}',expected[k]) for k in ('client','target','record')),
            'notice recipient or run')
    require([t['g'] for t in auth['timings']] ==
            [expected[k] for k in ('prev','denied','generation')]
            and [t['grant'] for t in auth['timings']] == [1,0,1]
            and auth['timings'][-1]['operation']=='applied', 'activation sequence')
    a, s = expected['active'], expected['sent']
    stamps = [auth[k] for k in ('at_ns','revoke_ns','deny_hi_ns','revoke_final_hi_ns',
              'grant_ns','allow_lo_ns','allow_hi_ns','sent_ns','received_ns','hint_ns','enabled_ns')]
    require(all(type(t) is int and t > 0 for t in stamps + [auth['route_sent_ns'],
            r['activation_logged_ns'],r['activation_boot_ns'],expected['until']])
            and stamps == sorted(stamps), 'notice time order')
    # The agent logs after send. A receiving thread can log first.
    require(a <= r['activation_logged_ns'] <= s <= auth['route_sent_ns'],
            'agent send interval')
    # Only a necessary elapsed-time check. Client code also checks CLOCK_BOOTTIME
    # directly before switching lanes. Its BOOTTIME sample is not logged.
    require(auth['hint_ns'] - r['activation_logged_ns'] <
            expected['until'] - r['activation_boot_ns'], 'notice lease elapsed')
    return True


def verify(p,node,inv,image,operator):
    p = Path(p)
    old = prior()
    auth = old.verify(p,node,inv,image,operator)
    def rows(role):
        return [old.load(x) for x in (p/(role+'.log')).read_bytes().splitlines() if x.startswith(b'{')]
    agent, client = rows('agent'), rows('client')
    for role, stream in (('client',client),('target',rows('target')),('witness',rows('witness'))):
        require(not any(x.get('k') == 'route_error' or
                        (role!='client' and x.get('k')=='hint39') for x in stream), 'probe notice')
    event = old.only(agent,'route_sent')
    hint = old.only(client,'hint39')
    require(set(hint) == {'k','received_ns','hint_ns','enabled_ns','packet_sha'}, 'hint schema')
    start, stop = old.only(client,'start'), old.only(client,'end')
    require(client[0] == start and client[-1] == stop and start['run'] == auth['run']
            and start['role'] == stop['role'] == 'client' and start['at'] == auth['at_ns']
            and start['ns'] < start['at'] and hint['enabled_ns'] <= stop['ns']
            and stop['errors'] == 0, 'client event bounds')
    release = [x for x in agent if x.get('k')=='activation'][-1]
    report = [x for x in agent if 'schema' in x][-1]
    first,second = (event,report) if p.name[-2]=='3' else (report,event)
    require(agent.index(release) < agent.index(first) < agent.index(second)
            < agent.index(old.only(agent,'end')), 'unexpected signed report and notice order')
    def uid_hash(role):
        return digest(old.load((p/(role+'.json')).read_bytes())['uid'])
    auth.update(hint_ns=hint['hint_ns'], enabled_ns=hint['enabled_ns'],
                received_ns=hint['received_ns'], route_sent_ns=event['ns'],
                sent_ns=old.load(decode(event['packet']['data']))['sent'],
                route39=dict(public=old.only(agent,'report_key')['public'],
                    packet=event['packet'],packet_sha=hint['packet_sha'],
                    client_sha256=uid_hash('client'),target_sha256=uid_hash('target'),
                    activation_logged_ns=release['ns'],activation_boot_ns=release['boot_ns'],
                    deadline_boot_ns=release['deadline'],record_sha256=release['record_sha256']))
    verify_public(auth)
    return auth


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('directory',type=Path)
    parser.add_argument('--node',choices=('A','B'),required=True)
    parser.add_argument('--inventory',type=Path,required=True)
    parser.add_argument('--agent',required=True)
    parser.add_argument('--controller',required=True)
    args = parser.parse_args()
    print(json.dumps(verify(args.directory,args.node,prior().load(args.inventory.read_bytes()),
                            args.agent,args.controller),sort_keys=True,allow_nan=False,indent=2))
