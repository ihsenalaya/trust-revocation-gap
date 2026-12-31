"""C18/B. Only these pinned templates can be used by reservation and activation."""
from pathlib import Path
import hashlib
HERE=Path(__file__).resolve().parent
PARENT=HERE.parent
FILES={
 'identity/identity.py':'f293e5132445e39d6313619109c2e7c3a6fd251342b7e04de7e8c148cfbc9345',
 'identity/test_identity.py':'a837040bf9940d8c9b34f08953f4033d87ff75283b9c810623dd232e3ac29dba',
 'identity/reserve.sh':'7bcea21fd207681bef59b8e6e8d545020807ccfc3ecd0de7fa527912e2062287',
 'identity/scope.sh':'dcfde02b078c08a27a8100de9fec9845df39db8963c1a07b1fedcbc953212d28',
 'launch/build_idle.py':'67c55b63d84dfe6afefee781ada462e8abb89a20073a759b489053b3b15bab74',
 'launch/transport_idle.py':'19c45b7402e2740d4b7ec705b05474df66579b27a7885cc004c9f44de6f6223e',
 'launch/test_idle.py':'a4817aee516558fbea41fb9213bbf0f186657f513222b6a825ef470a0be2ba61'}
PLAN='fe9d5a37677714b5ec48f66d997d6f3da575a316773c6e7a29cb5bded5c2874f'
IMAGES={'probe':'168aea61abbc8fe13c7d9e0f3c48ecffdfbe6c07c6807d5c2a741870377200a8',
        'controller':'d7ebc26d64757d60c7437ea27dab3f0c2463b8fabac6d37e4f09b3110c6f78ad',
        'observer':'3c10796c2f563efca94ced59c89f39fbed8f808956c2b545331593dbb63f9c0a',
        'agent':'42a0ec15e044385760c470f3ae73bf563ca92a5f13ad4d6f3a692cb19b228c36'}
HISTORY={
    16:('7dd8588979c900396a900d4b3fd220fe23de4d7d88a4f0ade6bd584fc61b05bc',
        'e69bdb5a5ed3491d17170cda12419127545314732da7164d474aac7210aa493d',
        '97d124fb3a236cbe06a6cd4dfd56edbb12e1f157f09caccf54928df7946ed04d'),
    17:('6849e3907e5e82fb19758a6cb1548c8b10742fc400170cb30461d1ea6db5f555','92e91f31d0a80953644f6e0b30c83435314247b8f76e20addb62a57b45bd1272','45f61f7b094ac7f3a2579a012658da02de7881f9e3d8548de410d7d8e572a1dc')}


def read(name):
    p=PARENT/name
    data=p.read_bytes().replace(b'\r\n',b'\n')
    if p.is_symlink() or hashlib.sha256(data).hexdigest()!=FILES[name]:
        raise ValueError('source drift: '+name)
    return data.decode('utf-8')


def change(s,a,b,n=1):
    if s.count(a)!=n:
        raise ValueError('source shape: '+a[:32])
    return s.replace(a,b)


def shell(name):
    return change(read('identity/'+name),
                  '.=="trg32-pilot-c-16" or .=="trg32-pilot-c-17"',
                  '.=="trg32-pilot-c-18"').encode()
