"""C14/C16 and C15/C17. Pinned transport reader, no raw evidence in public outputs."""
from pathlib import Path
import hashlib

HERE=Path(__file__).resolve().parent
BASE=HERE.parents[1]/'idle32/paired'
SOURCES={
    'common.py':'b16d6da9d67c9f8c60416bfb629392f644a2ffabc7b08a774bb129378f64c2d6',
    'deferred.py':'7096bb0641e1c6589b32e8be90ae28482ae988a637403e88fb94f20eb1139d43',
    'project_idle.py':'21468784c8e3a9cad57a728d2dbe13b90bf1f0299305ef494840549b8ca29b11',
    'review.py':'15b485eb381268b98b3c4ae13aedd460a7e9075aa9efa5aca481fcd75c1c8c22',
    'test_pair.py':'4d84e1177d96ed75ca3d57b3e0524f56a893543b388a0b518fc9b2f714650d4c',
}


def source(key):
    path=BASE/key
    body=path.read_bytes().replace(b'\r\n',b'\n')
    if path.is_symlink() or hashlib.sha256(body).hexdigest()!=SOURCES[key]:
        raise ValueError('parent source changed')
    return body.decode()


def once(text,old,new):
    if text.count(old)!=1:
        raise ValueError('parent anchor')
    return text.replace(old,new)


exec(compile(source('common.py'),'idle32/public','exec'),globals())
c.NODE.update({16:'A',17:'B'})
PAIRS={'A':(14,16),'B':(15,17)}
PINS={14:'2a504831e344bac933ff06f8b74552f73618b8cd1bc9ae4c796668fb5aa1f1cf',
      15:'49372a8079db760c3d753d9d48909022773189d41ebcc0c4401f6735113d6b70'}
DELIVERY={14:'e082374d20c5b5a33ba6e67937a4f3a28f720c7a8fef07e9aeaaea72c296a31f',
          15:'5161c45a5fc12418b25dff115c686ac32d910676c9a672b1c7caf0d87775f399'}
TAGS={14:'013d9b9ca6dfd11f4b6794d58d08f10e8b6a1bb1b42c28fa3f48629813869e15',
      15:'88d467dd33642902f048bc7f87a9b50e7820ab680c5a5c0ba2e96721c83c293d'}


def previous(n):
    rows=readset(BASE/('inputs-'+c.NODE[n]),PINS[n])
    timing=rows[f'C{n}-timing.csv']
    need(sha(timing)==TAGS[n],'historical timing drift')
    return rows,timing


def reference(n):
    data,_=previous(n)
    extra={k:data.pop(k) for k in ('generations.csv','outcomes.csv','closures.csv')}
    main={k:v for k,v in data.items() if not k.endswith('-timing.csv')}
    detail.validate(c.validate(n,main),extra)
    return main,extra
