"""Offline checks. All kernel operations and all unlinks are mocked."""
import json, os, struct, sys, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
with patch("ctypes.CDLL"):
    import links as k
import verify_release as v

class LinkTests(unittest.TestCase):
    def sample(self,cg,*,stale=False,badmap=False):
        with tempfile.TemporaryDirectory() as td:
            leaf=Path(td)/"test"
            leaf.mkdir()
            names=(*k.MAPS,*k.HOOKS,*(h+"_prog" for h in k.HOOKS))
            for n in names:(leaf/n).touch(mode=0o600)
            def info(name,program=False):
                data=bytearray(256)
                if name in k.MAPS:
                    i=k.MAPS.index(name)
                    struct.pack_into("<6I",data,0,i+1,i+5,4,[464,40][i],[1,2][i],0)
                    data[24:24+len(name)]=name.encode()
                elif name in k.HOOKS:
                    i=k.HOOKS.index(name)
                    struct.pack_into("<III4xQI",data,0,3,i+15,i+25,cg,i)
                else:
                    label=name.removesuffix("_prog")
                    i=k.HOOKS.index(label)
                    struct.pack_into("<II",data,0,8,i+25)
                    struct.pack_into("<I",data,52,2)
                    data[64:64+len(label)]=label.encode()
                return data,[5,7 if badmap else 6]
            grant=bytearray(464)
            struct.pack_into("<QQ",grant,0,31,9)
            for i,val in enumerate(("boot","stale" if stale else "test","ata","work")):
                grant[224+40*i:224+40*i+len(val)]=val.encode()
            stat=os.lstat
            def owned(p):
                s=stat(p)
                return type("Metadata",(),dict(st_mode=s.st_mode&~0o022,st_uid=0,st_nlink=1,
                        st_dev=s.st_dev,st_ino=s.st_ino))
            with patch.dict(os.environ,ATA="ata",WORKLOAD="work",PROBE="0"*64), \
                 patch.object(k.os,"lstat",owned),patch.object(k,"lease",return_value=grant), \
                 patch.object(k,"pin",side_effect=lambda p,_: Path(p).name), \
                 patch.object(k,"info",side_effect=info),patch.object(k.os,"close"):
                return k.sample(td,"test","boot","before")

    def test_detachment(self):
        for cg,status in [(9,"attached"),(0,"detached"),(113,"inconsistent")]:
            self.assertEqual(self.sample(cg)["status"],status)
        with self.assertRaises(ValueError):self.sample(0,stale=True)
        with self.assertRaises(ValueError):self.sample(0,badmap=True)

    def test_code(self):
        shell=v.script()
        self.assertIn('path:("/sys/fs/bpf/"+$run+"/trg32/"+$uid)',shell)
        self.assertNotIn("DirectoryOrCreate",shell)
        self.assertNotIn("NET_ADMIN",shell)
        self.assertIn("drop:[\"ALL\"],add:[\"BPF\"]",shell)
        self.assertIn("target-i",shell)
        self.assertIn("journal_sha256",shell)
        read=(ROOT/"links.py").read_text()
        self.assertNotIn("unlink",read)
        self.assertNotIn("listdir",read)
        self.assertIn("cmd in (1,7,15)",read)

if __name__=="__main__":unittest.main()
