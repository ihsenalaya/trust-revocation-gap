"""Offline negative cases for P2 v2.1 ownership. No cluster or real credentials."""
import hashlib
import json
from unittest import TestCase, mock

from tools import p2_bootstrap as p2


def resource(name):
    meta = dict(name=name,uid="test-"+name)
    if name=="cilium-secrets":
        meta.update(labels={"app.kubernetes.io/part-of":"cilium",
                            "app.kubernetes.io/managed-by":"Helm","helm.sh/chart":"cilium-"+p2.VERSION},
                    annotations={"meta.helm.sh/release-name":"cilium",
                                 "meta.helm.sh/release-namespace":"kube-system"})
    return dict(kind="Namespace",metadata=meta,status=dict(phase="Active"))


class ChartGuards(TestCase):
    def setUp(self):
        self.items = [resource(k) for k in sorted(p2.SYSTEM)]+[resource("cilium-secrets")]
        self.ns = self.items[-1]["metadata"]
        self.expected = ["cilium-secrets"]
        self.uid = "test-kube-system"
        self.owner = {i["metadata"]["name"]:i["metadata"]["uid"] for i in self.items}

    def test_namespace_condition(self):
        raw = b'---\nkind: Namespace\nmetadata:\n  name: "cilium-secrets"\n'
        self.assertEqual(p2.rendered_namespaces(raw),self.expected)
        self.assertEqual(p2.rendered_namespaces(b'kind: Service\n'),[])
        with self.assertRaises(ValueError):
            p2.rendered_namespaces(raw+raw)
        with self.assertRaises(ValueError):
            p2.rendered_namespaces(raw.replace(b"cilium-secrets",b"unrelated"))
        self.assertEqual(p2.namespace_uids(self.items,self.expected,self.uid),self.owner)
        self.assertEqual(set(p2.namespace_uids(self.items[:-1],[],self.uid)),p2.SYSTEM)
        for items,names in ((self.items,[]),(self.items[:-1],self.expected),
                            (self.items+[resource("unrelated")],self.expected),
                            (self.items+[resource("default")],self.expected)):
            with self.assertRaises(ValueError):
                p2.namespace_uids(items,names,self.uid)

    def test_wrong_owner_and_deleted(self):
        for part in ("annotations","labels"):
            for key in self.ns[part]:
                with self.subTest(key=key),mock.patch.dict(self.ns[part],{key:"other"}):
                    with self.assertRaises(ValueError):
                        p2.namespace_uids(self.items,self.expected,self.uid)
        with self.assertRaises(ValueError):
            p2.namespace_uids(self.items,self.expected,"wrong-control")
        self.ns["deletionTimestamp"]="already-deleting"
        with self.assertRaises(ValueError):
            p2.namespace_uids(self.items,self.expected,self.uid)

    def test_recorded_membership_and_version(self):
        root=mock.MagicMock()
        status=mock.Mock()
        status.is_file.return_value=True
        status.resolve.return_value=status
        status.stat.return_value.st_nlink=1
        values=mock.Mock()
        values.read_bytes.return_value=b"test values"
        root.__truediv__.side_effect={"inventory/p2-bootstrap.jsonl":status,
                                     "manifests/p2-cilium.yaml":values}.__getitem__
        install=dict(stage="install",version=p2.VERSION,chart_sha256=p2.CHART,
            system_uid=self.uid,lane="p2",campaign=p2.offline.CAMPAIGN,
            values_sha256=hashlib.sha256(values.read_bytes()).hexdigest(),
            rendered_namespaces=self.expected)
        rows=[install,dict(stage="ownership",namespace_uids=self.owner),dict(stage="complete")]
        def load():
            status.read_bytes.return_value=b"".join(json.dumps(r).encode()+b"\n" for r in rows)
            return p2.verify_namespaces(self.items,self.uid)
        with mock.patch.multiple(p2.lab,LANE="p2",NAME=p2.offline.NAME,ROOT=root):
            self.assertEqual(load(),self.owner)
            for meta in (self.ns,self.items[1]["metadata"]):
                with mock.patch.dict(meta,uid="replacement"):
                    with self.assertRaises(ValueError):
                        load()
            with mock.patch.dict(install,chart_sha256="changed"):
                with self.assertRaises(ValueError):
                    load()
            with mock.patch.dict(install,rendered_namespaces=[]):
                with self.assertRaises(ValueError):
                    load()
            rows.pop()
            with self.assertRaises(ValueError):
                load()
