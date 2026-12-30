# SPDX-License-Identifier: Apache-2.0
"""Linux CI. Doubles exclusivement, aucune émission réseau."""
from pathlib import Path
import hashlib
import os
import sys
import unittest
from unittest.mock import patch, mock_open
from urllib.parse import parse_qs

sys.path.insert(0,str(Path(__file__).resolve().parent))
import dual as d

ENV = dict(AZURE_TENANT_ID="1"*8+"-1111-1111-1111-"+"1"*12,
           TRG_PRIMARY_CLIENT_ID="2"*8+"-2222-2222-2222-"+"2"*12,
           TRG_SECONDARY_CLIENT_ID="3"*8+"-3333-3333-3333-"+"3"*12,
           TRG_PRIMARY="testaaa",TRG_SECONDARY="testbbb")
NAME, RAW = "q1/node/00001.bin", b"fixture"


class Copies(unittest.TestCase):
    def setUp(self):
        d._cache.clear()
        self.addCleanup(d._cache.clear)
        self.enterContext(patch.dict(os.environ, ENV, clear=True))
        self.enterContext(patch.object(d.time,"sleep"))
        self.enterContext(patch("builtins.open",mock_open(read_data=b"aa.bb.cc")))
        self.calls = []
        self.codes = []
        self.wrong = False
        self.enterContext(patch.object(d,"_request",side_effect=self.request))

    def request(self,method,host,path,headers,body,limit):
        if method=="POST":
            self.calls.append(("POST",parse_qs(body.decode())["client_id"][0]))
            return 200,{},b'{"access_token":"fake","token_type":"Bearer","expires_in":3600}'
        self.calls.append((method,host))
        self.assertIn(host,["testaaa.blob.core.windows.net","testbbb.blob.core.windows.net"])
        self.assertEqual(path,"/trg-qualification-01/"+NAME)
        h = {"x-ms-server-encrypted":"true","x-ms-request-server-encrypted":"true","etag":"fixture",
             "x-ms-request-id":"fixture","x-ms-blob-type":"BlockBlob"}
        if method=="PUT":
            self.assertEqual(headers["If-None-Match"],"*")
            self.assertEqual(body,RAW)
            code = self.codes.pop(0) if self.codes else 201
            h["x-ms-error-code"] = "BlobAlreadyExists" if code==409 else "ConditionNotMet"
            return code,h,b""
        self.assertEqual(method,"GET")
        return 200,h,b"different" if self.wrong else RAW

    def test_creation(self):
        self.assertEqual(d.put(NAME,RAW),hashlib.sha256(RAW).hexdigest())
        self.assertEqual([x for k,x in self.calls if k=="POST"],
                         [ENV["TRG_PRIMARY_CLIENT_ID"],ENV["TRG_SECONDARY_CLIENT_ID"]])
        self.assertEqual([k for k,_ in self.calls if k!="POST"],["PUT","PUT","GET","GET"])

    def test_retry_conflict(self):
        self.codes = [503,429,409,412]
        self.assertEqual(d.put(NAME,RAW),hashlib.sha256(RAW).hexdigest())
        self.assertEqual(sum(k=="GET" for k,_ in self.calls),4)

    def test_divergence(self):
        self.codes,self.wrong = [412],True
        with self.assertRaisesRegex(d.Fault,"divergence"):
            d.put(NAME,RAW)
        self.assertEqual(sum(k=="PUT" for k,_ in self.calls),1)

    def test_bounded(self):
        self.codes = [500,503,503]
        with self.assertRaisesRegex(d.Fault,"retry_storage"):
            d.put(NAME,RAW)
        self.assertEqual(sum(k=="PUT" for k,_ in self.calls),3)

    def test_boundaries(self):
        for size in (1, 5_000_000, 5*1024*1024):
            payload = b"x"*size
            with patch.object(d, "_transfer",return_value=("etag",payload)) as transfer:
                self.assertEqual(d.put(NAME,payload),hashlib.sha256(payload).hexdigest())
                self.assertEqual(transfer.call_count,4)
        for payload in (b"", b"x"*(5*1024*1024+1)):
            with self.assertRaisesRegex(d.Fault, "blob_size"):
                d.put(NAME,payload)
        self.assertFalse(self.calls)

    def test_scope(self):
        for name in ("q1/", "q1/../other", "q1/a?b", "q2/a", "q1/slash%2F", "/q1/a"):
            with self.assertRaises(d.Fault):
                d.put(name,RAW)
        os.environ["TRG_SECONDARY_CLIENT_ID"] = ENV["TRG_PRIMARY_CLIENT_ID"]
        with self.assertRaises(d.Fault):
            d.put(NAME,RAW)
        self.assertFalse(self.calls)


if __name__=="__main__":
    unittest.main()
