"""Public client regression tests, no network calls."""
import copy
import json
import unittest
from unittest.mock import patch
from watchroot_lib import verify as feed


class Checks(unittest.TestCase):
    def test_repo(self):
        for name in ("owner/..","repo","https://example.org/x","other/repo/branch","OWNER/REPO"):
            with self.assertRaises(ValueError):
                feed.download(name)

    def test_download(self):
        with patch.object(feed,"build_opener") as client:
            response=client.return_value.open.return_value.__enter__.return_value
            response.status=200
            response.read.return_value=b"data"
            self.assertEqual(feed.download("example/watchroot"),b"data")
            req=client.return_value.open.call_args[0][0]
            self.assertEqual(req.full_url,"https://raw.githubusercontent.com/example/watchroot/main/signatures.json")
            response.status=206
            with self.assertRaises(ValueError):
                feed.download("example/watchroot")

    def test_unsigned(self):
        for raw in (b"{}",b"not JSON",b'{"format":"x","format":"y"}',feed.SEED.read_bytes()):
            with self.assertRaises(ValueError):
                feed.checked(raw,{"repository":"example/watchroot"})

    def test_revision_rules(self):
        base={"payload":{"database":feed.read_signatures(feed.SEED),"sources":{}},"sha256":"01"}
        self.assertFalse(feed.compare(base,base))
        other=copy.deepcopy(base)
        other["sha256"]="02"
        with self.assertRaisesRegex(ValueError,"same revision"):
            feed.compare(base,other)
        other["payload"]["database"]["revision"]+=1
        with self.assertRaisesRegex(ValueError,"rollback"):
            feed.compare(other,base)
        other["payload"]["database"]["sha256"].popitem()
        with self.assertRaisesRegex(ValueError,"remove"):
            feed.compare(base,other)

    def test_signature_required(self):
        data={"repository":"example/watchroot","database":feed.read_signatures(feed.SEED),"sources":{}}
        raw={"format":feed.FORMAT,"payload":data,"sha256":feed.digest(feed.canonical(data)),"ed25519":None}
        with self.assertRaisesRegex(ValueError,"signature encoding"):
            feed.checked(json.dumps(raw).encode(),{"repository":"example/watchroot"})


if __name__=="__main__":
    unittest.main()
