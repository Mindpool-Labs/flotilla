import os
import io
import json
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

SDK = Path(__file__).resolve().parents[1]
ROOT = SDK.parents[1]
sys.path.insert(0, str(SDK))
from flotilla_private import Native, FlotillaPrivateClient, TruncatedStream

LIB = ROOT / "target/debug" / ("libflotilla_ffi.dylib" if sys.platform == "darwin"
                               else "libflotilla_ffi.so")
CHAT = dict(model="llama3", messages=[{"role": "user", "content": "private text"}])


class LibraryTest(unittest.TestCase):
    def test_relative_library_is_rejected_before_loading(self):
        for path in ("libflotilla_ffi.so", "./local/lib.so", ""):
            with patch.dict(os.environ, FLOTILLA_FFI_LIBRARY=path), patch("ctypes.CDLL") as load:
                with self.assertRaises(ValueError):
                    Native()
                load.assert_not_called()


class PrivateTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        subprocess.run(["cargo", "build", "--offline", "-p", "flotilla-ffi",
                        "--example", "test_provider"], cwd=ROOT, check=True)
        cls.peer = subprocess.Popen([ROOT / "target/debug/examples/test_provider"],
                                    text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        cls.fixture = json.loads(cls.peer.stdout.readline())

    @classmethod
    def tearDownClass(cls):
        cls.peer.stdin.close()
        cls.peer.stdout.close()
        assert cls.peer.wait(timeout=5) == 0

    def client(self, pq=True):
        return FlotillaPrivateClient(base_url="http://localhost", api_key="test",
                                     policy=self.fixture["policy"], library=str(LIB),
                                     require_post_quantum=pq, padding_profile="strict")

    def transport(self, path, body=None):
        if body is None:
            return io.BytesIO(json.dumps({"data": [self.fixture["provider"]]}).encode())
        self.assertNotIn("private text", json.dumps(body))
        self.assertEqual(body["suite"], self.expected)
        self.peer.stdin.write(json.dumps(body) + "\n")
        self.peer.stdin.flush()
        chunks = json.loads(self.peer.stdout.readline())
        if getattr(self, "truncate", False):
            chunks.pop()
        return io.BytesIO(b"".join(b"data: " + json.dumps(v).encode() + b"\n\n" for v in chunks))

    def test_real_ffi_roundtrip(self):
        for pq in [True, False]:
            self.expected = "xwing_hybrid" if pq else "x25519_hpke"
            client = self.client(pq)
            with patch.object(client, "_request", self.transport):
                result = client.chat.completions.create(**CHAT)
                self.assertEqual(result["choices"][0]["message"]["content"], "private text")

    def test_ffi_rejects_substituted_key(self):
        value = dict(self.fixture, provider=dict(self.fixture["provider"], xwing_pubkey="0x" + "00"*1216))
        with self.assertRaises(ValueError):
            self.client().native.call("verify_provider_attestation", value)

    def test_ffi_truncation(self):
        self.expected, self.truncate = "xwing_hybrid", True
        client = self.client()
        with patch.object(client, "_request", self.transport), self.assertRaises(TruncatedStream):
            list(client.chat.completions.create(**CHAT, stream=True))

    def test_limits_and_transport(self):
        with self.assertRaises(ValueError):
            FlotillaPrivateClient(base_url="http://remote.test", api_key="token", policy={"a": 1})
        proxy = FlotillaPrivateClient(proxy_url="http://localhost", api_key="token")
        with patch.object(proxy, "_request", return_value=io.BytesIO(b"x" * 131073 + b"\n")):
            with self.assertRaisesRegex(ValueError, "oversized event"):
                list(proxy.chat.completions.create(**CHAT, stream=True))

    def test_proxy_auth(self):
        client = FlotillaPrivateClient(proxy_url="http://127.0.0.1:8787", api_key="token")
        with patch.object(client.http, "open", return_value=io.BytesIO(b'{"choices":[]}')) as send:
            self.assertEqual(client.chat.completions.create(**CHAT), {"choices": []})
            self.assertEqual(send.call_args.args[0].get_header("Authorization"), "Bearer token")
