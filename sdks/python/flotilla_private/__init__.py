"""Private chat completions via a local proxy or the Flotilla Rust library."""

import ctypes
import json
import os
import sys
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener


class TruncatedStream(RuntimeError):
    """The stream ended before an authenticated final chunk."""


class Native:
    def __init__(self, path=None):
        name = {"darwin": "libflotilla_ffi.dylib", "win32": "flotilla_ffi.dll"}.get(
            sys.platform, "libflotilla_ffi.so"
        )
        if path is None:
            path = os.environ.get("FLOTILLA_FFI_LIBRARY")
        if path is None:
            path = Path(__file__).resolve().parent / name
        elif not Path(path).is_absolute():
            raise ValueError("FLOTILLA_FFI_LIBRARY or library must be an absolute path")
        self.lib = ctypes.CDLL(str(path))
        self.lib.flotilla_free_string.argtypes = [ctypes.c_void_p]
        self.lib.flotilla_free_string.restype = None

    def call(self, operation, value):
        function = getattr(self.lib, "flotilla_" + operation)
        function.argtypes = [ctypes.c_char_p]
        function.restype = ctypes.c_void_p
        result = function(json.dumps(value, allow_nan=False).encode())
        if not result:
            raise RuntimeError("Rust binding returned null")
        try:
            data = json.loads(ctypes.string_at(result))
        finally:
            self.lib.flotilla_free_string(result)
        if "error" in data:
            raise ValueError(data["error"])
        return data


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


class FlotillaPrivateClient:
    """Use proxy_url and a proxy token, or base_url, api_key and a pinned policy."""

    def __init__(self, *, api_key, proxy_url=None, base_url=None, policy=None,
                 library=None, require_post_quantum=True, padding_profile="standard"):
        if not api_key or bool(proxy_url) == bool(base_url):
            raise ValueError("supply a bearer token and one transport URL")
        self.url = (proxy_url or base_url).rstrip("/").removesuffix("/v1")
        parsed = urlsplit(self.url)
        if parsed.scheme not in ("http", "https") or parsed.username is not None:
            raise ValueError("invalid transport URL")
        if not parsed.hostname or parsed.query or parsed.fragment or "\\" in self.url:
            raise ValueError("invalid transport URL")
        local = parsed.hostname in ("localhost", "127.0.0.1")
        if parsed.scheme == "http" and not local:
            raise ValueError("remote coordinators require HTTPS")
        if proxy_url and not local:
            raise ValueError("proxy must be on loopback")
        if base_url and not policy:
            raise ValueError("native transport requires a pinned policy")
        self.native = Native(library) if base_url else None
        self.options = dict(policy=policy, require_post_quantum=require_post_quantum,
                            padding_profile=padding_profile)
        self.key = api_key
        self.http = build_opener(ProxyHandler({}), _NoRedirect())
        self.chat = SimpleNamespace(completions=self)

    def _request(self, path, body=None):
        headers = {"Authorization": "Bearer " + self.key, "Content-Type": "application/json"}
        data = None if body is None else json.dumps(body, allow_nan=False).encode()
        return self.http.open(Request(self.url + "/v1/" + path, data, headers), timeout=120)

    def _prepare(self, chat):
        with self._request("sealed/providers?" + urlencode({"model": chat["model"]})) as r:
            limit = 64 * 1024 * 1024
            body = r.read(limit + 1)
            if len(body) > limit:
                raise ValueError("oversized discovery response")
            providers = json.loads(body)["data"]
        for provider in providers:
            args = dict(self.options, provider=provider)
            try:
                self.native.call("verify_provider_attestation", args)
            except ValueError:
                continue
            return self.native.call("seal_request_v3", dict(args, chat=chat))
        raise ValueError("no locally verified v3 provider")

    def create(self, *, model, messages, stream=False, **options):
        chat = dict(options, model=model, messages=messages, stream=stream)
        if stream:
            return self._stream(chat)
        if not self.native:
            with self._request("chat/completions", chat) as response:
                return json.load(response)
        parts = []
        for item in self._stream(dict(chat, stream=True)):
            choice = item["choices"][0]
            parts.append(choice["delta"]["content"])
            finish = choice["finish_reason"]
        return {"object": "chat.completion", "model": model, "choices": [
            {"index": 0, "message": {"role": "assistant", "content": "".join(parts)},
             "finish_reason": finish}]}

    def _stream(self, chat):
        request = self._prepare(chat) if self.native else chat
        path = ("sealed/" if self.native else "") + "chat/completions"
        ended = False
        try:
            with self._request(path, request) as response:
                while line := response.readline(131073):
                    if len(line) > 131072:
                        raise ValueError("oversized event")
                    if not line.startswith(b"data:"):
                        continue
                    data = line[5:].strip()
                    if data == b"[DONE]":
                        if self.native:
                            raise TruncatedStream()
                        return
                    item = json.loads(data)
                    if "error" in item:
                        raise TruncatedStream(str(item["error"]))
                    if not self.native:
                        yield item
                        continue
                    if item.get("object") != "flotilla.sealed.chunk":
                        raise TruncatedStream()
                    plain = self.native.call("open_chunk_v3", {
                        "job_id": request["job_id"], "chunk": item})
                    ended = plain["last"]
                    yield {"object": "chat.completion.chunk", "model": chat["model"],
                           "choices": [{"index": 0, "delta": {"content": plain["delta"]},
                                        "finish_reason": plain["finish_reason"]}]}
                    if ended:
                        return
            raise TruncatedStream()
        finally:
            if self.native and not ended:
                try:
                    self.native.call("open_chunk_v3", {"job_id": request["job_id"], "chunk": None})
                except ValueError:
                    pass
