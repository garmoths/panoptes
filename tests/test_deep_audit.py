"""Regression cases found by tracing real inputs through legacy modules."""

import pytest


def redirect_pool(monkeypatch, location):
    import socket

    import urllib3
    calls = []
    monkeypatch.setattr(socket, 'getaddrinfo', lambda *a, **k: [(2, 1, 6, '', ('93.184.216.34', 443))])
    class Response:
        def __init__(self, first):
            self.status = 302 if first else 200
            self.headers = {'Location': location} if first else {}
        def stream(self, *args, **kwargs):
            yield b'ok'
        def tell(self):
            return 2
        def close(self):
            pass
    class Pool:
        def __init__(self, *args, **kwargs):
            pass
        def urlopen(self, method, path, **kwargs):
            calls.append({'method': method, **kwargs})
            return Response(len(calls) == 1)
        def close(self):
            pass
    monkeypatch.setattr(urllib3, 'HTTPSConnectionPool', Pool)
    monkeypatch.setattr(urllib3, 'HTTPConnectionPool', Pool)
    return calls


def test_cross_origin_redirect_does_not_forward_custom_secrets(monkeypatch):
    from app.outbound import safe_request
    calls = redirect_pool(monkeypatch, 'https://other.example/')
    safe_request('GET', 'https://source.example', headers={'X-API-Key': 'secret', 'Referer': 'private', 'Authorization': 'secret', 'User-Agent': 'scanner'})
    assert len(calls) == 2
    assert calls[1]['headers'] == {'Accept-Encoding': 'gzip, deflate', 'Host': 'other.example', 'User-Agent': 'scanner'}


@pytest.mark.parametrize('method,body,location', [('POST', b'private', 'https://other.example/'), ('GET', None, 'http://source.example/')])
def test_redirect_rejects_body_leaks_and_tls_downgrades(monkeypatch, method, body, location):
    from app.outbound import UnsafeTarget, safe_request
    calls = redirect_pool(monkeypatch, location)
    with pytest.raises(UnsafeTarget):
        safe_request(method, 'https://source.example/', data=body)
    assert len(calls) == 1

