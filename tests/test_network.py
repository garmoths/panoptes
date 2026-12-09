"""Issue #11: certificate, DNS, hosting-network and registrar signals."""
import gzip
import json
import socket
import struct
import threading
from datetime import UTC, datetime, timedelta

import pytest

from modules.dataset import evaluate
from modules.dataset import network as dataset_network
from modules.dataset.store import Sample, Store
from modules.engine import domain_signals
from modules.engine import network_signals as net
from modules.engine import score as engine
from modules.engine.page_signals import Page
from modules.engine.signals import parse

NOW = datetime(2026, 12, 9, tzinfo=UTC)


# ── certificates ─────────────────────────────────────────────────────

def test_crtsh_entries_give_first_issue_date_and_bulk_size():
    entries = [
        {'not_before': '2026-12-05T10:00:00', 'issuer_name': "C=US, O=Let's Encrypt, CN=R11", 'name_value': 'login.kit.top\nkit.top'},
        {'not_before': '2026-12-07T10:00:00', 'issuer_name': 'C=US, O=Google Trust Services, CN=WE1',
         'name_value': '\n'.join(['kit.top'] + [f'other{i}.xyz' for i in range(11)])},
    ]
    assert net.summarize_certs(entries, 'kit.top') == {'first': '2026-12-05T10:00:00', 'issuer': "C=US, O=Let's Encrypt, CN=R11", 'bulk': 12}


def test_certspotter_shape_is_understood_too():
    entries = [{'not_before': '2025-01-01T00:00:00Z', 'dns_names': ['*.shop.example', 'shop.example'], 'issuer': {'friendly_name': 'Sectigo'}}]
    assert net.summarize_certs(entries, 'shop.example') == {'first': '2025-01-01T00:00:00', 'issuer': 'Sectigo', 'bulk': 1}
    assert net.summarize_certs([], 'shop.example') is None


class _Resp:
    def __init__(self, status, data):
        self.status_code, self._data = status, data

    def json(self):
        return self._data


def test_certificates_fall_back_to_certspotter_and_cache_both_hits_and_misses(monkeypatch):
    calls = []

    def fake_get(url, **kw):
        calls.append(url)
        if 'crt.sh' in url:
            return _Resp(502, None)
        return _Resp(200, [{'not_before': '2026-12-01T00:00:00Z', 'dns_names': ['kit.top'], 'issuer': {'name': 'R11'}}])
    monkeypatch.setattr(net, 'safe_get', fake_get)
    assert net.certificates('kit.top')['first'] == '2026-12-01T00:00:00'
    assert net.certificates('kit.top')['issuer'] == 'R11'
    assert len(calls) == 2, 'second call is served from the cache'

    def down(url, **kw):
        calls.append(url)
        raise ConnectionError('down')
    monkeypatch.setattr(net, 'safe_get', down)
    assert net.certificates('gone.top') is None
    assert net.certificates('gone.top') is None
    assert sum('gone.top' in c for c in calls) == 1, 'a miss is cached for an hour, not retried at once'


# ── DNS ──────────────────────────────────────────────────────────────

def _response(tid, qname, answers):
    """A DNS response: answers are (type, ttl, rdata-bytes); names use compression to the question."""
    q = b''.join(bytes([len(p)]) + p.encode() for p in qname.split('.')) + b'\0'
    out = struct.pack('!HHHHHH', tid, 0x8180, 1, len(answers), 0, 0) + q + struct.pack('!HH', answers[0][0] if answers else 1, 1)
    for rtype, ttl, rdata in answers:
        out += b'\xc0\x0c' + struct.pack('!HHIH', rtype, 1, ttl, len(rdata)) + rdata
    return out


def test_parse_a_and_ns_answers_with_name_compression():
    a = _response(7, 'kit.top', [(1, 60, socket.inet_aton('203.0.113.9'))])
    assert net.parse_answers(a, 1) == [('203.0.113.9', 60)]
    ns_rdata = b'\x03ns1\x08cheapdns\x03net\x00'
    ns = _response(8, 'kit.top', [(2, 3600, ns_rdata), (2, 3600, b'\x03ns2\xc0\x0c')])
    assert net.parse_answers(ns, 2) == [('ns1.cheapdns.net', 3600), ('ns2.kit.top', 3600)]
    nx = struct.pack('!HHHHHH', 9, 0x8183, 0, 0, 0, 0)
    assert net.parse_answers(nx, 1) == []


def test_dns_query_round_trip_against_a_local_server():
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(('127.0.0.1', 0))
    port = server.getsockname()[1]

    def serve():
        data, addr = server.recvfrom(512)
        tid = struct.unpack('!H', data[:2])[0]
        server.sendto(_response(tid, 'kit.top', [(1, 30, socket.inet_aton('198.51.100.4'))]), addr)
    t = threading.Thread(target=serve, daemon=True)
    t.start()
    assert net.dns_query('kit.top', 1, server='127.0.0.1', port=port) == [('198.51.100.4', 30)]
    t.join(2)
    server.close()


# ── hosting network ──────────────────────────────────────────────────

def _asn_table(path):
    rows = ['1.0.0.0\t1.0.0.255\t13335\tUS\tCLOUDFLARENET', '5.0.0.0\t5.0.255.255\t64500\tXX\tBULLETPROOF-HOSTING',
            '6.0.0.0\t6.0.0.255\t0\tNone\tNot routed']
    with gzip.open(path, 'wt') as f:
        f.write('\n'.join(rows) + '\n')


def test_asn_lookup_from_the_offline_table(tmp_path):
    path = tmp_path / 'ip2asn.tsv.gz'
    _asn_table(path)
    assert net.asn_for('5.0.10.1', path) == (64500, 'BULLETPROOF-HOSTING')
    assert net.asn_for('1.0.0.255', path) == (13335, 'CLOUDFLARENET')
    assert net.asn_for('6.0.0.1', path) is None, 'unrouted ranges are skipped'
    assert net.asn_for('9.9.9.9', path) is None
    assert net.asn_for('not-an-ip', path) is None
    assert net.asn_for('5.0.0.1', tmp_path / 'missing.gz') is None


def test_update_asn_table_downloads_and_validates(tmp_path, monkeypatch):
    src = tmp_path / 'src.gz'
    _asn_table(src)

    class Body:
        content = src.read_bytes()
    monkeypatch.setattr(net, 'safe_get', lambda *a, **k: Body())
    assert net.update_asn_table() == 2
    assert net.asn_for('5.0.0.9') == (64500, 'BULLETPROOF-HOSTING')


# ── signals ──────────────────────────────────────────────────────────

def test_new_and_bulk_certificates_and_risky_hosting_signals():
    info = net.NetInfo(cert_first=(NOW - timedelta(days=3)).isoformat()[:19], cert_bulk=25, asn=64500, as_name='BULLETPROOF-HOSTING')
    with net.using_risky({'64500': {'name': 'BULLETPROOF-HOSTING'}}):
        codes = {s.code: s for s in net.network_signals(info, now=NOW)}
    assert set(codes) == {'new_certificate', 'bulk_certificate', 'risky_hosting'}
    assert all(s.group == 'age' for s in codes.values())
    assert '3 gün' in codes['new_certificate'].reason and '25 farklı' in codes['bulk_certificate'].reason


def test_quiet_infrastructure_gives_no_signal():
    old = net.NetInfo(cert_first='2019-04-01T00:00:00', cert_bulk=2, asn=13335)
    assert net.network_signals(old, now=NOW) == []
    assert net.network_signals(None) == []
    assert net.network_signals(net.NetInfo(), now=NOW) == []


def test_registrar_comes_from_the_rdap_vcard(tmp_path, monkeypatch):
    rdap = {'events': [{'eventAction': 'registration', 'eventDate': '2026-12-01T00:00:00Z'}],
            'entities': [{'roles': ['registrant'], 'vcardArray': ['vcard', [['fn', {}, 'text', 'Redacted']]]},
                         {'roles': ['registrar'], 'vcardArray': ['vcard', [['version', {}, 'text', '4.0'], ['fn', {}, 'text', 'Cheap Names LLC']]]}]}
    assert domain_signals._registrar(rdap) == 'Cheap Names LLC'
    assert domain_signals._registrar({}) is None
    monkeypatch.setattr(domain_signals, 'CACHE_DIR', tmp_path)
    monkeypatch.setattr(domain_signals, '_bootstrap', lambda: {'top': 'https://rdap.example/'})

    class R:
        status_code = 200

        def json(self):
            return rdap
    monkeypatch.setattr(domain_signals, 'safe_get', lambda *a, **k: R())
    assert domain_signals.domain_created('kit.top').year == 2026
    assert domain_signals.domain_registrar('kit.top') == 'Cheap Names LLC'


# ── engine ───────────────────────────────────────────────────────────

def test_engine_adds_network_signals_from_the_lookup():
    info = net.NetInfo(cert_first=(datetime.now(UTC) - timedelta(days=1)).isoformat()[:19])
    _, signals, _, _ = engine.collect_url('https://kit.top/', fetch=lambda u: Page(u, 200, '<p>x</p>'),
                                          rdap=lambda r: None, network=lambda t: info)
    assert 'new_certificate' in {s.code for s in signals}


def test_network_lookup_follows_redirects_to_the_landing_site():
    seen = []
    engine.collect_url('https://short.example/x', fetch=lambda u: Page('https://landing-kit.top/a', 200, '<p>x</p>'),
                       rdap=lambda r: None, network=lambda t: seen.append(t.registrable) or None)
    assert seen == ['short.example', 'landing-kit.top']


def test_a_stub_fetcher_never_triggers_live_network_lookups(monkeypatch):
    monkeypatch.setattr(engine, 'live_network', lambda t: (_ for _ in ()).throw(AssertionError('network')))
    engine.collect_url('https://kit.top/', fetch=lambda u: None, rdap=lambda r: None)


def test_a_failing_lookup_never_breaks_a_check():
    _, signals, _, _ = engine.collect_url('https://kit.top/', fetch=lambda u: None, rdap=lambda r: None,
                                          network=lambda t: (_ for _ in ()).throw(RuntimeError('boom')))
    assert not {'new_certificate', 'bulk_certificate', 'risky_hosting'} & {s.code for s in signals}


# ── dataset ──────────────────────────────────────────────────────────

def _s(url, label, asn=None, **kw):
    return Sample(url, label, 'openphish' if label else 'tranco', '2026-12-09T00:00:00+00:00', 200, url, '<p>' + 'x' * 300 + '</p>',
                  network=net.NetInfo(asn=asn, as_name=f'AS{asn}', **kw).to_dict() if asn or kw else None)


def test_risky_networks_need_many_operators_and_almost_no_legit_sites():
    samples = [_s(f'https://op{i}-kit.top/', 1, asn=64500) for i in range(6)]
    samples += [_s(f'https://op{i}-kit.top/', 1, asn=13335) for i in range(6, 12)] + [_s(f'https://s{i}.com/', 0, asn=13335) for i in range(5)]
    samples += [_s(f'https://few{i}-kit.top/', 1, asn=64511) for i in range(3)]
    assert set(dataset_network.risky_networks(samples)) == {'64500'}


def test_distributions_compare_labels():
    fresh = (datetime.now(UTC) - timedelta(days=2)).isoformat()[:19]
    samples = [_s('https://a-kit.top/', 1, asn=1, cert_first=fresh, ttl=30), _s('https://b-kit.top/', 1, asn=1, cert_first='2020-01-01T00:00:00'),
               _s('https://shop.com/', 0, asn=2, cert_first='2018-01-01T00:00:00', ttl=3600)]
    d = dataset_network.distributions(samples)
    assert d['samples_with_network'] == {'phishing': 2, 'legit': 1}
    assert d['features']['new_certificate'] == {'phishing': 0.5, 'legit': 0.0}
    assert d['features']['short_ttl'] == {'phishing': 0.5, 'legit': 0.0}


def test_network_data_round_trips_and_backfills(tmp_path, monkeypatch):
    store = Store(tmp_path)
    store.add(_s('https://a-kit.top/', 1, asn=64500))
    store.add(_s('https://old.example/', 0))
    assert {s.url: s.network for s in store.load()}['https://a-kit.top/']['asn'] == 64500
    monkeypatch.setattr(dataset_network, 'live_network', lambda t: net.NetInfo(asn=13335))
    assert dataset_network.backfill(store) == 1
    assert {s.url: s.network for s in store.load()}['https://old.example/']['asn'] == 13335


def test_evaluation_learns_risky_networks_from_the_tuning_half_only(tmp_path, monkeypatch):
    store = Store(tmp_path)
    held = [u for u in (f'https://h{i}-kit.top/' for i in range(60)) if evaluate.held_out(u)][:6]
    for url in held:
        store.add(_s(url, 1, asn=64500))
    monkeypatch.setattr(net, 'RISKY_ASN_FILE', tmp_path / 'risky.json')
    net.RISKY_ASN_FILE.write_text(json.dumps({'asns': {'64500': {}}}))  # a full-data index that would leak
    rows = evaluate.run(store, record=False)
    assert rows['signal_support'].get('risky_hosting') is None


def test_signal_support_counts_each_signal_per_label():
    rows = [evaluate.Scored(_s('https://a-kit.top/', 1), [net.Signal('new_certificate', 12, 'x')], 30),
            evaluate.Scored(_s('https://shop.com/', 0), [net.Signal('new_certificate', 12, 'x')], 10)]
    assert evaluate.report(rows)['signal_support'] == {'new_certificate': {'legit': 1, 'phishing': 1}}


@pytest.mark.parametrize('host', ['kit.top'])
def test_network_info_combines_parts_and_survives_failures(host, monkeypatch, tmp_path):
    monkeypatch.setattr(net, 'certificates', lambda r: {'first': '2026-12-08T00:00:00', 'issuer': 'R11', 'bulk': 3})
    monkeypatch.setattr(net, 'dns', lambda h, r: {'ip': '5.0.0.7', 'ttl': 60, 'ns': ['ns1.cheapdns.net']})
    _asn_table(net.ASN_TABLE.parent.mkdir(parents=True, exist_ok=True) or net.ASN_TABLE)
    info = net.network_info(parse(host), 'Cheap Names LLC')
    assert (info.asn, info.ttl, info.registrar, info.cert_bulk) == (64500, 60, 'Cheap Names LLC', 3)
    monkeypatch.setattr(net, 'dns', lambda h, r: (_ for _ in ()).throw(OSError('no network')))
    assert net.network_info(parse(host)).ip is None


# ── DNS signals ──────────────────────────────────────────────────────

def test_ns_provider_is_the_registrable_domain_of_the_name_server():
    assert net.ns_provider('ns1.cloudflare.com.') == 'cloudflare'
    assert net.ns_provider('NS2.AFRAID.ORG') == 'afraid'
    assert net.ns_provider('ns-12.awsdns-01.co.uk') == net.ns_provider('ns-9.awsdns-59.org') == 'awsdns'
    assert net.ns_provider('ns1.vercel-dns-3.com') == 'vercel-dns'
    assert net.ns_provider('') == ''


def test_free_dynamic_dns_is_a_signal_and_short_ttl_is_not():
    info = net.NetInfo(ns=['ns1.afraid.org', 'ns2.afraid.org'], ttl=30)
    codes = {s.code: s for s in net.network_signals(info, now=NOW)}
    assert set(codes) == {'free_dns'}, 'short TTLs mark CDNs more than phishing (measured): distribution only'
    assert 'afraid' in codes['free_dns'].reason and codes['free_dns'].group == 'age'


def test_common_dns_setups_stay_quiet():
    for info in (net.NetInfo(ns=['ns1.cloudflare.com'], ttl=300),        # Cloudflare proxy
                 net.NetInfo(ns=['ns-1.awsdns-01.com'], ttl=60),          # AWS load balancer
                 net.NetInfo(ns=['ns1.turkticaret.net'], ttl=3600)):
        assert net.network_signals(info, now=NOW) == []


def test_learned_risky_dns_provider_is_a_signal_but_free_dns_wins():
    with net.using_risky({}, {'cheapns': {'name': 'cheapns'}}):
        assert [s.code for s in net.network_signals(net.NetInfo(ns=['a.cheapns.top']), now=NOW)] == ['risky_dns']
        both = net.NetInfo(ns=['a.cheapns.top', 'ns1.duckdns.org'])
        assert [s.code for s in net.network_signals(both, now=NOW)] == ['free_dns']
    assert net.network_signals(net.NetInfo(ns=['a.cheapns.top']), now=NOW) == []


def test_risky_dns_file_is_read_with_the_asns(tmp_path):
    path = tmp_path / 'risky.json'
    path.write_text(json.dumps({'asns': {'64500': {}}, 'ns': {'cheapns': {}}}))
    assert set(net.risky_asns(path)) == {'64500'} and set(net.risky_ns(path)) == {'cheapns'}
    old = tmp_path / 'old.json'
    old.write_text(json.dumps({'asns': {'1': {}}}))       # files written before DNS learning
    assert net.risky_ns(old) == {} and set(net.risky_asns(old)) == {'1'}


def test_risky_dns_providers_are_learned_like_networks():
    samples = [_s(f'https://op{i}-kit.top/', 1, ns=[f'ns{i % 2}.cheapns.top']) for i in range(6)]
    samples += [_s(f'https://op{i}-kit.top/', 1, ns=['ns1.cloudflare.com']) for i in range(6, 12)]
    samples += [_s(f'https://s{i}.com/', 0, ns=['ns2.cloudflare.com']) for i in range(4)]
    learned = dataset_network.risky_dns(samples)
    assert set(learned) == {'cheapns'} and learned['cheapns']['operators'] == 6


def test_build_and_save_writes_dns_providers(tmp_path, monkeypatch):
    store = Store(tmp_path)
    for i in range(6):
        store.add(_s(f'https://op{i}-kit.top/', 1, asn=64500, ns=['a.cheapns.top']))
    monkeypatch.setattr(net, 'RISKY_ASN_FILE', tmp_path / 'risky.json')
    out = dataset_network.build_and_save(store)
    assert set(out['risky_dns']) == {'cheapns'} and set(out['risky_networks']) == {'64500'}
    assert set(net.risky_ns()) == {'cheapns'}
    assert out['top_ns_provider']['phishing'][0] == ('cheapns', 6)



def test_a_brand_on_its_own_infrastructure_gets_no_learned_signal():
    info = net.NetInfo(asn=15169, as_name='GOOGLE', ns=['ns1.google.com'])
    with net.using_risky({'15169': {}}, {'google': {}}):
        assert net.network_signals(info, now=NOW, t=parse('https://accounts.google.com/')) == []
        assert {s.code for s in net.network_signals(info, now=NOW, t=parse('https://sites-kit.top/'))} == {'risky_hosting', 'risky_dns'}
        # A site running its own name servers says nothing about a provider.
        self_hosted = net.NetInfo(ns=['ns1.google-kit.top'])
        assert net.network_signals(self_hosted, now=NOW, t=parse('https://google-kit.top/')) == []
