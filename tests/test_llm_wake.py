"""Tests of llm-wake: cargo builds it, it is started against a fake LM Studio on 127.0.0.1, its magic packet goes to a
UDP socket of the test, and that socket "wakes" the fake. The Rust unit tests (the plug watchdog) run through cargo test.

Run: python3 -m unittest discover -s tests
"""
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request

CRATE = Path(__file__).resolve().parents[1]
TARGET = CRATE / 'target'
BINARY = TARGET / 'release' / 'llm-wake'
MAC = '00:11:22:33:44:55'


def cargo(*args):
    return subprocess.run(['cargo', *args, '--release', '--manifest-path', str(CRATE / 'Cargo.toml'),
                           '--target-dir', str(TARGET)], capture_output=True, text=True, timeout=600)


def setUpModule():
    built = cargo('build')
    if built.returncode:
        raise RuntimeError(f'cargo build failed:\n{built.stderr}')


# what LM Studio 0.4.24 streams when the model is unloaded under a running completion (seen 2026-11-24)
UNLOADED = (b'event: error\ndata: {"error":{"message":"Model is unloaded."},"message":"Model is unloaded."}\n\n')
# what LM Studio 0.4.24 answers to a completion in the first second of its server after a boot (seen 2026-11-28)
NO_MODELS = b'{"error":"No models loaded. Please load a model in the developer page or use the \'lms load\' command."}'
MODELS = {'object': 'list', 'data': [{'id': 'qwen/qwen3.8-27b', 'object': 'model'}]}


class FakeLmStudio(BaseHTTPRequestHandler):
    """/v1/models, and an echo of the request streamed back in two chunks like an SSE completion."""

    # headers of the last request, to see what the proxy passes on
    last_headers = None
    # the next POSTs answered with 500, like LM Studio while the model loads after a boot
    fail_next = 0
    # the next POSTs get 200 and an SSE error event: LM Studio unloaded the model by TTL as the PC woke up
    unload_next = 0
    # the next POSTs get 400 "No models loaded": LM Studio right after its server starts on a boot
    no_models_next = 0
    # seconds of silence after the headers, like LM Studio while it processes a long prompt
    first_event_delay = 0.0
    posts = 0

    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path not in ('/v1/models', '/api/v1/models'):
            self.send_error(404)
            return
        body = json.dumps(MODELS).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        FakeLmStudio.last_headers = dict(self.headers)
        FakeLmStudio.posts += 1
        body = self.rfile.read(int(self.headers['Content-Length']))
        if FakeLmStudio.fail_next > 0:
            FakeLmStudio.fail_next -= 1
            self.send_error(500, 'model is loading')
            return
        if FakeLmStudio.no_models_next > 0:
            FakeLmStudio.no_models_next -= 1
            self.send_response(400)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(NO_MODELS)))
            self.end_headers()
            self.wfile.write(NO_MODELS)
            return
        self.send_response(200)
        self.send_header('Content-Type', 'text/event-stream')
        self.send_header('Transfer-Encoding', 'chunked')
        self.end_headers()
        self.wfile.flush()
        parts = [b'data: ' + body + b'\n\n', b'data: [DONE]\n\n']
        if FakeLmStudio.unload_next > 0:
            FakeLmStudio.unload_next -= 1
            parts = [UNLOADED]
        time.sleep(FakeLmStudio.first_event_delay)
        for part in parts:
            self.wfile.write(b'%x\r\n%s\r\n' % (len(part), part))
            self.wfile.flush()
            time.sleep(0.05)
        self.wfile.write(b'0\r\n\r\n')


def free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


class Upstream:
    def __init__(self, port):
        self.port = port
        self.server = None

    def start(self):
        self.server = ThreadingHTTPServer(('127.0.0.1', self.port), FakeLmStudio)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def stop(self):
        if self.server:
            self.server.shutdown()
            self.server.server_close()
            self.server = None


class WakeListener:
    """The PC's network card: every magic packet for MAC calls wake()."""

    def __init__(self, wake):
        self.wake, self.packets = wake, []
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(('127.0.0.1', 0))
        self.sock.settimeout(0.1)
        self.port = self.sock.getsockname()[1]
        self.running = True
        threading.Thread(target=self.listen, daemon=True).start()

    def listen(self):
        while self.running:
            try:
                packet, _ = self.sock.recvfrom(1024)
            except OSError:
                continue
            self.packets.append(packet)
            if packet == b'\xff' * 6 + bytes.fromhex(MAC.replace(':', '')) * 16:
                self.wake()

    def stop(self):
        self.running = False
        self.sock.close()


def start_binary(test, upstream_url, wake, env=None, **options):
    listener = WakeListener(wake)
    test.addCleanup(listener.stop)
    port = free_port()
    argv = [str(BINARY), '--listen', f'127.0.0.1:{port}', '--upstream', upstream_url, '--mac', MAC,
            '--broadcast', f'127.0.0.1:{listener.port}']
    for name, value in options.items():
        if value is not None:
            argv += ['--' + name.replace('_', '-'), str(value)]
    process = subprocess.Popen(argv, env={**os.environ, **(env or {})}, stderr=subprocess.DEVNULL)
    test.addCleanup(process.wait)
    test.addCleanup(process.kill)
    deadline = time.monotonic() + 5
    while True:
        try:
            socket.create_connection(('127.0.0.1', port), timeout=0.2).close()
            break
        except OSError:
            if time.monotonic() > deadline or process.poll() is not None:
                raise
            time.sleep(0.02)
    return f'http://127.0.0.1:{port}', listener


class ProxyTest(unittest.TestCase):
    def setUp(self):
        FakeLmStudio.fail_next = 0
        FakeLmStudio.unload_next = 0
        FakeLmStudio.no_models_next = 0
        FakeLmStudio.first_event_delay = 0.0
        FakeLmStudio.posts = 0
        self.upstream = Upstream(free_port())
        self.wakes = []
        self.cache = Path(tempfile.mkdtemp())
        self.addCleanup(self.upstream.stop)

    def start_proxy(self, wake=None, wake_timeout=5.0, grace=0.0, resend=10.0, api_key=None, retry_window=60.0):
        def default_wake():
            self.wakes.append(time.monotonic())
            # the PC boots for a while before the server answers
            threading.Timer(0.5, self.upstream.start).start()

        url, self.listener = start_binary(
            self, f'http://127.0.0.1:{self.upstream.port}', wake or default_wake,
            env={'LLM_WAKE_API_KEY': api_key or ''},
            wake_timeout=wake_timeout, grace=grace, poll=0.1, resend=resend, cache_dir=self.cache,
            retry_window=retry_window,
        )
        return url

    def post(self, base, payload, headers=None):
        request = urllib.request.Request(
            base + '/v1/chat/completions',
            data=json.dumps(payload).encode(),
            headers={'Content-Type': 'application/json', **(headers or {})},
        )
        with urllib.request.urlopen(request, timeout=20) as response:
            return response.status, response.headers.get('Content-Type'), response.read()

    def get(self, base, path, headers=None):
        try:
            with urllib.request.urlopen(urllib.request.Request(base + path, headers=headers or {}), timeout=20) as response:
                return response.status, response.read()
        except urllib.error.HTTPError as error:
            return error.code, error.read()

    def test_magic_packet_is_six_ff_and_sixteen_macs(self):
        url = self.start_proxy(wake=lambda: self.wakes.append(time.monotonic()), wake_timeout=0.3)
        with self.assertRaises(urllib.error.HTTPError):
            self.post(url, {})
        packet = self.listener.packets[0]
        self.assertEqual(len(packet), 102)
        self.assertEqual(packet[:6], b'\xff' * 6)
        self.assertEqual(packet[6:], bytes.fromhex('001122334455') * 16)

    def test_refuses_a_bad_mac_at_start(self):
        result = subprocess.run([str(BINARY), '--upstream', 'http://127.0.0.1:1', '--mac', '00:11'],
                                capture_output=True, timeout=5)
        self.assertNotEqual(result.returncode, 0)

    def test_forwards_a_streamed_completion_when_the_pc_is_up(self):
        self.upstream.start()
        base = self.start_proxy()
        status, content_type, body = self.post(base, {'model': 'qwen/qwen3.8-27b', 'stream': True})
        self.assertEqual(status, 200)
        self.assertEqual(content_type, 'text/event-stream')
        self.assertEqual(body, b'data: {"model": "qwen/qwen3.8-27b", "stream": true}\n\ndata: [DONE]\n\n')
        self.assertEqual(self.wakes, [])

    def test_wakes_the_pc_and_holds_the_request_until_it_answers(self):
        base = self.start_proxy(grace=0.3)
        started = time.monotonic()
        status, _, body = self.post(base, {'model': 'qwen/qwen3.8-27b'})
        self.assertEqual(status, 200)
        self.assertIn(b'qwen/qwen3.8-27b', body)
        self.assertEqual(len(self.wakes), 1)
        # boot (0.5 s) plus the grace after the first answer
        self.assertGreaterEqual(time.monotonic() - started, 0.8)

    def test_parallel_requests_share_one_wake(self):
        base = self.start_proxy()
        with ThreadPoolExecutor(4) as pool:
            results = list(pool.map(lambda i: self.post(base, {'n': i}), range(4)))
        self.assertEqual([r[0] for r in results], [200] * 4)
        self.assertEqual(len(self.wakes), 1)

    def test_gives_up_with_504_when_the_pc_does_not_answer(self):
        base = self.start_proxy(wake=lambda: self.wakes.append(time.monotonic()), wake_timeout=0.5)
        with self.assertRaises(urllib.error.HTTPError) as caught:
            self.post(base, {'model': 'qwen/qwen3.8-27b'})
        self.assertEqual(caught.exception.code, 504)
        self.assertIn('error', json.loads(caught.exception.read()))
        self.assertEqual(len(self.wakes), 1)

    def test_repeats_the_magic_packet_while_waiting(self):
        # a packet sent while the PC is still shutting down is lost; the next one wakes it
        def wake_on_second_packet():
            self.wakes.append(time.monotonic())
            if len(self.wakes) == 2:
                self.upstream.start()

        base = self.start_proxy(wake=wake_on_second_packet, wake_timeout=3.0, resend=0.3)
        status, _, _ = self.post(base, {'model': 'qwen/qwen3.8-27b'})
        self.assertEqual(status, 200)
        self.assertEqual(len(self.wakes), 2)

    def test_model_lists_are_served_from_cache_without_waking(self):
        # opencode and bb read the lists on their own; only a request for the model may wake the PC
        self.upstream.start()
        base = self.start_proxy()
        for path in ['/v1/models', '/api/v1/models']:
            self.assertEqual(self.get(base, path), (200, json.dumps(MODELS).encode()))
        self.upstream.stop()
        for path in ['/v1/models', '/api/v1/models']:
            status, body = self.get(base, path)
            self.assertEqual((status, json.loads(body)), (200, MODELS))
        self.assertEqual(self.wakes, [])

    def test_get_without_cache_does_not_wake(self):
        base = self.start_proxy()
        for path in ['/v1/models', '/api/v1/models', '/api/v0/models']:
            status, _ = self.get(base, path)
            self.assertEqual(status, 503)
        self.assertEqual(self.wakes, [])

    def test_health_reports_the_upstream_without_waking(self):
        base = self.start_proxy()
        status, body = self.get(base, '/llm-wake/health')
        self.assertEqual((status, json.loads(body)['upstream']), (200, False))
        self.upstream.start()
        status, body = self.get(base, '/llm-wake/health')
        self.assertEqual((status, json.loads(body)['upstream']), (200, True))
        self.assertEqual(self.wakes, [])


    def test_with_a_key_a_request_without_it_gets_401_and_does_not_wake(self):
        base = self.start_proxy(api_key='secret')
        for headers in [None, {'Authorization': 'Bearer wrong'}, {'Authorization': 'secret'}]:
            with self.assertRaises(urllib.error.HTTPError) as caught:
                self.post(base, {'model': 'qwen/qwen3.8-27b'}, headers=headers)
            self.assertEqual(caught.exception.code, 401)
            self.assertEqual(json.loads(caught.exception.read())['error']['type'], 'llm_wake_unauthorized')
        status, _ = self.get(base, '/v1/models')
        self.assertEqual(status, 401)
        self.assertEqual(self.wakes, [])

    def test_with_the_key_the_request_goes_through_without_it(self):
        base = self.start_proxy(api_key='secret')
        status, _, body = self.post(base, {'model': 'qwen/qwen3.8-27b'}, headers={'Authorization': 'Bearer secret'})
        self.assertEqual(status, 200)
        self.assertIn(b'qwen/qwen3.8-27b', body)
        self.assertEqual(len(self.wakes), 1)
        # the key is the proxy's own; the server on the PC does not get it
        self.assertNotIn('Authorization', FakeLmStudio.last_headers)

    def test_health_needs_no_key(self):
        base = self.start_proxy(api_key='secret')
        status, body = self.get(base, '/llm-wake/health')
        self.assertEqual((status, json.loads(body)['upstream']), (200, False))


    def test_after_a_wake_a_5xx_is_retried_until_the_model_answers(self):
        # no fixed pause: the request goes at once and is repeated while the server still fails
        FakeLmStudio.fail_next = 2
        base = self.start_proxy(grace=0.0)
        status, _, body = self.post(base, {'model': 'qwen/qwen3.8-27b'})
        self.assertEqual(status, 200)
        self.assertIn(b'qwen/qwen3.8-27b', body)
        self.assertEqual(FakeLmStudio.posts, 3)
        self.assertEqual(len(self.wakes), 1)

    def test_without_a_wake_a_5xx_reaches_the_client(self):
        # a server that was up all along has a real error: it must not be hidden
        self.upstream.start()
        FakeLmStudio.fail_next = 1
        base = self.start_proxy()
        with self.assertRaises(urllib.error.HTTPError) as caught:
            self.post(base, {'model': 'qwen/qwen3.8-27b'})
        self.assertEqual(caught.exception.code, 500)
        self.assertEqual(FakeLmStudio.posts, 1)

    def test_after_a_wake_an_unloaded_model_error_is_retried(self):
        # LM Studio unloads the model by TTL right after the PC wakes and answers 200 with an SSE error event
        FakeLmStudio.unload_next = 1
        base = self.start_proxy()
        status, _, body = self.post(base, {'model': 'qwen/qwen3.8-27b', 'stream': True})
        self.assertEqual(status, 200)
        self.assertEqual(body, b'data: {"model": "qwen/qwen3.8-27b", "stream": true}\n\ndata: [DONE]\n\n')
        self.assertEqual(FakeLmStudio.posts, 2)
        self.assertEqual(len(self.wakes), 1)

    def test_without_a_wake_an_unloaded_model_error_reaches_the_client(self):
        self.upstream.start()
        FakeLmStudio.unload_next = 1
        base = self.start_proxy()
        status, _, body = self.post(base, {'model': 'qwen/qwen3.8-27b', 'stream': True})
        self.assertEqual((status, body), (200, UNLOADED))
        self.assertEqual(FakeLmStudio.posts, 1)

    def test_a_silent_stream_after_a_wake_is_not_held_past_the_retry_window(self):
        # LM Studio sends nothing while it processes a long prompt; the client must get the headers by the window's end
        FakeLmStudio.first_event_delay = 2.0
        base = self.start_proxy(retry_window=0.5)
        request = urllib.request.Request(base + '/v1/chat/completions', data=b'{"stream": true}',
                                         headers={'Content-Type': 'application/json'})
        started = time.monotonic()
        with urllib.request.urlopen(request, timeout=20) as response:
            headers_after = time.monotonic() - started
            body = response.read()
        # boot 0.5 s plus the 0.5 s window, well before the first event at 2 s
        self.assertLess(headers_after, 1.6)
        self.assertEqual(body, b'data: {"stream": true}\n\ndata: [DONE]\n\n')
        self.assertEqual(FakeLmStudio.posts, 1)

    def test_after_a_wake_no_models_loaded_is_retried(self):
        FakeLmStudio.no_models_next = 2
        base = self.start_proxy()
        status, _, body = self.post(base, {'model': 'qwen/qwen3.8-27b'})
        self.assertEqual(status, 200)
        self.assertIn(b'qwen/qwen3.8-27b', body)
        self.assertEqual(FakeLmStudio.posts, 3)

    def test_without_a_wake_no_models_loaded_reaches_the_client(self):
        self.upstream.start()
        FakeLmStudio.no_models_next = 1
        base = self.start_proxy()
        with self.assertRaises(urllib.error.HTTPError) as caught:
            self.post(base, {'model': 'qwen/qwen3.8-27b'})
        self.assertEqual(caught.exception.code, 400)
        self.assertEqual(caught.exception.read(), NO_MODELS)
        self.assertEqual(FakeLmStudio.posts, 1)


REALM = 'shellyplugsg3-000000000000'


def sha256(text):
    return hashlib.sha256(text.encode()).hexdigest()


class FakePlug(BaseHTTPRequestHandler):
    """/rpc/Switch.GetStatus and /rpc/Switch.Set of a Shelly Gen2+ plug; HTTP digest (SHA-256) when a password is set."""

    def log_message(self, *args):
        pass

    def authorized(self):
        state = self.server.state
        if not state['password']:
            return True
        header = self.headers.get('Authorization') or ''
        fields = dict(re.findall(r'(\w+)="?([^",]+)"?', header))
        if not header.startswith('Digest ') or fields.get('nonce') != state['nonce']:
            return False
        ha1 = sha256(f"admin:{REALM}:{state['password']}")
        ha2 = sha256(f"GET:{fields.get('uri')}")
        expected = sha256(f"{ha1}:{fields['nonce']}:{fields.get('nc')}:{fields.get('cnonce')}:auth:{ha2}")
        return fields.get('response') == expected

    def do_GET(self):
        state = self.server.state
        if not self.authorized():
            self.send_response(401)
            self.send_header('WWW-Authenticate',
                             f'Digest qop="auth", realm="{REALM}", nonce="{state["nonce"]}", algorithm=SHA-256')
            self.send_header('Content-Length', '0')
            self.end_headers()
            return
        url = urllib.parse.urlsplit(self.path)
        query = dict(urllib.parse.parse_qsl(url.query))
        if url.path == '/rpc/Switch.GetStatus':
            body = {'id': 0, 'output': state['on'], 'apower': state['watts']}
        elif url.path == '/rpc/Switch.Set':
            state['sets'].append(query)
            body = {'was_on': state['on']}
            if query.get('on') == 'false' and state['on_cycle']:
                state['on_cycle']()
        else:
            self.send_error(404)
            return
        data = json.dumps(body).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def start_plug(test, watts, password=None, on_cycle=None):
    server = ThreadingHTTPServer(('127.0.0.1', 0), FakePlug)
    server.state = {'watts': watts, 'on': True, 'sets': [], 'password': password, 'nonce': '1234abcd',
                    'on_cycle': on_cycle}
    threading.Thread(target=server.serve_forever, daemon=True).start()
    test.addCleanup(server.server_close)
    test.addCleanup(server.shutdown)
    return server, f'http://127.0.0.1:{server.server_address[1]}'


class ProxyWithPlugTest(unittest.TestCase):
    def start(self, password=None, plug_password=None, wake_timeout=5.0):
        upstream = Upstream(free_port())
        self.addCleanup(upstream.stop)
        # the BIOS powers the PC on when the plug gives power back
        plug_server, plug_url = start_plug(self, watts=1.6, password=password,
                                                on_cycle=lambda: threading.Timer(0.3, upstream.start).start())
        url, _ = start_binary(self, f'http://127.0.0.1:{upstream.port}', lambda: None,
                              env={'LLM_WAKE_PLUG_PASSWORD': plug_password or ''},
                              wake_timeout=wake_timeout, poll=0.1, plug=plug_url, wake_cycle_after=0.5,
                              cache_dir=tempfile.mkdtemp())
        return plug_server, url

    def post(self, url):
        request = urllib.request.Request(url + '/v1/chat/completions', data=b'{"model": "m"}',
                                         headers={'Content-Type': 'application/json'})
        with urllib.request.urlopen(request, timeout=20) as response:
            return response.status

    def health(self, url):
        with urllib.request.urlopen(url + '/llm-wake/health', timeout=20) as response:
            return json.load(response)

    def test_a_pc_that_ignores_magic_packets_is_power_cycled_and_the_request_goes_through(self):
        plug_server, url = self.start()
        self.assertEqual(self.post(url), 200)
        self.assertEqual(plug_server.state['sets'], [{'id': '0', 'on': 'false', 'toggle_after': '10'}])
        health = self.health(url)
        self.assertEqual(health['plug']['watts'], 1.6)
        self.assertIn('no wake', health['plug']['last_cycle_reason'])

    def test_the_plug_password_goes_as_sha256_digest(self):
        plug_server, url = self.start(password='secret', plug_password='secret')
        self.assertEqual(self.post(url), 200)
        self.assertEqual(len(plug_server.state['sets']), 1)

    def test_a_wrong_plug_password_never_cycles(self):
        plug_server, url = self.start(password='secret', plug_password='wrong', wake_timeout=1.0)
        with self.assertRaises(urllib.error.HTTPError) as caught:
            self.post(url)
        self.assertEqual(caught.exception.code, 504)
        self.assertEqual(plug_server.state['sets'], [])
        self.assertIsNone(self.health(url)['plug']['watts'])


class RustUnitTest(unittest.TestCase):
    def test_cargo_test_passes(self):
        result = cargo('test')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == '__main__':
    unittest.main()
