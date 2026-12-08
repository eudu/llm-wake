"""The proxy tests of test_llm_wake.py run against the Rust binary: it is started as a process, the magic packet goes to
a UDP socket of the test (--broadcast 127.0.0.1:<port>), and that socket "wakes" the fake LM Studio.

Build first: cargo build --release --manifest-path rust/Cargo.toml
Run: python3 -m unittest tests.test_rust (LLM_WAKE_BIN points at another binary)
"""
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

import test_llm_wake as base

ROOT = Path(__file__).resolve().parents[1]
BINARY = Path(os.environ.get('LLM_WAKE_BIN') or ROOT / 'rust' / 'target' / 'release' / 'llm-wake')
MAC = '00:11:22:33:44:55'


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
    port = base.free_port()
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


class RustProxyTest(base.ProxyTest):
    def start_proxy(self, wake=None, wake_timeout=5.0, grace=0.0, resend=10.0, api_key=None, retry_window=60.0):
        def default_wake():
            self.wakes.append(time.monotonic())
            threading.Timer(0.5, self.upstream.start).start()

        url, self.listener = start_binary(
            self, f'http://127.0.0.1:{self.upstream.port}', wake or default_wake,
            env={'LLM_WAKE_API_KEY': api_key or ''},
            wake_timeout=wake_timeout, grace=grace, poll=0.1, resend=resend, cache_dir=self.cache,
            retry_window=retry_window,
        )
        return url

    def test_magic_packet_is_six_ff_and_sixteen_macs(self):
        base_url = self.start_proxy(wake=lambda: self.wakes.append(time.monotonic()), wake_timeout=0.3)
        with self.assertRaises(urllib.error.HTTPError):
            self.post(base_url, {})
        packet = self.listener.packets[0]
        self.assertEqual(len(packet), 102)
        self.assertEqual(packet[:6], b'\xff' * 6)
        self.assertEqual(packet[6:], bytes.fromhex('001122334455') * 16)

    def test_refuses_a_bad_mac_at_start(self):
        result = subprocess.run([str(BINARY), '--upstream', 'http://127.0.0.1:1', '--mac', '00:11'],
                                capture_output=True, timeout=5)
        self.assertNotEqual(result.returncode, 0)


class RustProxyWithPlugTest(unittest.TestCase):
    def start(self, password=None, plug_password=None, wake_timeout=5.0):
        upstream = base.Upstream(base.free_port())
        self.addCleanup(upstream.stop)
        # the BIOS powers the PC on when the plug gives power back
        plug_server, plug_url = base.start_plug(self, watts=1.6, password=password,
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


if __name__ == '__main__':
    unittest.main()
