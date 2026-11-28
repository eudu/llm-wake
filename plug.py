"""Smart plug watchdog of llm_wake.py: power cycles the PC through the Shelly Gen2+ plug it is powered through when it
hangs or does not wake. Loaded by llm_wake.py only with --plug; see the README, "Smart plug".
"""
import hashlib
import http.client
import json
import logging
import os
import re
import socket
import threading
import time
import urllib.parse

# seconds the plug stays off in a power cycle, and between two hang checks
CYCLE_OFF = 10
WATCH_EVERY = 60
log = logging.getLogger('llm-wake')


class Plug:
    """A Shelly Gen2+ smart plug the PC is powered through: its power draw and a power cycle over the local RPC API.
    With a password the plug wants HTTP digest with SHA-256, which urllib does not offer before Python 3.14."""

    def __init__(self, url, password=None, timeout=5.0):
        parsed = urllib.parse.urlsplit(url)
        self.host, self.port = parsed.hostname, parsed.port or 80
        self.password, self.timeout = password, timeout

    def call(self, method, **params):
        uri = f'/rpc/{method}?' + urllib.parse.urlencode(params)
        status, headers, body = self.get(uri, None)
        if status == 401 and self.password:
            status, headers, body = self.get(uri, self.digest(uri, headers.get('WWW-Authenticate') or ''))
        if status != 200:
            raise OSError(f'plug {method}: HTTP {status}')
        return json.loads(body)

    def get(self, uri, authorization):
        conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
        try:
            conn.request('GET', uri, headers={'Authorization': authorization} if authorization else {})
            response = conn.getresponse()
            return response.status, response.headers, response.read()
        finally:
            conn.close()

    def digest(self, uri, challenge):
        fields = dict(re.findall(r'(\w+)="?([^",]+)"?', challenge))
        h = lambda text: hashlib.sha256(text.encode()).hexdigest()
        cnonce = os.urandom(8).hex()
        ha1 = h(f'admin:{fields.get("realm")}:{self.password}')
        response = h(f'{ha1}:{fields.get("nonce")}:00000001:{cnonce}:auth:{h(f"GET:{uri}")}')
        return (f'Digest username="admin", realm="{fields.get("realm")}", nonce="{fields.get("nonce")}", '
                f'uri="{uri}", algorithm=SHA-256, qop=auth, nc=00000001, cnonce="{cnonce}", response="{response}"')

    def power(self):
        return float(self.call('Switch.GetStatus', id=0)['apower'])

    def cycle(self, off_seconds):
        # the plug switches itself back on after off_seconds, even if this proxy dies meanwhile
        self.call('Switch.Set', id=0, on='false', toggle_after=int(off_seconds))


class Watchdog:
    """Power cycles the PC through the plug when it hangs (no answer for hang_after seconds while it draws more than
    hang_watts: asleep or off it draws a few watts) or when it does not wake on magic packets (after a power cut the
    card ignores them until Windows boots once; with the BIOS set to power on with AC, a power cycle boots it).
    At most one power cycle per min_interval."""

    def __init__(self, plug, alive, hang_watts, hang_after, wake_cycle_after, min_interval, clock=time.monotonic):
        self.plug, self.alive, self.clock = plug, alive, clock
        self.hang_watts, self.hang_after, self.min_interval = hang_watts, hang_after, min_interval
        self.wake_cycle_after = wake_cycle_after
        self.watts = None
        self.down_since = None
        self.last_cycle = None
        self.last_reason = None
        self.lock = threading.Lock()

    def read_power(self):
        try:
            self.watts = self.plug.power()
        except (OSError, ValueError) as error:
            log.warning('plug does not answer: %s', error)
            self.watts = None
        return self.watts

    def cycle(self, reason):
        now = self.clock()
        if self.last_cycle is not None and now - self.last_cycle < self.min_interval:
            log.warning('would power cycle (%s), but the last one was %.0f s ago', reason, now - self.last_cycle)
            return False
        try:
            self.plug.cycle(CYCLE_OFF)
        except (OSError, ValueError) as error:
            log.warning('power cycle (%s) failed: %s', reason, error)
            return False
        log.warning('power cycled the PC: %s', reason)
        self.last_cycle, self.last_reason = now, reason
        return True

    def tick(self):
        """One check; call it every minute or so."""
        with self.lock:
            if self.alive():
                self.down_since = None
                self.read_power()
                return
            watts = self.read_power()
            if watts is None or watts < self.hang_watts:
                self.down_since = None
                return
            now = self.clock()
            if self.down_since is None:
                self.down_since = now
            elif now - self.down_since >= self.hang_after:
                if self.cycle(f'no answer for {now - self.down_since:.0f} s at {watts:.0f} W'):
                    self.down_since = None

    def wake_failed(self, waited):
        """Called while a wake is awaited; power cycles a PC that stays off. True when it did."""
        with self.lock:
            if waited < self.wake_cycle_after:
                return False
            watts = self.read_power()
            if watts is None or watts >= self.hang_watts:
                return False
            return self.cycle(f'no wake after {waited:.0f} s of magic packets at {watts:.1f} W')

    def status(self):
        now = self.clock()
        return {
            'watts': self.watts,
            'down_for_s': None if self.down_since is None else round(now - self.down_since),
            'last_cycle_ago_s': None if self.last_cycle is None else round(now - self.last_cycle),
            'last_cycle_reason': self.last_reason,
        }


def port_open(host, port, timeout=2.0):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def watch(watchdog):
    while True:
        time.sleep(WATCH_EVERY)
        try:
            watchdog.tick()
        except Exception:  # the watchdog must outlive any surprise
            log.exception('watchdog tick failed')
