//! Smart plug watchdog: power cycles the PC through the Shelly Gen2+ plug it is powered through when it hangs or does
//! not wake. Used only with --plug; see the README, "Smart plug".
use crate::http;
use std::sync::Mutex;
use std::time::Duration;

/// seconds the plug stays off in a power cycle, and between two hang checks
pub const CYCLE_OFF: u32 = 10;
pub const WATCH_EVERY: Duration = Duration::from_secs(60);

/// What the watchdog needs from a plug: the power draw and a power cycle.
pub trait Switch: Send + Sync {
    fn power(&self) -> Result<f64, String>;
    fn cycle(&self, off_seconds: u32) -> Result<(), String>;
}

/// A Shelly Gen2+ plug over its local RPC API; with a password it wants HTTP digest with SHA-256.
pub struct Plug {
    host: String,
    port: u16,
    password: Option<String>,
    timeout: Duration,
}

impl Plug {
    pub fn new(url: &str, password: Option<String>, timeout: Duration) -> Result<Plug, String> {
        let (host, port) = http::split_url(url)?;
        Ok(Plug { host, port, password, timeout })
    }

    fn call(&self, method: &str, query: &str) -> Result<String, String> {
        let uri = format!("/rpc/{method}?{query}");
        let (mut status, headers, mut body) = self.get(&uri, None)?;
        if status == 401 {
            if let Some(password) = &self.password {
                let challenge = http::header(&headers, "www-authenticate").unwrap_or_default();
                (status, _, body) = self.get(&uri, Some(digest(&uri, challenge, password, &cnonce())))?;
            }
        }
        if status != 200 {
            return Err(format!("plug {method}: HTTP {status}"));
        }
        Ok(String::from_utf8_lossy(&body).into_owned())
    }

    fn get(&self, uri: &str, authorization: Option<String>) -> Result<(u16, http::Headers, Vec<u8>), String> {
        let mut headers = vec![("Host".to_string(), format!("{}:{}", self.host, self.port))];
        if let Some(authorization) = authorization {
            headers.push(("Authorization".to_string(), authorization));
        }
        let mut response = http::request(&self.host, self.port, self.timeout, "GET", uri, &headers, None)
            .map_err(|error| error.to_string())?;
        let body = response.read_all().map_err(|error| error.to_string())?;
        Ok((response.status, response.headers, body))
    }
}

impl Switch for Plug {
    fn power(&self) -> Result<f64, String> {
        let body = self.call("Switch.GetStatus", "id=0")?;
        number_after(&body, "\"apower\"").ok_or_else(|| format!("no apower in {body}"))
    }

    fn cycle(&self, off_seconds: u32) -> Result<(), String> {
        // the plug switches itself back on after off_seconds, even if this proxy dies meanwhile
        self.call("Switch.Set", &format!("id=0&on=false&toggle_after={off_seconds}")).map(|_| ())
    }
}

/// The number after "key": in a flat JSON object.
fn number_after(json: &str, key: &str) -> Option<f64> {
    let rest = json[json.find(key)? + key.len()..].trim_start().strip_prefix(':')?.trim_start();
    let end = rest.find(|c: char| !(c.is_ascii_digit() || "+-.eE".contains(c))).unwrap_or(rest.len());
    rest[..end].parse().ok()
}

fn cnonce() -> String {
    let mut bytes = [0u8; 8];
    if std::fs::File::open("/dev/urandom").and_then(|mut f| std::io::Read::read_exact(&mut f, &mut bytes)).is_err() {
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_nanos();
        bytes = (nanos as u64 ^ std::process::id() as u64).to_le_bytes();
    }
    hex(&bytes)
}

fn digest(uri: &str, challenge: &str, password: &str, cnonce: &str) -> String {
    let mut realm = "";
    let mut nonce = "";
    for part in challenge.split(',') {
        if let Some((key, value)) = part.split_once('=') {
            let key = key.split_whitespace().last().unwrap_or_default();
            let value = value.trim().trim_matches('"');
            match key {
                "realm" => realm = value,
                "nonce" => nonce = value,
                _ => {}
            }
        }
    }
    let h = |text: String| hex(&sha256(text.as_bytes()));
    let ha1 = h(format!("admin:{realm}:{password}"));
    let response = h(format!("{ha1}:{nonce}:00000001:{cnonce}:auth:{}", h(format!("GET:{uri}"))));
    format!(
        "Digest username=\"admin\", realm=\"{realm}\", nonce=\"{nonce}\", uri=\"{uri}\", algorithm=SHA-256, qop=auth, \
         nc=00000001, cnonce=\"{cnonce}\", response=\"{response}\""
    )
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98,
        0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
        0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8,
        0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
        0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819,
        0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
        0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] =
        [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    let mut message = data.to_vec();
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&((data.len() as u64) * 8).to_be_bytes());
    for block in message.chunks(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([block[4 * i], block[4 * i + 1], block[4 * i + 2], block[4 * i + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (state, value) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *state = state.wrapping_add(value);
        }
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[derive(Default)]
struct State {
    watts: Option<f64>,
    down_since: Option<f64>,
    last_cycle: Option<f64>,
    last_reason: Option<String>,
}

/// Power cycles the PC when it hangs (no answer for hang_after seconds while it draws more than hang_watts: asleep or
/// off it draws a few watts) or when it does not wake on magic packets (after a power cut the card ignores them until
/// the OS boots once; with the BIOS set to power on with AC, a power cycle boots it). At most one power cycle per
/// min_interval.
pub struct Watchdog {
    pub switch: Box<dyn Switch>,
    pub alive: Box<dyn Fn() -> bool + Send + Sync>,
    pub clock: Box<dyn Fn() -> f64 + Send + Sync>,
    pub hang_watts: f64,
    pub hang_after: f64,
    pub wake_cycle_after: f64,
    pub min_interval: f64,
    /// one check at a time; the state has its own lock so that health never waits for the plug
    busy: Mutex<()>,
    state: Mutex<State>,
}

impl Watchdog {
    pub fn new(
        switch: Box<dyn Switch>,
        alive: Box<dyn Fn() -> bool + Send + Sync>,
        clock: Box<dyn Fn() -> f64 + Send + Sync>,
        hang_watts: f64,
        hang_after: f64,
        wake_cycle_after: f64,
        min_interval: f64,
    ) -> Watchdog {
        Watchdog {
            switch,
            alive,
            clock,
            hang_watts,
            hang_after,
            wake_cycle_after,
            min_interval,
            busy: Mutex::new(()),
            state: Mutex::new(State::default()),
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn read_power(&self) -> Option<f64> {
        let watts = match self.switch.power() {
            Ok(watts) => Some(watts),
            Err(error) => {
                crate::log(format!("plug does not answer: {error}"));
                None
            }
        };
        self.state().watts = watts;
        watts
    }

    fn cycle(&self, reason: String) -> bool {
        let now = (self.clock)();
        if let Some(last) = self.state().last_cycle {
            if now - last < self.min_interval {
                crate::log(format!("would power cycle ({reason}), but the last one was {:.0} s ago", now - last));
                return false;
            }
        }
        if let Err(error) = self.switch.cycle(CYCLE_OFF) {
            crate::log(format!("power cycle ({reason}) failed: {error}"));
            return false;
        }
        crate::log(format!("power cycled the PC: {reason}"));
        let mut state = self.state();
        state.last_cycle = Some(now);
        state.last_reason = Some(reason);
        true
    }

    /// One check; call it every minute or so.
    pub fn tick(&self) {
        let _busy = self.busy.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if (self.alive)() {
            self.state().down_since = None;
            self.read_power();
            return;
        }
        let watts = match self.read_power() {
            Some(watts) if watts >= self.hang_watts => watts,
            _ => {
                self.state().down_since = None;
                return;
            }
        };
        let now = (self.clock)();
        let down_since = self.state().down_since;
        match down_since {
            None => self.state().down_since = Some(now),
            Some(since) if now - since >= self.hang_after => {
                if self.cycle(format!("no answer for {:.0} s at {watts:.0} W", now - since)) {
                    self.state().down_since = None;
                }
            }
            Some(_) => {}
        }
    }

    /// Called while a wake is awaited; power cycles a PC that stays off. True when it did.
    pub fn wake_failed(&self, waited: f64) -> bool {
        let _busy = self.busy.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if waited < self.wake_cycle_after {
            return false;
        }
        match self.read_power() {
            Some(watts) if watts < self.hang_watts => {
                self.cycle(format!("no wake after {waited:.0} s of magic packets at {watts:.1} W"))
            }
            _ => false,
        }
    }

    /// The "plug" object of the health answer.
    pub fn status_json(&self) -> String {
        let now = (self.clock)();
        let state = self.state();
        let number = |value: Option<f64>| value.map_or("null".to_string(), |v| format!("{}", (now - v).round() as i64));
        format!(
            "{{\"watts\": {}, \"down_for_s\": {}, \"last_cycle_ago_s\": {}, \"last_cycle_reason\": {}}}",
            state.watts.map_or("null".to_string(), http::json_float),
            number(state.down_since),
            number(state.last_cycle),
            state.last_reason.as_deref().map_or("null".to_string(), http::json_string),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    #[test]
    fn sha256_matches_the_standard_vectors() {
        assert_eq!(hex(&sha256(b"")), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        assert_eq!(hex(&sha256(b"abc")), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(
            hex(&sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn digest_answers_the_shelly_challenge() {
        // the same fields through Python's hashlib (plug.py), cnonce fixed
        let header = digest(
            "/rpc/Switch.GetStatus?id=0",
            r#"Digest qop="auth", realm="shellyplugsg3-000000000000", nonce="1234abcd", algorithm=SHA-256"#,
            "secret",
            "0011223344556677",
        );
        assert!(header.contains(r#"realm="shellyplugsg3-000000000000", nonce="1234abcd""#), "{header}");
        let ha1 = hex(&sha256(b"admin:shellyplugsg3-000000000000:secret"));
        let ha2 = hex(&sha256(b"GET:/rpc/Switch.GetStatus?id=0"));
        let expected = hex(&sha256(format!("{ha1}:1234abcd:00000001:0011223344556677:auth:{ha2}").as_bytes()));
        assert!(header.ends_with(&format!("response=\"{expected}\"")), "{header}");
    }

    #[test]
    fn reads_apower() {
        assert_eq!(number_after(r#"{"id":0,"output":true,"apower":57.3,"voltage":230}"#, "\"apower\""), Some(57.3));
        assert_eq!(number_after(r#"{"apower": 2}"#, "\"apower\""), Some(2.0));
        assert_eq!(number_after(r#"{"output":true}"#, "\"apower\""), None);
    }

    struct FakeSwitch {
        watts: Option<f64>,
        sets: Arc<Mutex<Vec<u32>>>,
    }

    impl Switch for FakeSwitch {
        fn power(&self) -> Result<f64, String> {
            self.watts.ok_or_else(|| "connection refused".to_string())
        }
        fn cycle(&self, off_seconds: u32) -> Result<(), String> {
            self.sets.lock().unwrap().push(off_seconds);
            Ok(())
        }
    }

    struct Rig {
        dog: Watchdog,
        sets: Arc<Mutex<Vec<u32>>>,
        now: Arc<Mutex<f64>>,
        alive: Arc<AtomicBool>,
    }

    impl Rig {
        fn new(watts: Option<f64>, alive: bool, hang_after: f64) -> Rig {
            let sets = Arc::new(Mutex::new(Vec::new()));
            let now = Arc::new(Mutex::new(1000.0));
            let alive = Arc::new(AtomicBool::new(alive));
            let (clock, answers) = (now.clone(), alive.clone());
            let dog = Watchdog::new(
                Box::new(FakeSwitch { watts, sets: sets.clone() }),
                Box::new(move || answers.load(Ordering::SeqCst)),
                Box::new(move || *clock.lock().unwrap()),
                20.0,
                hang_after,
                120.0,
                3600.0,
            );
            Rig { dog, sets, now, alive }
        }
        fn pass(&self, seconds: f64) {
            *self.now.lock().unwrap() += seconds;
        }
        fn cycles(&self) -> usize {
            self.sets.lock().unwrap().len()
        }
    }

    #[test]
    fn a_hung_pc_is_power_cycled_once() {
        let rig = Rig::new(Some(95.0), false, 600.0);
        rig.dog.tick();
        rig.pass(599.0);
        rig.dog.tick();
        assert_eq!(rig.cycles(), 0);
        rig.pass(2.0);
        rig.dog.tick();
        assert_eq!(*rig.sets.lock().unwrap(), vec![CYCLE_OFF]);
        // still hung right after: no second cycle within the minimum interval
        rig.pass(700.0);
        rig.dog.tick();
        rig.pass(700.0);
        rig.dog.tick();
        assert_eq!(rig.cycles(), 1);
    }

    #[test]
    fn a_sleeping_or_switched_off_pc_is_left_alone() {
        let rig = Rig::new(Some(2.1), false, 600.0);
        for _ in 0..5 {
            rig.dog.tick();
            rig.pass(600.0);
        }
        assert_eq!(rig.cycles(), 0);
    }

    #[test]
    fn a_pc_that_answers_is_left_alone() {
        let rig = Rig::new(Some(400.0), true, 600.0);
        for _ in 0..5 {
            rig.dog.tick();
            rig.pass(600.0);
        }
        assert_eq!(rig.cycles(), 0);
    }

    #[test]
    fn a_short_outage_is_forgotten_once_the_pc_answers() {
        let rig = Rig::new(Some(95.0), false, 600.0);
        rig.dog.tick();
        rig.pass(500.0);
        rig.alive.store(true, Ordering::SeqCst);
        rig.dog.tick();
        rig.alive.store(false, Ordering::SeqCst);
        rig.pass(300.0);
        rig.dog.tick();
        assert_eq!(rig.cycles(), 0);
    }

    #[test]
    fn a_pc_that_does_not_wake_is_power_cycled() {
        // after a power cut the card ignores magic packets until the OS boots once; a power cycle boots it
        let rig = Rig::new(Some(1.6), false, 600.0);
        assert!(!rig.dog.wake_failed(60.0));
        assert!(rig.dog.wake_failed(121.0));
        assert_eq!(rig.cycles(), 1);
    }

    #[test]
    fn a_running_pc_that_does_not_answer_a_wake_is_not_cycled_early() {
        // it draws power, so it is busy booting or hung: the hang rule decides, not the wake
        let rig = Rig::new(Some(95.0), false, 600.0);
        assert!(!rig.dog.wake_failed(200.0));
        assert_eq!(rig.cycles(), 0);
    }

    #[test]
    fn a_plug_that_does_not_answer_never_cycles() {
        let rig = Rig::new(None, false, 0.0);
        rig.dog.tick();
        rig.dog.tick();
        assert_eq!(rig.cycles(), 0);
        assert!(rig.dog.status_json().starts_with("{\"watts\": null"));
    }
}
