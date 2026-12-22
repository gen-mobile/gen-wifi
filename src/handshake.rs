//! The station's half of the 4-way handshake and of the group key
//! handshake (IEEE 802.11 12.7.6, 12.7.7).
//!
//! Message 1 is not authenticated, so it changes nothing but a candidate
//! key. Message 3 proves that the access point knows the network's key,
//! and only then are there keys to install. Each key is handed out once: a
//! message 3 sent again is answered again, but gives no key, because
//! installing a key twice makes the radio use the same numbers twice
//! (CVE-2017-13077 and its siblings, "KRACK").

use alloc::vec::Vec;

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::crypto::{cmac, hmac_sha1_128, kdf_sha256, prf_sha1, unwrap, Pmk};
use crate::rsn::{find, Akm, Choice, ELEMENT};
use crate::Error;

/// Ethernet's number for these frames.
pub const ETHERTYPE: u16 = 0x888e;

const HEAD: usize = 4;
const BODY: usize = 95;
const EAPOL_KEY: u8 = 3;
const RSN_KEY: u8 = 2;

// Where the fields are, from the start of the frame.
const INFO: usize = 5;
const REPLAY: usize = 9;
const NONCE: usize = 17;
const RSC: usize = 65;
const MIC: usize = 81;
const DATA_LEN: usize = 97;
const DATA: usize = 99;

const VERSION: u16 = 7;
const PAIRWISE: u16 = 1 << 3;
const INSTALL: u16 = 1 << 6;
const ACK: u16 = 1 << 7;
const HAS_MIC: u16 = 1 << 8;
const SECURE: u16 = 1 << 9;
const ERROR: u16 = 1 << 10;
const REQUEST: u16 = 1 << 11;
const ENCRYPTED: u16 = 1 << 12;

const KDE: u8 = 0xdd;
const KDE_GTK: [u8; 4] = [0x00, 0x0f, 0xac, 1];
const KDE_IGTK: [u8; 4] = [0x00, 0x0f, 0xac, 9];

/// A key for what is sent to everyone.
#[derive(Clone, PartialEq, Eq)]
pub struct GroupKey {
    pub index: u8,
    pub key: Zeroizing<[u8; 16]>,
    /// The number of the last frame sent with it, lowest byte first.
    pub counter: [u8; 6],
}

/// Keys to install now. What is `None` stays as it is.
#[derive(Default)]
pub struct Keys {
    pub pairwise: Option<Zeroizing<[u8; 16]>>,
    pub group: Option<GroupKey>,
    /// For management frames sent to everyone.
    pub management: Option<GroupKey>,
}

/// What to do about a frame: send `reply`, then install `keys`.
pub struct Step {
    pub reply: Vec<u8>,
    pub keys: Keys,
    /// The access point has proved itself and gen has every key.
    pub joined: bool,
}

/// The key that checks frames, the one that opens their data, and the one
/// for traffic.
struct Pairwise(Zeroizing<[u8; 48]>);

impl Pairwise {
    fn part(&self, i: usize) -> &[u8; 16] {
        self.0[i * 16..][..16].try_into().expect("16 bytes")
    }
}

pub struct Handshake {
    choice: Choice,
    /// The RSN element the network announced, with its head.
    announced: Vec<u8>,
    pmk: Pmk,
    access_point: [u8; 6],
    station: [u8; 6],
    nonce: [u8; 32],
    /// From message 1, not to be trusted: its nonce and the key that follows.
    candidate: Option<([u8; 32], Pairwise)>,
    /// The key message 3 confirmed.
    pairwise: Option<Pairwise>,
    /// The counter of the last authentic frame.
    replay: Option<u64>,
    group: Option<GroupKey>,
    management: Option<GroupKey>,
}

const NOT_ONE: Error = Error("not a frame of the handshake");
const TOO_OLD: Error = Error("a frame of the handshake was sent before");
const WRONG_PASSWORD: Error = Error("the access point does not know the key: is the password right?");

impl Handshake {
    /// `announced` is the body of the network's RSN element, `nonce` is
    /// fresh randomness, used for this handshake only.
    pub fn new(choice: Choice, announced: &[u8], pmk: Pmk, access_point: [u8; 6], station: [u8; 6], nonce: [u8; 32]) -> Self {
        let mut element = Vec::from([ELEMENT, announced.len() as u8]);
        element.extend(announced);
        Handshake {
            choice,
            announced: element,
            pmk,
            access_point,
            station,
            nonce,
            candidate: None,
            pairwise: None,
            replay: None,
            group: None,
            management: None,
        }
    }

    fn version(&self) -> u16 {
        match self.choice.akm {
            Akm::Psk => 2,
            Akm::PskSha256 => 3,
            Akm::Sae => 0,
        }
    }

    fn mic(&self, key: &Pairwise, frame: &[u8]) -> [u8; 16] {
        match self.choice.akm {
            Akm::Psk => hmac_sha1_128(key.part(0), frame),
            Akm::PskSha256 | Akm::Sae => cmac(key.part(0), frame),
        }
    }

    fn derive(&self, theirs: &[u8; 32]) -> Pairwise {
        let ordered = |a: &[u8], b: &[u8]| if a < b { [a, b].concat() } else { [b, a].concat() };
        let context = [ordered(&self.access_point, &self.station), ordered(theirs, &self.nonce)].concat();
        let mut out = Zeroizing::new([0; 48]);
        let derive = if self.choice.akm == Akm::Psk { prf_sha1 } else { kdf_sha256 };
        derive(&*self.pmk, "Pairwise key expansion", &context, &mut *out);
        Pairwise(out)
    }

    fn reply(&self, key: &Pairwise, info: u16, replay: u64, nonce: &[u8; 32], data: &[u8]) -> Vec<u8> {
        let mut f = Vec::from([0; HEAD + BODY]);
        f[0] = 1;
        f[1] = EAPOL_KEY;
        f[2..4].copy_from_slice(&((BODY + data.len()) as u16).to_be_bytes());
        f[4] = RSN_KEY;
        f[INFO..INFO + 2].copy_from_slice(&(info | HAS_MIC | self.version()).to_be_bytes());
        f[REPLAY..REPLAY + 8].copy_from_slice(&replay.to_be_bytes());
        f[NONCE..NONCE + 32].copy_from_slice(nonce);
        f[DATA_LEN..DATA].copy_from_slice(&(data.len() as u16).to_be_bytes());
        f.extend(data);
        let mic = self.mic(key, &f);
        f[MIC..MIC + 16].copy_from_slice(&mic);
        f
    }

    /// Take a frame from the access point (from the EAPOL version on). An
    /// error means the frame changed nothing.
    pub fn receive(&mut self, frame: &[u8]) -> Result<Step, Error> {
        if frame.len() < HEAD + BODY || frame[1] != EAPOL_KEY || frame[4] != RSN_KEY {
            return Err(NOT_ONE);
        }
        let u16_at = |i: usize| u16::from_be_bytes([frame[i], frame[i + 1]]);
        // The radio may have padded the frame.
        let end = HEAD + u16_at(2) as usize;
        let data_len = u16_at(DATA_LEN) as usize;
        if end > frame.len() || end != DATA + data_len {
            return Err(NOT_ONE);
        }
        let frame = &frame[..end];
        let info = u16_at(INFO);
        if info & VERSION != self.version() || info & ACK == 0 || info & (ERROR | REQUEST) != 0 {
            return Err(NOT_ONE);
        }
        let replay = u64::from_be_bytes(frame[REPLAY..REPLAY + 8].try_into().expect("8 bytes"));
        if self.replay.is_some_and(|last| replay <= last) {
            return Err(TOO_OLD);
        }
        let nonce: [u8; 32] = frame[NONCE..NONCE + 32].try_into().expect("32 bytes");
        match info & (PAIRWISE | INSTALL | HAS_MIC | SECURE | ENCRYPTED) {
            PAIRWISE => self.first(replay, nonce),
            i if i == PAIRWISE | INSTALL | HAS_MIC | SECURE | ENCRYPTED => self.third(frame, replay, nonce),
            i if i == HAS_MIC | SECURE | ENCRYPTED => self.new_group_key(frame, replay),
            _ => Err(NOT_ONE),
        }
    }

    fn first(&mut self, replay: u64, theirs: [u8; 32]) -> Result<Step, Error> {
        // A new pairwise key needs a new nonce of gen's, so a new
        // `Handshake`. Anyone can send this frame, so nothing is undone.
        if self.pairwise.is_some() {
            return Err(Error("the access point starts over"));
        }
        let key = self.derive(&theirs);
        let reply = self.reply(&key, PAIRWISE, replay, &self.nonce, &self.choice.element);
        self.candidate = Some((theirs, key));
        Ok(Step { reply, keys: Keys::default(), joined: false })
    }

    /// The key data of an authentic frame.
    fn open(&self, key: &Pairwise, frame: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        let mut blank = frame.to_vec();
        blank[MIC..MIC + 16].fill(0);
        if !bool::from(self.mic(key, &blank)[..].ct_eq(&frame[MIC..MIC + 16])) {
            return Err(WRONG_PASSWORD);
        }
        unwrap(key.part(1), &frame[DATA..]).ok_or(Error("the access point's keys are damaged"))
    }

    /// The keys for everyone in `data`: only those gen does not have yet.
    fn group_keys(&self, data: &[u8], frame: &[u8]) -> Result<Keys, Error> {
        const DAMAGED: Error = Error("the access point's keys for everyone are damaged");
        let mut keys = Keys::default();
        let sixteen = |b: &[u8]| -> Result<Zeroizing<[u8; 16]>, Error> { Ok(Zeroizing::new(b.try_into().map_err(|_| DAMAGED)?)) };
        let mut rest = data;
        while let [id, len, tail @ ..] = rest {
            let Some((body, after)) = tail.split_at_checked(*len as usize) else { break };
            rest = after;
            if *id != KDE {
                continue;
            }
            if let Some(b) = body.strip_prefix(&KDE_GTK) {
                let [index, _, key @ ..] = b else { return Err(DAMAGED) };
                let counter = frame[RSC..RSC + 6].try_into().expect("6 bytes");
                keys.group = Some(GroupKey { index: index & 3, key: sixteen(key)?, counter });
            } else if let Some(b) = body.strip_prefix(&KDE_IGTK).filter(|_| self.choice.pmf) {
                let Some((head, key)) = b.split_at_checked(8) else { return Err(DAMAGED) };
                if !matches!(head[0], 4 | 5) || head[1] != 0 {
                    return Err(DAMAGED);
                }
                keys.management =
                    Some(GroupKey { index: head[0], key: sixteen(key)?, counter: head[2..].try_into().expect("6 bytes") });
            }
        }
        if keys.group.is_none() {
            return Err(Error("the access point sent no key for everyone"));
        }
        if self.choice.pmf && keys.management.is_none() && self.management.is_none() {
            return Err(Error("the access point sent no key for management frames"));
        }
        // The same key again must not be installed again, whatever its
        // counter says.
        let same = |new: &Option<GroupKey>, old: &Option<GroupKey>| {
            matches!((new, old), (Some(n), Some(o)) if n.index == o.index && n.key == o.key)
        };
        if same(&keys.group, &self.group) {
            keys.group = None;
        }
        if same(&keys.management, &self.management) {
            keys.management = None;
        }
        Ok(keys)
    }

    fn remember(&mut self, keys: &Keys, replay: u64) {
        self.replay = Some(replay);
        if let Some(g) = &keys.group {
            self.group = Some(g.clone());
        }
        if let Some(m) = &keys.management {
            self.management = Some(m.clone());
        }
    }

    fn third(&mut self, frame: &[u8], replay: u64, theirs: [u8; 32]) -> Result<Step, Error> {
        let again = self.pairwise.is_some();
        let (nonce, key) = match (&self.pairwise, &self.candidate) {
            // Sent again because message 4 was lost.
            (Some(key), _) => (theirs, key),
            (None, Some((nonce, key))) => (*nonce, key),
            (None, None) => return Err(NOT_ONE),
        };
        if nonce != theirs {
            return Err(NOT_ONE);
        }
        let data = self.open(key, frame)?;
        // The announcement anyone could have sent, against the one the
        // access point vouches for: nobody talked gen into a weaker way in.
        if find(&data, ELEMENT) != Some(&self.announced[2..]) {
            return Err(Error("the network's announcement was forged"));
        }
        let mut keys = self.group_keys(&data, frame)?;
        if !again {
            keys.pairwise = Some(Zeroizing::new(*key.part(2)));
        }
        let reply = self.reply(key, PAIRWISE | SECURE, replay, &[0; 32], &[]);
        self.remember(&keys, replay);
        if let Some((_, key)) = self.candidate.take() {
            self.pairwise = Some(key);
        }
        Ok(Step { reply, keys, joined: true })
    }

    fn new_group_key(&mut self, frame: &[u8], replay: u64) -> Result<Step, Error> {
        let key = self.pairwise.as_ref().ok_or(NOT_ONE)?;
        let data = self.open(key, frame)?;
        let keys = self.group_keys(&data, frame)?;
        let reply = self.reply(key, SECURE, replay, &[0; 32], &[]);
        self.remember(&keys, replay);
        Ok(Step { reply, keys, joined: true })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{password_key, tests::{hex, wrap}};

    fn arr<const N: usize>(s: &str) -> [u8; N] {
        hex(s).try_into().unwrap()
    }

    /// Four recorded frames between other implementations (hostapd and
    /// wpa_supplicant), from Wireshark's test captures: gen, given the
    /// station's nonce, must say what the station said, bit for bit.
    struct Recording {
        choice: Choice,
        announced: &'static str,
        pmk: Pmk,
        access_point: &'static str,
        station: &'static str,
        frames: [&'static str; 4],
        traffic: &'static str,
        group: &'static str,
    }

    fn replay(r: Recording) {
        let nonce = hex(r.frames[1])[NONCE..NONCE + 32].try_into().unwrap();
        let mut h = Handshake::new(r.choice, &hex(r.announced), r.pmk, arr(r.access_point), arr(r.station), nonce);
        let one = h.receive(&hex(r.frames[0])).unwrap();
        assert_eq!(one.reply, hex(r.frames[1]));
        assert!(!one.joined && one.keys.pairwise.is_none() && one.keys.group.is_none());
        let three = h.receive(&hex(r.frames[2])).unwrap();
        assert_eq!(three.reply, hex(r.frames[3]));
        assert!(three.joined);
        assert_eq!(three.keys.pairwise.unwrap().to_vec(), hex(r.traffic));
        assert_eq!(three.keys.group.unwrap().key.to_vec(), hex(r.group));
        assert_eq!(three.keys.management.is_some(), h.choice.pmf);
    }

    #[test]
    fn a_recorded_wpa2_handshake() {
        replay(Recording {
            choice: Choice {
                akm: Akm::PskSha256,
                pmf: true,
                element: hex("301a0100000fac040100000fac040100000fac06c0000000000fac06"),
            },
            announced: "0100000fac040100000fac040100000fac06cc00",
            pmk: password_key(b"12345678", b"Wireshark-pmf").unwrap(),
            access_point: "020000000000",
            station: "020000000200",
            frames: [
                "0203005f02008b00100000000000000001d68cc9cb94b995a174a8f6d270b330c087d4eea657d2586f89e3b724f15e94110000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
                "0103007b02010b00000000000000000001c89b73d93ee6a79cfa7f911510959e61c547325326f6f4863bf87e5ba9b217410000000000000000000000000000000000000000000000000000000000000000a2cd009f60676ae34746cb83aaaf9781001c301a0100000fac040100000fac040100000fac06c0000000000fac06",
                "020300b70213cb00100000000000000002d68cc9cb94b995a174a8f6d270b330c087d4eea657d2586f89e3b724f15e941100000000000000000000000000000000000000000000000000000000000000008a9339d8086d6d7688507b93397becdf00580bb13c39c7c352ccb33517a41c8295cf141e7707f3dd2ca1eccdfe7f4708042dc140a7d2d13d86d940fe34656ca6b2775c508acb0b0cb5d950702ffb0a4192f7d0c5c8bb2a52df3656a799ac6388b7ec9d42ea2c1092a661",
                "0103005f02030b0000000000000000000200000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000fe07f63ae8edc605b6c7d94ccd7c7a390000",
            ],
            traffic: "4e30e8c019bea43ea5262b10853b818d",
            group: "70cdbf2e5bc0ca22e53930818a5d80e4",
        });
    }

    #[test]
    fn a_recorded_wpa3_handshake() {
        replay(Recording {
            // An early WPA3 device, without protected management frames.
            choice: Choice { akm: Akm::Sae, pmf: false, element: hex("30140100000fac040100000fac040100000fac080000") },
            announced: "0100000fac040100000fac040100000fac080c00",
            pmk: Zeroizing::new(arr("ecbfe709d6151eaba6a4fd9cba94fbb570c1fc4c15506fad3185b4a0a0cfda9a")),
            access_point: "9cd64332b9f1",
            station: "9cd643e7bb68",
            frames: [
                "0203007502008800100000000000000001900bd25636a879752937f443bc2418c8191e5ba43e8f109fca96faedc1b4d2c90000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000016dd14000fac044d0569c1c178db7de2416e0d4a132fd9",
                "0103007502010800000000000000000001c7b1a41f2f4123715a391c660bdd66f89c4678674dd5919ab5cc1378c4048cd400000000000000000000000000000000000000000000000000000000000000009f9bb05c41d24f432df5e1e361851fd3001630140100000fac040100000fac040100000fac080000",
                "020300970213c800100000000000000002900bd25636a879752937f443bc2418c8191e5ba43e8f109fca96faedc1b4d2c90000000000000000000000000000000000000000000000000000000000000000ab9e2df12bdc02f46685aabc1eb60bd000380d1884661bfb8dfcb4c2d99dd67342f0133ba741d93b818d77974f6639ebf888c49542fc9393dea1f7704ab6173ae0340a120c2d9c5c5586",
                "0103005f020308000000000000000000020000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000024c4ff373a0aaa9feee90d344a34bc910000",
            ],
            traffic: "20a2e28f4329208044f4d7edca9e20a6",
            group: "1fc82f8813160031d6bf87bca22b6354",
        });
    }

    /// The common WPA2, up to the point where the access point gives the
    /// group a TKIP key: `rsn` refuses that network, and so does this.
    #[test]
    fn a_recorded_handshake_with_tkip() {
        let choice = Choice { akm: Akm::Psk, pmf: false, element: hex("30140100000fac020100000fac040100000fac020c00") };
        let (theirs, ours) = (
            "f105e7490d41fd135b802c024307611dc87940143e02f14519cf4a2bab6f417f",
            "46fbf98bf63d7f6fd98d386cfcebae71b1f94550b69ba38f864d9e8586474c7a",
        );
        let pmk = password_key(b"12345678", b"testap-wpa2-tkip").unwrap();
        let announced = "0100000fac020100000fac040100000fac020c00";
        let mut h = Handshake::new(choice, &hex(announced), pmk, arr("020000000000"), arr("020000000100"), arr(ours));
        let zeros = "00".repeat(48);
        let one = h.receive(&hex(&format!("0203005f02008a00100000000000000001{theirs}{zeros}0000"))).unwrap();
        assert_eq!(one.reply[MIC..MIC + 16].to_vec(), hex("f3121f65c72fceea4adae8e63a995910"));
        assert_eq!(h.candidate.as_ref().unwrap().1.part(2).to_vec(), hex("79712dd69a793c86a04b51e6aab91690"));
        let three = hex(&format!(
            "020300a70213ca00100000000000000002{theirs}{}bbd87b36429b5490964fff1ca2de57440048bad310f499c9602ffec2aba4e19bae3c79627a659ed9d91075e003e2b3832a7e1447fe719c43627ecdd549b41832a69f0d5bf40d93ce2286f23b25000633ce11d1d20b7f0cbc1ec5",
            "00".repeat(32)
        ));
        let refused = error(h.receive(&three));
        assert_eq!(refused, "the access point's keys for everyone are damaged");
        assert!(h.pairwise.is_none());
    }

    const ANNOUNCED: &str = "0100000fac040100000fac040100000fac028000";
    const THEIRS: [u8; 32] = [7; 32];

    fn station(password: &str) -> Handshake {
        let choice = crate::rsn::Network::parse(Some(&hex(ANNOUNCED))).unwrap().choose(&[Akm::Psk]).unwrap();
        // Quicker than `password_key`, which tests of its own cover.
        let mut pmk = Zeroizing::new([0; 32]);
        pmk[..8].copy_from_slice(password.as_bytes());
        Handshake::new(choice, &hex(ANNOUNCED), pmk, [1; 6], [2; 6], [9; 32])
    }

    /// The access point's frame: gen's own way to write one, with `ACK`.
    fn from_ap(info: u16, counter: u64, data: &[u8]) -> Vec<u8> {
        let ap = station("password");
        let key = ap.derive(&THEIRS);
        let sealed = if data.is_empty() { Vec::new() } else { wrap(key.part(1), data) };
        let mut f = ap.reply(&key, info | ACK, counter, &THEIRS, &sealed);
        if info & HAS_MIC == 0 {
            f[INFO] &= !1;
            f[MIC..MIC + 16].fill(0);
        }
        f
    }

    const M3: u16 = PAIRWISE | INSTALL | HAS_MIC | SECURE | ENCRYPTED;
    const G1: u16 = HAS_MIC | SECURE | ENCRYPTED;

    fn data(announced: &str, group: u8, management: u8) -> Vec<u8> {
        let mut d = [&[ELEMENT, announced.len() as u8 / 2][..], &hex(announced)].concat();
        d.extend([KDE, 22, 0, 0x0f, 0xac, 1, 1, 0]);
        d.extend([group; 16]);
        d.extend([KDE, 28, 0, 0x0f, 0xac, 9, 4, 0, 0, 0, 0, 0, 0, 0]);
        d.extend([management; 16]);
        d.push(KDE);
        while d.len() % 8 != 0 {
            d.push(0);
        }
        d
    }

    fn joined() -> Handshake {
        let mut h = station("password");
        h.receive(&from_ap(PAIRWISE, 1, &[])).unwrap();
        let s = h.receive(&from_ap(M3, 2, &data(ANNOUNCED, 5, 6))).unwrap();
        assert!(s.joined && s.keys.pairwise.is_some() && s.keys.group.is_some() && s.keys.management.is_some());
        h
    }

    fn error(r: Result<Step, Error>) -> &'static str {
        r.err().expect("refused").0
    }

    #[test]
    fn no_key_is_given_twice() {
        let mut h = joined();
        // Message 4 was lost, or somebody says so.
        let s = h.receive(&from_ap(M3, 3, &data(ANNOUNCED, 5, 6))).unwrap();
        assert!(!s.reply.is_empty());
        assert!(s.keys.pairwise.is_none() && s.keys.group.is_none() && s.keys.management.is_none());
        // The very same frame.
        assert_eq!(error(h.receive(&from_ap(M3, 3, &data(ANNOUNCED, 5, 6)))), TOO_OLD.0);
        // A new key for everyone, then the same again.
        let s = h.receive(&from_ap(G1, 4, &data(ANNOUNCED, 8, 6))).unwrap();
        assert!(s.keys.pairwise.is_none() && s.keys.group.unwrap().key[0] == 8 && s.keys.management.is_none());
        let s = h.receive(&from_ap(G1, 5, &data(ANNOUNCED, 8, 6))).unwrap();
        assert!(s.keys.group.is_none());
        // Message 1 does not start over.
        assert!(h.receive(&from_ap(PAIRWISE, 6, &[])).is_err());
    }

    #[test]
    fn strangers_get_nowhere() {
        // The wrong password.
        let mut h = station("passwort");
        h.receive(&from_ap(PAIRWISE, 1, &[])).unwrap();
        assert_eq!(error(h.receive(&from_ap(M3, 2, &data(ANNOUNCED, 5, 6)))), WRONG_PASSWORD.0);
        // An announcement that differs from the authentic one.
        let mut h = station("password");
        assert!(h.receive(&from_ap(M3, 1, &data(ANNOUNCED, 5, 6))).is_err());
        h.receive(&from_ap(PAIRWISE, 1, &[])).unwrap();
        let other = "0100000fac040100000fac040200000fac02000fac088000";
        assert_eq!(error(h.receive(&from_ap(M3, 2, &data(other, 5, 6)))), "the network's announcement was forged");
        // Another nonce in message 3 than in message 1.
        let mut m3 = from_ap(M3, 2, &data(ANNOUNCED, 5, 6));
        m3[NONCE] ^= 1;
        assert!(h.receive(&m3).is_err());
        // None of it changed anything: the real one still works.
        assert!(h.receive(&from_ap(M3, 2, &data(ANNOUNCED, 5, 6))).unwrap().joined);
        // A message 3 in the clear, or not checked.
        for info in [PAIRWISE | INSTALL, PAIRWISE | INSTALL | HAS_MIC, PAIRWISE | INSTALL | HAS_MIC | SECURE, SECURE] {
            assert_eq!(error(h.receive(&from_ap(info, 9, &data(ANNOUNCED, 5, 6)))), NOT_ONE.0);
        }
    }

    #[test]
    fn any_changed_bit_is_refused() {
        let m3 = from_ap(M3, 2, &data(ANNOUNCED, 5, 6));
        for i in 1..m3.len() {
            for bit in 0..8 {
                let mut h = station("password");
                h.receive(&from_ap(PAIRWISE, 1, &[])).unwrap();
                let mut f = m3.clone();
                f[i] ^= 1 << bit;
                assert!(h.receive(&f).is_err(), "byte {i} bit {bit}");
            }
        }
        for n in 0..m3.len() {
            assert!(joined().receive(&m3[..n]).is_err());
        }
        // Padding after the frame is not part of it.
        let mut h = station("password");
        h.receive(&from_ap(PAIRWISE, 1, &[])).unwrap();
        assert!(h.receive(&[&m3[..], &[0; 7]].concat()).unwrap().joined);
    }

    /// Key data an authentic but broken access point could send.
    #[test]
    fn odd_key_data_never_panics() {
        let good = data(ANNOUNCED, 5, 6);
        let mut h = joined();
        for i in 0..good.len() {
            for v in [0, 1, 2, 5, 9, 22, 48, 127, 221, 255] {
                let mut d = good.clone();
                d[i] = v;
                let _ = h.group_keys(&d, &[0; DATA]);
                let _ = h.group_keys(&d[..i], &[0; DATA]);
            }
        }
        assert!(h.receive(&from_ap(G1, 3, &[0; 16])).is_err());
    }
}
