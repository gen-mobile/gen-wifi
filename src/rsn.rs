//! How a network says it is protected (the RSN element, IEEE 802.11
//! 9.4.2.24), and what gen answers.

use alloc::vec::Vec;

use crate::Error;

/// The element's number.
pub const ELEMENT: u8 = 48;

const OUI: [u8; 3] = [0x00, 0x0f, 0xac];
const CCMP: u8 = 4;
const BIP: u8 = 6;

/// Management frames (such as "you are disconnected") are protected:
/// required, possible.
const PMF_REQUIRED: u16 = 1 << 6;
const PMF_CAPABLE: u16 = 1 << 7;

/// How the two sides come to share a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Akm {
    /// WPA2: the key is the password's.
    Psk = 2,
    /// The same, with SHA-256.
    PskSha256 = 6,
    /// WPA3: a password-authenticated exchange gives a new key each time,
    /// so a recording says nothing about the password.
    Sae = 8,
}

/// What a network offers, reduced to what gen accepts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Network {
    akms: Vec<Akm>,
    pmf_capable: bool,
    pmf_required: bool,
}

/// How gen joins: the method, and gen's own element for the request and
/// the handshake.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Choice {
    pub akm: Akm,
    pub pmf: bool,
    pub element: Vec<u8>,
}

struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (part, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(part)
    }

    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_le_bytes([b[0], b[1]]))
    }

    /// A count and that many suites; those of the standard.
    fn suites(&mut self) -> Option<Vec<u8>> {
        let n = self.u16()? as usize;
        let list = self.take(n * 4)?;
        Some(list.chunks(4).filter(|s| s[..3] == OUI).map(|s| s[3]).collect())
    }
}

/// The body of element `id` in a list of elements, as beacons and the
/// handshake carry them. A list cut short ends the search.
pub fn find(elements: &[u8], id: u8) -> Option<&[u8]> {
    let mut c = Cursor(elements);
    loop {
        let head = c.take(2)?;
        let body = c.take(head[1] as usize)?;
        if head[0] == id {
            return Some(body);
        }
    }
}

impl Network {
    /// From the body of the RSN element a network announces, if it has one.
    pub fn parse(element: Option<&[u8]>) -> Result<Network, Error> {
        const DAMAGED: Error = Error("the network's description of its protection is damaged");
        let mut c = Cursor(element.ok_or(Error("the network is open, or protected in a way that no longer protects"))?);
        if c.u16() != Some(1) {
            return Err(DAMAGED);
        }
        let group = c.take(4).ok_or(DAMAGED)?;
        let pairwise = c.suites().ok_or(DAMAGED)?;
        let akms = c.suites().ok_or(DAMAGED)?;
        // The rest may be left out, from the end.
        let capabilities = if c.0.is_empty() { 0 } else { c.u16().ok_or(DAMAGED)? };
        // Everyone on the network can read what is sent to all, but with
        // TKIP or WEP so can others.
        if group[..3] != OUI || group[3] != CCMP || !pairwise.contains(&CCMP) {
            return Err(Error("the network uses encryption that is broken or that gen does not have"));
        }
        let known = [Akm::Sae, Akm::PskSha256, Akm::Psk];
        let akms: Vec<Akm> = known.into_iter().filter(|a| akms.contains(&(*a as u8))).collect();
        if akms.is_empty() {
            return Err(Error("the network does not let devices in by password"));
        }
        let pmf_required = capabilities & PMF_REQUIRED != 0;
        Ok(Network { akms, pmf_capable: pmf_required || capabilities & PMF_CAPABLE != 0, pmf_required })
    }

    /// The strongest way in among those the radio can do.
    pub fn choose(&self, radio: &[Akm]) -> Result<Choice, Error> {
        // WPA3 only makes sense with protected management frames.
        let akm = *self
            .akms
            .iter()
            .find(|a| radio.contains(a) && (**a != Akm::Sae || self.pmf_capable))
            .ok_or(Error("the network needs a way to join that gen does not have"))?;
        let pmf = self.pmf_capable;
        let mut capabilities = 0;
        if pmf {
            capabilities |= PMF_CAPABLE;
        }
        if pmf && (akm == Akm::Sae || self.pmf_required) {
            capabilities |= PMF_REQUIRED;
        }
        let mut e = Vec::from([ELEMENT, 0, 1, 0]);
        let suite = |e: &mut Vec<u8>, kind: u8| {
            e.extend(OUI);
            e.push(kind);
        };
        suite(&mut e, CCMP);
        e.extend([1, 0]);
        suite(&mut e, CCMP);
        e.extend([1, 0]);
        suite(&mut e, akm as u8);
        e.extend(u16::to_le_bytes(capabilities));
        if pmf {
            e.extend([0, 0]); // no key kept from before
            suite(&mut e, BIP);
        }
        e[1] = e.len() as u8 - 2;
        Ok(Choice { akm, pmf, element: e })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::tests::hex;

    const ALL: [Akm; 3] = [Akm::Psk, Akm::PskSha256, Akm::Sae];

    fn choose(body: &str) -> Result<Choice, Error> {
        Network::parse(Some(&hex(body)))?.choose(&ALL)
    }

    #[test]
    fn picks_the_strongest() {
        let c = choose("0100 000fac04 0100 000fac04 0100 000fac02 0000").unwrap();
        assert_eq!((c.akm, c.pmf), (Akm::Psk, false));
        assert_eq!(c.element, hex("3014 0100 000fac04 0100 000fac04 0100 000fac02 0000"));
        // WPA2 and WPA3 together, protected management frames possible.
        let c = choose("0100 000fac04 0100 000fac04 0200 000fac02 000fac08 8000 0000 000fac06").unwrap();
        assert_eq!((c.akm, c.pmf), (Akm::Sae, true));
        assert_eq!(c.element, hex("301a 0100 000fac04 0100 000fac04 0100 000fac08 c000 0000 000fac06"));
        // The same network, with a radio that cannot do WPA3.
        let n = Network::parse(Some(&hex("0100 000fac04 0100 000fac04 0200 000fac02 000fac08 8000"))).unwrap();
        assert_eq!(n.choose(&[Akm::Psk]).unwrap().akm, Akm::Psk);
        assert!(Network::parse(Some(&hex("0100 000fac04 0100 000fac04 0100 000fac08 c000"))).unwrap().choose(&[Akm::Psk]).is_err());
        // Capabilities left out.
        assert_eq!(choose("0100 000fac04 0100 000fac04 0100 000fac02").unwrap().akm, Akm::Psk);
    }

    #[test]
    fn refuses_what_does_not_protect() {
        assert!(Network::parse(None).is_err()); // open, WEP, or only the first WPA
        assert!(choose("0100 000fac02 0100 000fac04 0100 000fac02 0000").is_err()); // TKIP for all
        assert!(choose("0100 000fac04 0100 000fac02 0100 000fac02 0000").is_err()); // TKIP for one
        assert!(choose("0100 000fac04 0100 000fac04 0100 000fac01 0000").is_err()); // by account
        assert!(choose("0100 0050f204 0100 0050f204 0100 0050f202 0000").is_err()); // another maker's
        assert!(choose("0200 000fac04 0100 000fac04 0100 000fac02 0000").is_err());
    }

    #[test]
    fn damage_never_panics() {
        let good = hex("0100 000fac04 0100 000fac04 0200 000fac02 000fac08 8000 0000 000fac06");
        for n in 0..good.len() {
            let _ = Network::parse(Some(&good[..n]));
        }
        for i in 0..good.len() {
            for v in 0..=255 {
                let mut m = good.clone();
                m[i] = v;
                let _ = Network::parse(Some(&m)).and_then(|n| n.choose(&ALL));
            }
        }
        assert_eq!(find(&hex("0003616263 3002aabb"), 48), Some(&[0xaa, 0xbb][..]));
        assert_eq!(find(&hex("0003616263 3003aabb"), 48), None);
        assert_eq!(find(&[48], 48), None);
    }
}
