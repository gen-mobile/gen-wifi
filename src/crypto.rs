//! The key derivations of IEEE 802.11 (clause 12.7), on RustCrypto's SHA-1,
//! SHA-256, HMAC and AES.

use alloc::vec::Vec;

use aes::cipher::{generic_array::GenericArray, BlockDecrypt, BlockEncrypt, KeyInit};
use aes::Aes128;
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::Error;

/// A pairwise master key: what gen and the network both know.
pub type Pmk = Zeroizing<[u8; 32]>;

fn sha1(key: &[u8], parts: &[&[u8]]) -> [u8; 20] {
    let mut m = <Hmac<Sha1> as Mac>::new_from_slice(key).expect("HMAC takes any key");
    parts.iter().for_each(|p| m.update(p));
    m.finalize().into_bytes().into()
}

fn sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC takes any key");
    parts.iter().for_each(|p| m.update(p));
    m.finalize().into_bytes().into()
}

/// The first 16 bytes of HMAC-SHA1.
pub fn hmac_sha1_128(key: &[u8], data: &[u8]) -> [u8; 16] {
    sha1(key, &[data])[..16].try_into().expect("16 of 20 bytes")
}

/// The key of a WPA2 network from its password: PBKDF2 with 4096 rounds,
/// salted with the network's name. 64 hexadecimal digits are the key.
pub fn password_key(password: &[u8], ssid: &[u8]) -> Result<Pmk, Error> {
    let mut key = Zeroizing::new([0; 32]);
    if ssid.is_empty() || ssid.len() > 32 {
        return Err(Error("a network's name has 1 to 32 bytes"));
    }
    if password.len() == 64 {
        for (k, two) in key.iter_mut().zip(password.chunks(2)) {
            let digit = |b: u8| (b as char).to_digit(16).ok_or(Error("a key of 64 characters is hexadecimal"));
            *k = (digit(two[0])? << 4 | digit(two[1])?) as u8;
        }
        return Ok(key);
    }
    if !(8..=63).contains(&password.len()) || password.iter().any(|b| !(0x20..0x7f).contains(b)) {
        return Err(Error("a Wi-Fi password has 8 to 63 letters, digits and signs"));
    }
    let keyed = <Hmac<Sha1> as Mac>::new_from_slice(password).expect("HMAC takes any key");
    let round = |parts: &[&[u8]]| -> [u8; 20] {
        let mut m = keyed.clone();
        parts.iter().for_each(|p| m.update(p));
        m.finalize().into_bytes().into()
    };
    for (i, part) in key.chunks_mut(20).enumerate() {
        let mut u = Zeroizing::new(round(&[ssid, &(i as u32 + 1).to_be_bytes()]));
        let mut sum = u.clone();
        for _ in 1..4096 {
            *u = round(&[&*u]);
            sum.iter_mut().zip(u.iter()).for_each(|(s, u)| *s ^= u);
        }
        part.copy_from_slice(&sum[..part.len()]);
    }
    Ok(key)
}

/// PRF (12.7.1.2): WPA2's derivation, on HMAC-SHA1.
pub fn prf_sha1(key: &[u8], label: &str, context: &[u8], out: &mut [u8]) {
    for (i, part) in out.chunks_mut(20).enumerate() {
        part.copy_from_slice(&sha1(key, &[label.as_bytes(), &[0], context, &[i as u8]])[..part.len()]);
    }
}

/// KDF (12.7.1.7.2): the newer derivation, on HMAC-SHA256.
pub fn kdf_sha256(key: &[u8], label: &str, context: &[u8], out: &mut [u8]) {
    let bits = (out.len() as u16 * 8).to_le_bytes();
    for (i, part) in out.chunks_mut(32).enumerate() {
        let i = (i as u16 + 1).to_le_bytes();
        part.copy_from_slice(&sha256(key, &[&i, label.as_bytes(), context, &bits])[..part.len()]);
    }
}

/// AES-128-CMAC (RFC 4493).
pub fn cmac(key: &[u8; 16], data: &[u8]) -> [u8; 16] {
    let aes = Aes128::new(key.into());
    let double = |b: [u8; 16]| {
        let n = u128::from_be_bytes(b);
        (n << 1 ^ if n >> 127 == 1 { 0x87 } else { 0 }).to_be_bytes()
    };
    let encrypt = |b: [u8; 16]| -> [u8; 16] {
        let mut b = GenericArray::from(b);
        aes.encrypt_block(&mut b);
        b.into()
    };
    let whole = !data.is_empty() && data.len() % 16 == 0;
    let mut tail_key = double(encrypt([0; 16]));
    if !whole {
        tail_key = double(tail_key);
    }
    let before = if whole { data.len() - 16 } else { data.len() - data.len() % 16 };
    let mut x = [0; 16];
    for block in data[..before].chunks(16) {
        x.iter_mut().zip(block).for_each(|(x, b)| *x ^= b);
        x = encrypt(x);
    }
    let rest = &data[before..];
    x.iter_mut().zip(rest).for_each(|(x, b)| *x ^= b);
    if !whole {
        x[rest.len()] ^= 0x80;
    }
    x.iter_mut().zip(tail_key).for_each(|(x, k)| *x ^= k);
    encrypt(x)
}

/// Undo AES key wrap (RFC 3394). `None` if it was not wrapped with `key`.
pub fn unwrap(key: &[u8; 16], wrapped: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    if wrapped.len() < 24 || wrapped.len() % 8 != 0 {
        return None;
    }
    let aes = Aes128::new(key.into());
    let n = wrapped.len() / 8 - 1;
    let mut a = u64::from_be_bytes(wrapped[..8].try_into().expect("8 bytes"));
    let mut r = Zeroizing::new(wrapped[8..].to_vec());
    for t in (1..=6 * n as u64).rev() {
        let i = ((t - 1) % n as u64) as usize * 8;
        let mut b = GenericArray::from([0; 16]);
        b[..8].copy_from_slice(&(a ^ t).to_be_bytes());
        b[8..].copy_from_slice(&r[i..i + 8]);
        aes.decrypt_block(&mut b);
        a = u64::from_be_bytes(b[..8].try_into().expect("8 bytes"));
        r[i..i + 8].copy_from_slice(&b[8..]);
    }
    (a == 0xA6A6_A6A6_A6A6_A6A6).then_some(r)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn hex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    /// Wrap, for tests that play the access point.
    pub fn wrap(key: &[u8; 16], plain: &[u8]) -> Vec<u8> {
        let aes = Aes128::new(key.into());
        let n = plain.len() / 8;
        let (mut a, mut r) = (0xA6A6_A6A6_A6A6_A6A6u64, plain.to_vec());
        for t in 1..=6 * n as u64 {
            let i = ((t - 1) % n as u64) as usize * 8;
            let mut b = GenericArray::from([0; 16]);
            b[..8].copy_from_slice(&a.to_be_bytes());
            b[8..].copy_from_slice(&r[i..i + 8]);
            aes.encrypt_block(&mut b);
            a = u64::from_be_bytes(b[..8].try_into().unwrap()) ^ t;
            r[i..i + 8].copy_from_slice(&b[8..]);
        }
        [&a.to_be_bytes()[..], &r].concat()
    }

    #[test]
    fn passwords_of_the_standard() {
        // IEEE 802.11, annex J.4.
        let key = |p: &str, s: &str| password_key(p.as_bytes(), s.as_bytes()).unwrap().to_vec();
        assert_eq!(key("password", "IEEE"), hex("f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e"));
        assert_eq!(key("ThisIsAPassword", "ThisIsASSID"), hex("0dc0d6eb90555ed6419756b9a15ec3e3209b63df707dd508d14581f8982721af"));
        assert_eq!(
            key(&"a".repeat(32), &"Z".repeat(32)),
            hex("becb93866bb8c3832cb777c2f559807c8c59afcb6eae734885001300a981cc62")
        );
        let digits = "0dc0d6eb90555ed6419756b9a15ec3e3209b63df707dd508d14581f8982721AF";
        assert_eq!(key(digits, "any"), hex(digits));
        for bad in ["", "seven77", &"x".repeat(65), &"g".repeat(64), "パスワード", "new\nline"] {
            assert!(password_key(bad.as_bytes(), b"net").is_err(), "{bad}");
        }
        assert!(password_key(b"password", b"").is_err());
    }

    #[test]
    fn prf_of_the_standard() {
        // IEEE 802.11, annex J.3, the first test case, 512 bits.
        let mut out = [0; 64];
        prf_sha1(&[0x0b; 20], "prefix", b"Hi There", &mut out);
        assert_eq!(
            out.to_vec(),
            hex("bcd4c650b30b9684951829e0d75f9d54b862175ed9f00606e17d8da35402ffee
                 75df78c3d31e0f889f012120c0862beb67753e7439ae242edb8373698356cf5a")
        );
    }

    #[test]
    fn cmac_of_rfc_4493() {
        let key: [u8; 16] = hex("2b7e151628aed2a6abf7158809cf4f3c").try_into().unwrap();
        let m = hex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51
                     30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710");
        for (n, mac) in [
            (0, "bb1d6929e95937287fa37d129b756746"),
            (16, "070a16b46b4d4144f79bdd9dd04a287c"),
            (40, "dfa66747de9ae63030ca32611497c827"),
            (64, "51f0bebf7e3b9d92fc49741779363cfe"),
        ] {
            assert_eq!(cmac(&key, &m[..n]).to_vec(), hex(mac), "{n} bytes");
        }
    }

    #[test]
    fn key_wrap_of_rfc_3394() {
        let key: [u8; 16] = hex("000102030405060708090a0b0c0d0e0f").try_into().unwrap();
        let plain = hex("00112233445566778899aabbccddeeff");
        let wrapped = hex("1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5");
        assert_eq!(unwrap(&key, &wrapped).unwrap().to_vec(), plain);
        assert_eq!(wrap(&key, &plain), wrapped);
        for i in 0..wrapped.len() {
            let mut w = wrapped.clone();
            w[i] ^= 1;
            assert!(unwrap(&key, &w).is_none());
            assert!(unwrap(&key, &wrapped[..i]).is_none());
        }
    }
}
