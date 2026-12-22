# gen-wifi

How [gen](https://github.com/chigichan24/gen), a mobile OS that generates
what it needs, joins a protected Wi-Fi network: everything a radio is not
needed for. It is a Rust crate without `std` that runs in gen's kernel.

- `rsn` reads how a network says it is protected and picks the best way.
  An open network, WEP and TKIP give an error, never a weaker connection.
- `handshake` is the device's half of the 4-way handshake. It proves to the
  access point that the device knows the key, checks that the access point
  does too, and gives each key to install exactly once, so a repeated frame
  cannot bring an old key back (the KRACK attacks).
- `crypto` turns a password into the network's key and has the key
  derivations of IEEE 802.11, on [RustCrypto](https://github.com/RustCrypto)'s
  hashes and AES.

Every byte of a frame is a stranger's until the handshake checked it. Keys
are wiped from memory when they are dropped.

## Using it

```rust
let network = rsn::Network::parse(rsn_element)?;    // from the beacon
let choice = network.choose(&[Akm::Psk])?;          // what the radio can do
let key = crypto::password_key(password, ssid)?;
let mut handshake = Handshake::new(choice, rsn_element, key, access_point, own_address, nonce);
let step = handshake.receive(frame)?;               // what to answer, which keys to install
```

The radio is the caller's. gen's driver for the Pixel 8's chip (BCM4398) is
[kernel/src/zuma_wifi.rs](https://github.com/chigichan24/gen/blob/main/kernel/src/zuma_wifi.rs)
and stays with the kernel it depends on;
[docs/wifi.md](https://github.com/chigichan24/gen/blob/main/docs/wifi.md)
tells how it works and what happened on a real phone.

## Checks

```sh
cargo test
cargo build --target aarch64-unknown-none     # without std
```

The tests use the standards' own examples (IEEE 802.11, RFC 4493, RFC 3394)
and handshakes of real devices, recorded in Wireshark's test captures: given
the same nonce, gen's frames are the same to the byte. Then every bit of
those frames is changed in turn, and each change is refused.

## Not yet

- WPA3's password exchange (SAE). The handshake after it is here and
  matches a recording, but what turns the password into that session's key
  is not. Networks that offer only WPA3 cannot be joined.
- Fast roaming between access points.

## License

[Apache 2.0](LICENSE)
