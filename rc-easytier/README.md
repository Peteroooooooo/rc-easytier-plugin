# rc-easytier

Room transport for remote-control, based on EasyTier 2.7.1. The inner QUIC session still authenticates the endpoint and authorizes access. This plugin does not grant desktop access, create a TUN device, or provide an IP proxy. Room names and secrets are input on stdin (Windows) or in memory (Android), never arguments.

On Windows run `rc-easytier.exe --stdio`. Send one JSON request per line with an integer `id` and `cmd`: `start` takes a `config`, `ensure_forward` a `target_hostname`, and `status` / `stop` no further argument. EOF stops the room. The host UDP destination is always IPv4 loopback, never a peer-specified address. For Android use the five `rc_et_*` C symbols; string inputs must be live NUL-terminated UTF-8, and free the returned status exactly once with `rc_et_free_string`. Keep the loaded library in the process; stop sessions instead of unloading it.

A hostname is `rc-` plus the full 64 lowercase hex digits of the endpoint ID. The host port may be null on a viewer. Both directions prefer loss over a wrong route: unknown or ambiguous identities, absent direct TCP/UDP paths and datagrams larger than 1380 bytes are not forwarded. Multi-hop RawUdp is never enabled. `secure_mode` defaults to false; enabling it generates a fresh EasyTier key pair for this room start. In secure mode, append `#pubkey=<standard-base64-public-key>` to pin an outbound peer URL. `enable_ipv6` defaults to true. The status `transport` is `udp` (udp/wg/quic), `tcp` (tcp/ws/wss), or null when no supported direct connection is present.

The EasyTier native code is distributed under its [LGPL-3.0 license](../LICENSE); the LGPL incorporates GPL-3.0 terms. Preserve license and copyright notices, corresponding source and the ability to replace/relink the library when redistributing. Consult upstream component notices for any additional terms. The optional plugin is separate from the remote-control application.

Build with Rust 1.95. For Android use NDK 27.2.12479018, cargo-ndk, API 29, `CARGO_PROFILE_RELEASE_PANIC=unwind` for C ABI error containment, and `RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384,--pack-dyn-relocs=relr,--use-android-relr-tags"`. The tag workflow verifies ELF LOAD alignment, Android RELR tags and exported symbols before packaging. Runtime and field testing are separate from those artifact checks.

The optional `android_arm64.gzip_urls` mirrors serve a gzip stream. Verify the decompressed library against the same `size` and `sha256` as the raw `urls` and `url` assets.
