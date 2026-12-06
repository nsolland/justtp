JustTP SDK — 0.1.0 draft
========================

Application-layer transport for portable information, state and artifacts.
This public source snapshot exports the native stock profile and local
snapshot API. It contains no production endpoints, credentials, private
repository history or adaptive recovery experiments.

Read SPECIFICATION.txt before integration. The protocol is an envelope
and receipt layer over QUIC/TLS, not a replacement for QUIC itself.

Quick start (Linux/macOS reference; Python >=3.10, Rust, OpenSSL for tests):

  python3 -m venv .venv
  . .venv/bin/activate
  python -m pip install .
  python examples/local_snapshots.py
  cargo build --locked --release --manifest-path rust/justtp-quic/Cargo.toml

The distribution is justtp-sdk; import justtp, adaptive_transport,
native_quic_carrier. No runtime Python dependencies. Native client and
listener binaries are built separately, not bundled in the Python wheel.
This is a source SDK release, not a PyPI/crates.io publication.

For network use, supply the native binary, a specific host address,
expected server name, CA certificate, client certificate and local key,
and principal/source/target binding to NativeQuicCarrier. Register the
source with JustTP, then send a TransportEnvelope of kind "state" or
"artifact". NativeQuicReceiver requires a host accept callback which
validates certificate binding, payload, recipient, and acceptance policy.
Use listener_peers with justtp-listen for bounded multi-session intake.
See examples/native_loopback.py for a runnable synthetic demonstration.
Never expose the test receiver or treat its in-memory receipt as durable.

Tests:
  python -m unittest discover -s tests
  export JUSTTP_NATIVE_BINARY="$PWD/rust/justtp-quic/target/release/justtp-quic"
  export JUSTTP_LISTENER_BINARY="$PWD/rust/justtp-quic/target/release/justtp-listen"
  PYTHONPATH=tests python -m unittest discover -s tests
  cargo test --locked --manifest-path rust/justtp-quic/Cargo.toml

Use the actual cargo target directory if CARGO_TARGET_DIR is set.
Native tests require both binaries and OpenSSL; otherwise they skip.
See VALIDATION.txt for scope and limitations.

License: Apache-2.0 for this explicitly released source snapshot.
No rights are granted over unrelated private code, brands or credentials.
