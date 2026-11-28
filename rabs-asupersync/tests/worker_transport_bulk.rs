//! Native transport regressions. These exercise real loopback mutual TLS and
//! inspect ATP bytes below the record adapter; they do not qualify fleet latency
//! or authorize the fixture records as compiler operations.

#![cfg(unix)]

use asupersync::bytes::BytesMut;
use asupersync::codec::Decoder;
use asupersync::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use asupersync::net::atp::protocol::codec::AtpFrameCodec;
use asupersync::net::atp::protocol::frames::FrameType;
use asupersync::net::{TcpListener, TcpStream};
use asupersync::runtime::RuntimeBuilder;
use asupersync::tls::{Certificate, CertificateChain, PrivateKey, TlsConnectorBuilder};
use rabs_asupersync::daemon_runtime::block_on_top_level;
use rabs_asupersync::worker_transport::{
    JsonAtpStream, MAX_WIRE_FRAME, TlsFiles, WORKER_ALPN, certificate_identity,
    runtime_transport_now,
};
use std::io;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex, mpsc};
use std::task::{Context, Poll};
use std::time::Duration;

const TEST_TIMEOUT: Duration = Duration::from_secs(20);
type Capture = Arc<Mutex<Vec<u8>>>;

/// Capture only bytes actually accepted by TLS, independently of the adapter's
/// record accounting. TLS still encrypts every captured byte on the socket.
struct CapturedIo<S> {
    inner: S,
    written: Capture,
}

impl<S: AsyncRead + Unpin> AsyncRead for CapturedIo<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buffer)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CapturedIo<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_write(cx, bytes) {
            Poll::Ready(Ok(count)) => {
                this.written
                    .lock()
                    .unwrap()
                    .extend_from_slice(&bytes[..count]);
                Poll::Ready(Ok(count))
            }
            other => other,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

fn openssl(root: &Path, args: &[&str]) {
    let output = std::process::Command::new("openssl")
        .current_dir(root)
        .args(args)
        .output()
        .expect("OpenSSL is required for the native TLS regressions");
    assert!(
        output.status.success(),
        "openssl {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn identity(root: &Path, name: &str, serial: &str) -> TlsFiles {
    openssl(
        root,
        &[
            "req",
            "-new",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-sha256",
            "-subj",
            "/CN=localhost",
            "-keyout",
            &format!("{name}.key"),
            "-out",
            &format!("{name}.csr"),
        ],
    );
    std::fs::write(
        root.join(format!("{name}.ext")),
        concat!(
            "basicConstraints=critical,CA:FALSE\n",
            "keyUsage=critical,digitalSignature\n",
            "extendedKeyUsage=serverAuth,clientAuth\n",
            "subjectAltName=DNS:localhost\n"
        ),
    )
    .unwrap();
    openssl(
        root,
        &[
            "x509",
            "-req",
            "-in",
            &format!("{name}.csr"),
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key",
            "-set_serial",
            serial,
            "-days",
            "1",
            "-sha256",
            "-extfile",
            &format!("{name}.ext"),
            "-out",
            &format!("{name}.pem"),
        ],
    );
    TlsFiles {
        ca: root.join("ca.pem"),
        certificate: root.join(format!("{name}.pem")),
        private_key: root.join(format!("{name}.key")),
    }
}

fn identities(root: &Path) -> (TlsFiles, TlsFiles) {
    openssl(
        root,
        &[
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-sha256",
            "-days",
            "1",
            "-subj",
            "/CN=RABS bulk transport test CA",
            "-keyout",
            "ca.key",
            "-out",
            "ca.pem",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ],
    );
    (identity(root, "server", "2"), identity(root, "client", "3"))
}

fn records(kinds: [&str; 2]) -> Vec<Vec<u8>> {
    // Every byte value, including NUL and invalid UTF-8, crosses TLS as binary.
    let bytes: Vec<u8> = (0u8..=255).cycle().take(65_536).collect();
    let data = rabs_protocol::raw_bytes::encode_hex(&bytes);
    let mut records = vec![b"{\"kind\":\"ping\",\"request_id\":7}\n".to_vec()];
    records.extend(kinds.into_iter().map(|kind| {
        format!(
            "{{\"kind\":\"{kind}\",\"request_id\":7,\"offset\":0,\"data_hex\":\"{data}\",\"note\":\"exact \\u2603 metadata\"}}\n"
        )
        .into_bytes()
    }));
    records.push(b"{\"kind\":\"cancel\",\"request_id\":7}\n".to_vec());
    records
}

async fn write_records<S: AsyncWrite + Unpin>(stream: &mut S, records: &[Vec<u8>]) {
    for record in records {
        // Split JSON strings and their newline terminator across writes.
        for fragment in record.chunks(997) {
            stream.write_all(fragment).await.unwrap();
        }
    }
    stream.flush().await.unwrap();
}

async fn read_records<S: AsyncRead + Unpin>(stream: &mut S, records: &[Vec<u8>]) {
    for expected in records {
        let mut received = vec![0; expected.len()];
        stream.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, expected, "transport changed a driver record");
    }
}

fn assert_binary_wire(capture: &Capture, records: &[Vec<u8>]) {
    let wire = capture.lock().unwrap();
    let json_bytes: usize = records.iter().map(Vec::len).sum();
    assert!(
        wire.len() * 10 < json_bytes * 6,
        "bulk ATP bytes must be below 60% of the original JSON records: {} vs {json_bytes}",
        wire.len()
    );
    let mut input = BytesMut::from(wire.as_slice());
    let mut decoder = AtpFrameCodec::with_max_frame_size(MAX_WIRE_FRAME as u64);
    for (index, expected) in records.iter().enumerate() {
        let frame = decoder
            .decode(&mut input)
            .unwrap()
            .expect("complete ATP frame");
        if index == 1 || index == 2 {
            assert_eq!(frame.frame_type(), FrameType::ObjectData);
            assert!(
                frame.payload.len() < 66_000,
                "bulk bytes remained hex encoded"
            );
        } else {
            assert_eq!(frame.frame_type(), FrameType::Control);
            assert_eq!(&frame.payload, &expected[..expected.len() - 1]);
        }
    }
    assert!(
        input.is_empty(),
        "unexpected duplicate or trailing wire bytes"
    );
    assert!(decoder.decode(&mut input).unwrap().is_none());
}

#[test]
fn mutual_tls_binary_uploads_and_downloads_preserve_records_and_reduce_wire_bytes() {
    let root = tempfile::tempdir().unwrap();
    let (server, client) = identities(root.path());
    let expected_server = server.local_identity().unwrap();
    let expected_client = client.local_identity().unwrap();
    let uploads = records(["source-chunk", "toolchain-chunk"]);
    let downloads = records(["artifact-chunk", "output-chunk"]);
    let client_wire = Arc::new(Mutex::new(Vec::new()));
    let server_wire = Arc::new(Mutex::new(Vec::new()));
    std::thread::scope(|scope| {
        let (address_sender, address_receiver) = mpsc::sync_channel(1);
        let uploads = &uploads;
        let downloads = &downloads;
        let server_wire = Arc::clone(&server_wire);
        let accepted = scope.spawn(move || {
            let runtime = RuntimeBuilder::current_thread().build().unwrap();
            block_on_top_level(&runtime, async {
                asupersync::time::timeout(runtime_transport_now(), TEST_TIMEOUT, async {
                    let acceptor = server.acceptor().unwrap();
                    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                    address_sender
                        .send(listener.local_addr().unwrap().to_string())
                        .unwrap();
                    let (socket, _) = listener.accept().await.unwrap();
                    socket.set_nodelay(true).unwrap();
                    let tls = acceptor.accept(socket).await.unwrap();
                    assert_eq!(tls.alpn_protocol(), Some(WORKER_ALPN));
                    let identity = certificate_identity(&Certificate::from_der(
                        tls.peer_leaf_certificate_der().unwrap(),
                    ))
                    .unwrap();
                    assert_eq!(identity, expected_client);
                    let mut stream = JsonAtpStream::new(CapturedIo {
                        inner: tls,
                        written: server_wire,
                    });
                    read_records(&mut stream, uploads).await;
                    write_records(&mut stream, downloads).await;
                })
                .await
                .expect("native TLS server exceeded its deadline");
            });
        });
        let address = address_receiver.recv_timeout(TEST_TIMEOUT).unwrap();
        let runtime = RuntimeBuilder::current_thread().build().unwrap();
        block_on_top_level(&runtime, async {
            asupersync::time::timeout(runtime_transport_now(), TEST_TIMEOUT, async {
                let connector = client.connector().unwrap();
                let socket = TcpStream::connect(address).await.unwrap();
                socket.set_nodelay(true).unwrap();
                let tls = connector.connect("localhost", socket).await.unwrap();
                assert_eq!(tls.alpn_protocol(), Some(WORKER_ALPN));
                let identity = certificate_identity(&Certificate::from_der(
                    tls.peer_leaf_certificate_der().unwrap(),
                ))
                .unwrap();
                assert_eq!(identity, expected_server);
                let mut stream = JsonAtpStream::new(CapturedIo {
                    inner: tls,
                    written: Arc::clone(&client_wire),
                });
                write_records(&mut stream, uploads).await;
                read_records(&mut stream, downloads).await;
            })
            .await
            .expect("native TLS client exceeded its deadline");
        });
        accepted.join().unwrap();
    });
    assert_binary_wire(&client_wire, &uploads);
    assert_binary_wire(&server_wire, &downloads);
}

#[test]
fn previous_control_only_alpn_is_rejected_on_both_transport_planes() {
    let root = tempfile::tempdir().unwrap();
    let (server, client) = identities(root.path());
    for (edge, previous_alpn) in [
        (false, b"rabs-worker-atp/1".as_slice()),
        (true, b"rabs-edge-coordinator-atp/1".as_slice()),
    ] {
        let acceptor = if edge {
            server.edge_coordinator_acceptor().unwrap()
        } else {
            server.acceptor().unwrap()
        };
        let connector = TlsConnectorBuilder::new()
            .with_strict_ca_validation()
            .add_root_certificates(
                Certificate::from_pem(&std::fs::read(&client.ca).unwrap()).unwrap(),
            )
            .identity(
                CertificateChain::from_pem(&std::fs::read(&client.certificate).unwrap()).unwrap(),
                PrivateKey::from_pem(&std::fs::read(&client.private_key).unwrap()).unwrap(),
            )
            .alpn_protocols_required(vec![previous_alpn.to_vec()])
            .handshake_timeout(TEST_TIMEOUT)
            .build()
            .unwrap();
        std::thread::scope(|scope| {
            let (address_sender, address_receiver) = mpsc::sync_channel(1);
            let accepted = scope.spawn(move || {
                let runtime = RuntimeBuilder::current_thread().build().unwrap();
                block_on_top_level(&runtime, async {
                    asupersync::time::timeout(runtime_transport_now(), TEST_TIMEOUT, async {
                        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                        address_sender
                            .send(listener.local_addr().unwrap().to_string())
                            .unwrap();
                        let (socket, _) = listener.accept().await.unwrap();
                        assert!(acceptor.accept(socket).await.is_err());
                    })
                    .await
                    .expect("ALPN refusal server exceeded its deadline");
                });
            });
            let address = address_receiver.recv_timeout(TEST_TIMEOUT).unwrap();
            let runtime = RuntimeBuilder::current_thread().build().unwrap();
            block_on_top_level(&runtime, async {
                asupersync::time::timeout(runtime_transport_now(), TEST_TIMEOUT, async {
                    let socket = TcpStream::connect(address).await.unwrap();
                    assert!(connector.connect("localhost", socket).await.is_err());
                })
                .await
                .expect("ALPN refusal client exceeded its deadline");
            });
            accepted.join().unwrap();
        });
    }
}
