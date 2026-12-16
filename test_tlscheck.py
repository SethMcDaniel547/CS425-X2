#!/usr/bin/env python3
import os
import pathlib
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest


ROOT = pathlib.Path(__file__).resolve().parent
PROGRAM = ROOT / "tlscheck"


class TLSServer:
    def __init__(self, certfile, keyfile):
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen()
        self.listener.settimeout(0.1)
        self.port = self.listener.getsockname()[1]
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(certfile, keyfile)
        self.stopping = threading.Event()
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while not self.stopping.is_set():
            try:
                connection, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            try:
                with self.context.wrap_socket(connection, server_side=True):
                    pass
            except (OSError, ssl.SSLError):
                connection.close()

    def close(self):
        self.stopping.set()
        self.listener.close()
        self.thread.join(timeout=1)


class TLSCheckTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        subprocess.run(["make", "tlscheck"], cwd=ROOT, check=True,
                       capture_output=True, text=True)
        cls.temp = tempfile.TemporaryDirectory()
        cls.directory = pathlib.Path(cls.temp.name)
        cls.root_cert = cls.directory / "root.pem"
        root_key = cls.directory / "root.key"
        intermediate_key = cls.directory / "intermediate.key"
        wrong_intermediate_key = cls.directory / "wrong-intermediate.key"
        leaf_key = cls.directory / "leaf.key"
        intermediate_csr = cls.directory / "intermediate.csr"
        wrong_intermediate_csr = cls.directory / "wrong-intermediate.csr"
        csr = cls.directory / "leaf.csr"
        intermediate_cert = cls.directory / "intermediate.pem"
        wrong_intermediate_cert = cls.directory / "wrong-intermediate.pem"
        leaf_cert = cls.directory / "leaf.pem"
        wrong_name_cert = cls.directory / "wrong-name.pem"
        expired_cert = cls.directory / "expired.pem"
        chain_cert = cls.directory / "chain.pem"
        wrong_name_chain_cert = cls.directory / "wrong-name-chain.pem"
        expired_chain_cert = cls.directory / "expired-chain.pem"
        wrong_chain_cert = cls.directory / "wrong-chain.pem"
        extensions = cls.directory / "leaf.ext"
        wrong_extensions = cls.directory / "wrong-name.ext"
        intermediate_extensions = cls.directory / "intermediate.ext"
        ca_directory = cls.directory / "expired-ca"
        ca_database = ca_directory / "index.txt"
        ca_new_certs = ca_directory / "newcerts"
        ca_config = cls.directory / "expired-ca.cnf"
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(root_key), "-out", str(cls.root_cert), "-days", "3",
            "-subj", "/CN=tlscheck test root", "-addext",
            "basicConstraints=critical,CA:TRUE", "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ], check=True, capture_output=True, text=True)
        intermediate_extensions.write_text(
            "basicConstraints=critical,CA:TRUE\n"
            "keyUsage=critical,keyCertSign,cRLSign\n",
            encoding="ascii",
        )
        for key, request, certificate in (
            (intermediate_key, intermediate_csr, intermediate_cert),
            (wrong_intermediate_key, wrong_intermediate_csr,
             wrong_intermediate_cert),
        ):
            subprocess.run([
                "openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes",
                "-keyout", str(key), "-out", str(request),
                "-subj", "/CN=tlscheck test intermediate",
            ], check=True, capture_output=True, text=True)
            subprocess.run([
                "openssl", "x509", "-req", "-in", str(request), "-CA",
                str(cls.root_cert), "-CAkey", str(root_key), "-CAcreateserial",
                "-out", str(certificate), "-days", "2", "-extfile",
                str(intermediate_extensions),
            ], check=True, capture_output=True, text=True)
        subprocess.run([
            "openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(leaf_key), "-out", str(csr), "-subj", "/CN=localhost",
        ], check=True, capture_output=True, text=True)
        extensions.write_text(
            "basicConstraints=critical,CA:FALSE\n"
            "keyUsage=critical,digitalSignature,keyEncipherment\n"
            "extendedKeyUsage=serverAuth\n"
            "subjectAltName=DNS:localhost\n",
            encoding="ascii",
        )
        subprocess.run([
            "openssl", "x509", "-req", "-in", str(csr), "-CA",
            str(intermediate_cert), "-CAkey", str(intermediate_key),
            "-CAcreateserial", "-out", str(leaf_cert), "-days", "2",
            "-extfile", str(extensions),
        ], check=True, capture_output=True, text=True)
        wrong_extensions.write_text(
            "basicConstraints=critical,CA:FALSE\n"
            "keyUsage=critical,digitalSignature,keyEncipherment\n"
            "extendedKeyUsage=serverAuth\n"
            "subjectAltName=DNS:not-localhost\n",
            encoding="ascii",
        )
        subprocess.run([
            "openssl", "x509", "-req", "-in", str(csr), "-CA",
            str(intermediate_cert), "-CAkey", str(intermediate_key),
            "-CAcreateserial", "-out", str(wrong_name_cert), "-days", "2",
            "-extfile", str(wrong_extensions),
        ], check=True, capture_output=True, text=True)
        ca_new_certs.mkdir(parents=True)
        ca_database.write_text("", encoding="ascii")
        (ca_directory / "serial").write_text("1000\n", encoding="ascii")
        ca_config.write_text(
            "[ca]\n"
            "default_ca = CA_default\n"
            "[CA_default]\n"
            f"database = {ca_database}\n"
            f"new_certs_dir = {ca_new_certs}\n"
            f"certificate = {cls.root_cert}\n"
            f"private_key = {root_key}\n"
            f"serial = {ca_directory / 'serial'}\n"
            "default_md = sha256\n"
            "default_days = 2\n"
            "policy = policy_any\n"
            "x509_extensions = server_cert\n"
            "[policy_any]\n"
            "commonName = supplied\n"
            "[server_cert]\n"
            "basicConstraints = critical,CA:FALSE\n"
            "keyUsage = critical,digitalSignature,keyEncipherment\n"
            "extendedKeyUsage = serverAuth\n"
            "subjectAltName = DNS:localhost\n",
            encoding="ascii",
        )
        subprocess.run([
            "openssl", "ca", "-batch", "-config", str(ca_config), "-in",
            str(csr), "-out", str(expired_cert), "-startdate",
            "20200101000000Z", "-enddate", "20210101000000Z",
        ], check=True, capture_output=True, text=True)
        chain_cert.write_bytes(leaf_cert.read_bytes() +
                               intermediate_cert.read_bytes())
        wrong_name_chain_cert.write_bytes(
            wrong_name_cert.read_bytes() + intermediate_cert.read_bytes()
        )
        expired_chain_cert.write_bytes(expired_cert.read_bytes() +
                                       cls.root_cert.read_bytes())
        wrong_chain_cert.write_bytes(leaf_cert.read_bytes() +
                                     wrong_intermediate_cert.read_bytes())
        cls.server = TLSServer(str(chain_cert), str(leaf_key))
        cls.wrong_name_server = TLSServer(str(wrong_name_chain_cert),
                                           str(leaf_key))
        cls.expired_server = TLSServer(str(expired_chain_cert), str(leaf_key))
        cls.wrong_chain_server = TLSServer(str(wrong_chain_cert), str(leaf_key))

    @classmethod
    def tearDownClass(cls):
        cls.server.close()
        cls.wrong_name_server.close()
        cls.expired_server.close()
        cls.wrong_chain_server.close()
        cls.temp.cleanup()

    def run_tlscheck(self, *args, trusted=True):
        environment = os.environ.copy()
        if trusted:
            environment["SSL_CERT_FILE"] = str(self.root_cert)
        else:
            empty_ca = self.directory / "empty-ca.pem"
            empty_ca.write_text("", encoding="ascii")
            empty_dir = self.directory / "empty-ca-dir"
            empty_dir.mkdir(exist_ok=True)
            environment["SSL_CERT_FILE"] = str(empty_ca)
            environment["SSL_CERT_DIR"] = str(empty_dir)
        return subprocess.run(
            [str(PROGRAM), *args],
            cwd=ROOT,
            env=environment,
            capture_output=True,
            text=True,
            timeout=10,
        )

    def test_usage_errors_exit_one(self):
        for args in ((), ("-x", "localhost"), ("-n", "0", "localhost"),
                     ("-4", "-6", "localhost"), ("bad.example:0",),
                     ("example.com:+443",), ("example.com: 443",),
                     ("[localhost]:443",), ("[::1]:",)):
            with self.subTest(args=args):
                result = self.run_tlscheck(*args)
                self.assertEqual(result.returncode, 1)
                self.assertIn("Usage:", result.stderr)

    def test_trusted_local_certificate_passes_and_reports_timings(self):
        result = self.run_tlscheck(
            "-4", "-n", "3", f"localhost:{self.server.port}"
        )
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertEqual(result.stdout.count(" trial "), 3)
        for line in ("dates     ok", "name      ok", "links     ok",
                     "root      ok", "result    PASS", "connect min",
                     "handshake min", "TLS",
                     "openssl   ok  ok"):
            self.assertIn(line, result.stdout)
        self.assertIn("chain 1", result.stdout)

    def test_wrong_name_fails_but_all_checks_are_printed(self):
        result = self.run_tlscheck(
            "-4", f"localhost:{self.wrong_name_server.port}"
        )
        self.assertEqual(result.returncode, 2, result.stderr + result.stdout)
        for line in ("dates     ok", "name      FAIL", "links     ok",
                     "root      ok",
                     "openssl   FAIL  hostname mismatch",
                     "result    FAIL"):
            self.assertIn(line, result.stdout)

    def test_expired_certificate_is_reported_without_aborting_handshake(self):
        result = self.run_tlscheck(
            "-4", f"localhost:{self.expired_server.port}"
        )
        self.assertEqual(result.returncode, 2, result.stderr + result.stdout)
        for line in ("dates     FAIL", "name      ok", "links     ok",
                     "root      ok", "openssl   FAIL",
                     "certificate has expired",
                     "result    FAIL"):
            self.assertIn(line, result.stdout)

    def test_untrusted_root_fails_only_the_root_check(self):
        result = self.run_tlscheck(
            "-4", f"localhost:{self.server.port}", trusted=False
        )
        self.assertEqual(result.returncode, 2, result.stderr + result.stdout)
        self.assertIn("dates     ok", result.stdout)
        self.assertIn("name      ok", result.stdout)
        self.assertIn("links     ok", result.stdout)
        self.assertIn("root      FAIL", result.stdout)
        self.assertIn("openssl   FAIL", result.stdout)

    def test_bad_chain_signature_fails_links(self):
        result = self.run_tlscheck(
            "-4", f"localhost:{self.wrong_chain_server.port}"
        )
        self.assertEqual(result.returncode, 2, result.stderr + result.stdout)
        self.assertIn("dates     ok", result.stdout)
        self.assertIn("name      ok", result.stdout)
        self.assertIn("links     FAIL", result.stdout)
        self.assertIn("root      ok", result.stdout)
        self.assertIn("openssl   FAIL", result.stdout)

    def test_unreachable_target_exits_one(self):
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            port = reserve.getsockname()[1]
        result = self.run_tlscheck("-4", f"127.0.0.1:{port}")
        self.assertEqual(result.returncode, 1)
        self.assertIn("connect", result.stdout)

    def test_keeps_going_and_unreachable_status_takes_precedence(self):
        result = self.run_tlscheck(
            "-4", "malformed:99999", f"localhost:{self.server.port}"
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("malformed target", result.stderr)
        self.assertIn("localhost  trial 1", result.stdout)

    def test_unreachable_target_status_overrides_certificate_failure(self):
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            port = reserve.getsockname()[1]
        result = self.run_tlscheck(
            "-4", f"127.0.0.1:{self.server.port}", f"127.0.0.1:{port}"
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("name      FAIL", result.stdout)
        self.assertIn(f"127.0.0.1:{port}", result.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
