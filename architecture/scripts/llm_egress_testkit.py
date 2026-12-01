#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""llm_egress_testkit.py — utilidades de test (NO se despliega): upstream HTTPS falso con certificado
autofirmado + daemon hcma-llm-egress corriendo en un hilo sobre un unix socket temporal."""
import http.server
import json
import os
import socket
import ssl
import subprocess
import tempfile
import threading
import time

import llm_egress_daemon as D


def create_cert(dirpath, cn="llm.test"):
    key, crt = os.path.join(dirpath, "k.pem"), os.path.join(dirpath, "c.pem")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key,
                    "-out", crt, "-days", "2", "-subj", "/CN=" + cn,
                    "-addext", "subjectAltName=DNS:" + cn], check=True, capture_output=True)
    return key, crt


class Upstream:
    """Servidor HTTPS falso. Responde según el path:
       /v1/chat/completions -> 200 JSON con eco (headers vistos, path, body_len, body)
       /v1/chunked          -> 200 con Transfer-Encoding: chunked
       /v1/429              -> 429 JSON
       /v1/slow             -> duerme `slow_s` antes de responder
       /v1/big              -> 200 con `big_n` bytes"""

    def __init__(self, tmpdir, cn="llm.test"):
        self.key, self.crt = create_cert(tmpdir, cn)
        self.vistos = []
        self.slow_s = 3.0
        self.big_n = 200000
        up = self

        class H(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def _resp(self, code, body, extra=None):
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)

            def _atender(self):
                n = int(self.headers.get("Content-Length") or 0)
                cuerpo = self.rfile.read(n) if n else b""
                hdrs = {k.lower(): v for k, v in self.headers.items()}
                up.vistos.append({"method": self.command, "path": self.path, "headers": hdrs, "body": cuerpo})
                if self.path.endswith("/429"):
                    return self._resp(429, b'{"error":"rate limited"}')
                if self.path.endswith("/slow"):
                    time.sleep(up.slow_s)
                if self.path.endswith("/big"):
                    return self._resp(200, b"x" * up.big_n)
                if self.path.endswith("/chunked"):
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Transfer-Encoding", "chunked")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    for parte in (b'{"a":', b'"chunk', b'ed"}'):
                        self.wfile.write(b"%x\r\n%s\r\n" % (len(parte), parte))
                    self.wfile.write(b"0\r\n\r\n")
                    return
                eco = {"method": self.command, "path": self.path, "headers": hdrs,
                       "body_len": len(cuerpo), "body": cuerpo.decode("utf-8", "replace")}
                self._resp(200, json.dumps(eco).encode())

            do_GET = _atender
            do_POST = _atender

        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(self.crt, self.key)
        self.srv.socket = ctx.wrap_socket(self.srv.socket, server_side=True)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def client_ctx(self):
        return ssl.create_default_context(cafile=self.crt)

    def parar(self):
        self.srv.shutdown()
        self.srv.server_close()


def hosts_de_test(port, host="llm.test", auth="bearer"):
    return D._compilar_hosts({host: {"auth": auth, "port": port, "methods": ["GET", "POST"],
                                     "paths": [r"/v1/[a-z0-9/]+"]}})


class DaemonHilo:
    """Daemon real (accept + _servir_conn) en un hilo, sobre un socket temporal."""

    def __init__(self, tmpdir, hosts, ctx, uids=None, keys_dir=None):
        self.path = os.path.join(tmpdir, "llm.sock")
        self.audit = os.path.join(tmpdir, "audit.jsonl")
        self.s = D._create_socket(self.path)
        self.uids = uids if uids is not None else {os.getuid()}
        self.kw = dict(hosts=hosts, resolver=lambda h, p: ["127.0.0.1"], ssl_context=ctx,
                       keys_dir=keys_dir or os.path.join(tmpdir, "no-keys"), audit_path=self.audit)
        self.sem = threading.BoundedSemaphore(8)
        self._run = True
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while self._run:
            try:
                conn, _ = self.s.accept()
            except OSError:
                return
            self.sem.acquire()
            threading.Thread(target=D._servir_conn, args=(conn, self.uids, self.sem), kwargs=self.kw,
                             daemon=True).start()

    def parar(self):
        self._run = False
        try:
            self.s.close()
        except OSError:
            pass
