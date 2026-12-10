import hashlib
import hmac

from Crypto.Hash import SHA256
from Crypto.Protocol.DH import key_agreement
from Crypto.PublicKey import ECC
from Crypto.Random import get_random_bytes
from Crypto.Signature import eddsa


class SiFT_INIT_Error(Exception):
    def __init__(self, err_msg):
        self.err_msg = err_msg


class SiFT_INIT:
    def __init__(self, peer_socket):
        self.peer_socket = peer_socket

        self.msg_hdr_ver = b'\x00\x07'
        self.size_msg_hdr = 8

        self.type_init_client_hello = b'\x00\x01'
        self.type_init_server_hello = b'\x00\x02'
        self.type_init_client_finished = b'\x00\x03'
        self.type_init_server_finished = b'\x00\x04'

        self.msg_lens = {
            self.type_init_client_hello: 72,
            self.type_init_server_hello: 168,
            self.type_init_client_finished: 40,
            self.type_init_server_finished: 40,
        }

    def receive_bytes(self, n):
        data = b''
        while len(data) < n:
            try:
                chunk = self.peer_socket.recv(n - len(data))
            except Exception:
                raise SiFT_INIT_Error('Unable to receive via peer socket')
            if not chunk:
                raise SiFT_INIT_Error('Connection with peer is broken')
            data += chunk
        return data

    def receive_msg(self):
        hdr = self.receive_bytes(self.size_msg_hdr)
        ver, typ, msg_len = hdr[0:2], hdr[2:4], int.from_bytes(hdr[4:8], 'big')

        if ver != self.msg_hdr_ver:
            raise SiFT_INIT_Error('Unsupported version found in message header')
        if typ not in self.msg_lens:
            raise SiFT_INIT_Error('Unknown message type found in message header')
        if msg_len != self.msg_lens[typ]:
            raise SiFT_INIT_Error('Wrong message length for this message type')

        body = self.receive_bytes(msg_len - self.size_msg_hdr)
        return typ, body, hdr + body

    def send_msg(self, msg_type, payload):
        hdr = self.msg_hdr_ver + msg_type + (self.size_msg_hdr + len(payload)).to_bytes(4, 'big')
        try:
            self.peer_socket.sendall(hdr + payload)
        except Exception:
            raise SiFT_INIT_Error('Unable to send via peer socket')
        return hdr + payload

    def derive_keys(self, sk_eph, client_pk_raw, client_hello_msg, server_hello_msg):
        def raw_kdf(shared_x):
            return shared_x
        try:
            client_pk = ECC.construct(curve='Curve25519',
                                      point_x=int.from_bytes(client_pk_raw, 'little'))
            ss = key_agreement(static_priv=sk_eph, static_pub=client_pk, kdf=raw_kdf)
        except (ValueError, TypeError):
            raise SiFT_INIT_Error('X25519 public key rejected')
        if ss == bytes(32):
            raise SiFT_INIT_Error('Invalid shared secret (low order point?)')

        H = SHA256.new(b'SiFT v0.7 transcript' + client_hello_msg + server_hello_msg).digest()
        prk = hmac.new(H, ss, hashlib.sha256).digest()

        def expand(info):
            return hmac.new(prk, info + b'\x01', hashlib.sha256).digest()

        keys = {
            'cli_to_srv':   expand(b'SiFT v0.7 K_cli_to_srv'),
            'srv_to_cli':   expand(b'SiFT v0.7 K_srv_to_cli'),
            'cli_finished': expand(b'SiFT v0.7 K_cli_finished'),
            'srv_finished': expand(b'SiFT v0.7 K_srv_finished'),
        }
        return keys, H

    def handle_init_server(self, sk_srv):
        msg_type, payload, client_hello_msg = self.receive_msg()
        if msg_type != self.type_init_client_hello:
            raise SiFT_INIT_Error('Client hello expected, but received something else')
        client_pk_raw = payload[:32]      

        sk_eph = ECC.generate(curve='Curve25519')      
        server_pk = sk_eph.public_key().export_key(format='raw')
        nonce_srv = get_random_bytes(32)
        PK_srv = sk_srv.public_key().export_key(format='raw')

        unsigned_body = server_pk + nonce_srv + PK_srv                  # 96 bytes
        unsigned_hdr = self.msg_hdr_ver + self.type_init_server_hello + (168).to_bytes(4, 'big')
        sig_data = b'SiFT v0.7' + client_hello_msg + unsigned_hdr + unsigned_body   # 185 bytes
        signature = eddsa.new(sk_srv, 'rfc8032').sign(sig_data)         # 64 bytes

        server_hello_msg = self.send_msg(self.type_init_server_hello, unsigned_body + signature)

        keys, H = self.derive_keys(sk_eph, client_pk_raw, client_hello_msg, server_hello_msg)

        msg_type, payload, _ = self.receive_msg()
        if msg_type != self.type_init_client_finished:
            raise SiFT_INIT_Error('Client finished expected, but received something else')
        expected = hmac.new(keys['cli_finished'], H, hashlib.sha256).digest()
        if not hmac.compare_digest(payload, expected):
            raise SiFT_INIT_Error('Key confirmation failed (client finished is wrong)')

        self.send_msg(self.type_init_server_finished,
                      hmac.new(keys['srv_finished'], H, hashlib.sha256).digest())

        return keys['cli_to_srv'], keys['srv_to_cli']