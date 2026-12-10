import hmac
import hashlib

from Crypto.PublicKey import ECC
from Crypto.Random import get_random_bytes
from Crypto.Hash import SHA256
from Crypto.Signature import eddsa
from Crypto.Protocol.DH import key_agreement



# from siftprotocols.siftmtp import SiFT_MTP, SiFT_MTP_Error

class SiFT_INIT_Error(Exception):
    def __init__(self, err_msg):
        self.err_msg = err_msg

class SiFT_INIT:
    def __init__(self, peer_socket):
        self.peer_socket = peer_socket
        self.version_major = 0
        self.version_minor = 7
        self.msg_hdr_ver = b'\x00\x07'
        self.size_msg_hdr = 8
        self.size_msg_hdr_ver = 2
        self.size_msg_hdr_typ = 2
        self.size_msg_hdr_len = 4
        self.size_pk = 32
        self.size_nonce = 32

        self.type_init_client_hello = b'\x00\x01'
        self.type_init_server_hello = b'\x00\x02'
        self.type_init_client_finished = b'\x00\x03'
        self.type_init_server_finished = b'\x00\x04'
        self.msg_types = (self.type_init_client_hello, self.type_init_server_hello, 
                          self.type_init_client_finished, self.type_init_server_finished)


    def receive_bytes(self, n):
        bytes_received = b''
        bytes_count = 0
        while bytes_count < n:
            try:
                chunk = self.peer_socket.recv(n-bytes_count)
            except:
                raise SiFT_INIT_Error('Unable to receive via peer socket')
            if not chunk: 
                raise SiFT_INIT_Error('Connection with peer is broken')
            bytes_received += chunk
            bytes_count += len(chunk)
        return bytes_received

    def parse_msg_header(self, msg_hdr):
        parsed_msg_hdr, i = {}, 0
        parsed_msg_hdr['ver'], i = msg_hdr[i:i+self.size_msg_hdr_ver], i+self.size_msg_hdr_ver 
        parsed_msg_hdr['typ'], i = msg_hdr[i:i+self.size_msg_hdr_typ], i+self.size_msg_hdr_typ
        parsed_msg_hdr['len'], i = msg_hdr[i:i+self.size_msg_hdr_len], i+self.size_msg_hdr_len
            
        return parsed_msg_hdr

    def build_msg_header(self, msg_type, payload_len):
        msg_len = self.size_msg_hdr + payload_len
        return self.msg_hdr_ver + msg_type + msg_len.to_bytes(self.size_msg_hdr_len, byteorder='big')

    def receive_msg(self):
        
        try:
            msg_hdr = self.receive_bytes(self.size_msg_hdr)
        except SiFT_INIT_Error as e:
            raise SiFT_INIT_Error('Unable to receive message header --> ' + e.err_msg)

        if len(msg_hdr) != self.size_msg_hdr: 
            raise SiFT_INIT_Error('Incomplete message header received')
        
        parsed_msg_hdr = self.parse_msg_header(msg_hdr)

        if parsed_msg_hdr['ver'] != self.msg_hdr_ver:
            raise SiFT_INIT_Error('Unsupported version found in message header')

        if parsed_msg_hdr['typ'] not in self.msg_types:
            raise SiFT_INIT_Error('Unknown message type found in message header')
        

        msg_len = int.from_bytes(parsed_msg_hdr['len'], byteorder='big')

        try:
            msg_body = self.receive_bytes(msg_len - self.size_msg_hdr)
        except SiFT_INIT_Error as e:
            raise SiFT_INIT_Error('Unable to receive message body --> ' + e.err_msg)

        if len(msg_body) != msg_len - self.size_msg_hdr: 
            raise SiFT_INIT_Error('Incomplete message body reveived')
        
        return msg_body

    def send_bytes(self, bytes_to_send):
        try:
            self.peer_socket.sendall(bytes_to_send)
        except:
            raise SiFT_INIT_Error('Unable to send via peer socket')

    def send_msg(self, msg_type, msg_payload):

        # build encrypted message
        msg_size = self.size_msg_hdr + len(msg_payload) + self.size_mac_len
        msg_hdr_len = msg_size.to_bytes(self.size_msg_hdr_len, byteorder='big')

        # header = 		ver  	   |    typ   |  	 len    /
        msg_hdr = self.msg_hdr_ver + msg_type + msg_hdr_len

        # DEBUG 
        if self.DEBUG:
            print('INIT message to send (' + str(msg_size) + '):')
            print('HDR (' + str(len(msg_hdr)) + '): ' + msg_hdr.hex())
            print('BDY (' + str(len(msg_payload)) + '): ')
            print(msg_payload.hex())
            print('------------------------------------------')
        # DEBUG 

        try:
            self.send_bytes(msg_hdr + msg_payload)
        except SiFT_INIT_Error as e:
            raise SiFT_INIT_Error('Unable to send message to peer --> ' + e.err_msg)
        

    def build_client_hello(self, client_pk, nonce_cli):
        return client_pk.export_key(format='raw') + nonce_cli

    # client_pk (32) | nonce_cli (32) 
    def parse_client_hello(self, payload):
        return payload[:self.size_pk], payload[self.size_pk:]

    # server_pk (32) | nonce_srv (32) | PK_srv (32) | signature (64) 
    def parse_server_hello(self, payload):
        server_pk = payload[0:32]
        nonce_srv = payload[32:64]
        PK_srv = payload[64:96]
        signature = payload[96:160]
        return server_pk, nonce_srv, PK_srv, signature

    def client_hello(self):
        sk_cli = ECC.generate(curve='Curve25519')
        client_pk = sk_cli.public_key()
        nonce_cli = get_random_bytes(self.size_nonce)

        payload = self.build_client_hello(client_pk, nonce_cli)
        try:
            self.send_msg(self.type_init_client_hello, payload)
        except SiFT_INIT_Error as e:
            raise SiFT_INIT_Error('Unable to send client hello --> ' + e.err_msg)

        return sk_cli, nonce_cli

    def receive_server_hello(self):
        try:
            msg_type, payload, server_hello_msg = self.receive_msg()
        except  SiFT_INIT_Error as e:
            raise SiFT_INIT_Error('Unable to receive server hello --> ' + e.err_msg)

        if msg_type != self.type_init_server_hello:
            raise SiFT_INIT_Error('Server hello expected, but received something else')

        return server_hello_msg

    #TODO
    #3. __Server verification__: 
    # client receives the init_server_hello message, 
    # verifies the signature with the received PK_srv.
    #  Only if the signature is correct, the client computes the PK_srv 
    # Edit: they used SHA-256 for PK_srv

    def build_sig_data(self, client_hello_msg, server_hello_unsigned):
        # SigData = ASCII("SiFT v0.7") || ClientHello || ServerHelloUnsigned
        # 9 + 72 + 104 = 185 bytes
        
        data = b'SiFT v0.7' + client_hello_msg + server_hello_unsigned
        if len(data) != 185:
            raise SiFT_INIT_Error('Unexpected length of signed data')
        return data

    def signature_verify(self, pk_srv_raw, signed_data, signature):
        try:
            key = eddsa.import_public_key(pk_srv_raw)
            eddsa.new(key, 'rfc8032').verify(signed_data, signature)
        except ValueError:
            raise SiFT_INIT_Error("Unexpected signature")

    def recieve_user_response(self, response):
        response = response.strip().lower()

        if response == 'y':
            return True
        elif response == 'n':
            raise SiFT_INIT_Error('Public key rejected')
        else:
            raise SiFT_INIT_Error('Invalid response')

    def verify_server(self, client_hello_msg, server_hello_msg):
        server_pk, nonce_srv, PK_srv, signature = self.parse_server_hello(server_hello_msg[self.size_msg_hdr:])

        data = self.build_sig_data(client_hello_msg, server_hello_msg[:104])

        if not self.signature_verify(PK_srv, data, signature):
            raise SiFT_INIT_Error('Verification failed')

        fingerprint = SHA256.new(PK_srv).hexdigest()
        print('Server key fingerprint:' + fingerprint )
        self.recieve_user_response(input('Accept key? (y/n)'))
        return server_pk
    
    def server_hello(self, sk_srv):
        try:
            msg_type, payload, client_hello_msg = self.receive_msg()
        except  SiFT_INIT_Error as e:
            raise SiFT_INIT_Error('Unable to receive client hello --> ' + e.err_msg)

        if msg_type != self.type_init_client_hello:
            raise SiFT_INIT_Error('Client hello expected, but received something else')

        client_pk_raw, nonce_cli = self.parse_client_hello(payload)

        sk_eph = ECC.generate(curve='Curve25519')
        server_pk = sk_eph.public_key().export_key(format='raw')
        nonce_srv = get_random_bytes(self.size_nonce)
        PK_srv = sk_srv.public_key().export(format='raw')

        body_unsigned = server_pk + nonce_srv + PK_srv
        hdr = self.build_msg_header(self.type_init_server_hello, 160)
        data = self.build_sig_data(client_hello_msg, hdr + body_unsigned)
        signature = eddsa.new(sk_srv, 'rfc8032').sign(data)

        try:
            server_hello_msg = self.send_msg(self.type_init_server_hello, body_unsigned + signature)
        except SiFT_INIT_Error:
            raise SiFT_INIT_Error('Unable to send server hello')

        return sk_eph, client_pk_raw, client_hello_msg, server_hello_msg

#TODO 4. __Shared secret__:
#  Both parties compute the shared secret SS 
# from their own ephemeral private key and the
#  ephemeral public key of the other party:

	# ```
	# SS = X25519(sk_cli, server_pk)    (client)
	# SS = X25519(sk_srv, client_pk)    (server)
	# ```

    def generate_ephemeral(self, sk_own, pk_other_raw):
        # client: SS = X25519(sk_cli, server_pk)
        # server: SS = X25519(sk_eph, client_pk)
        if len(pk_other_raw) != 32:
            raise SiFT_INIT_Error('Invalid X25519 public key length')

        # spec wants the raw 32-byte output, unchanged
        def kdf(shared_x):
            return shared_x        

        try:
            pk_other = ECC.construct(curve='Curve25519',
                                    point_x=int.from_bytes(pk_other_raw, 'little'))
            ss = key_agreement(static_priv=sk_own, static_pub=pk_other, kdf=kdf)
        except (ValueError, TypeError):
            raise SiFT_INIT_Error('X25519 public key rejected')

        return ss

    def hkdf_extract(self, salt, IKM):
        return hmac.new(salt, IKM, hashlib.sha256).digest()
    
        

    def hkdf_expand(self, PRK, info):
        return hmac.new(PRK, info + b'\x01', hashlib.sha256).digest()

    
    def derive_keys(self, sk_own, pk_other_raw, client_hello_msg, server_hello_msg):
        ss = self.generate_ephemeral(sk_own, pk_other_raw)

        H = SHA256.new(b'SiFT v0.7 transcript' + client_hello_msg + server_hello_msg).digest()

        prk = self.hkdf_extract(H, ss)

        return {
            'cli_to_srv':   self.hkdf_expand(prk, b'SiFT v0.7 K_cli_to_srv'),
            'srv_to_cli':   self.hkdf_expand(prk, b'SiFT v0.7 K_srv_to_cli'),
            'cli_finished': self.hkdf_expand(prk, b'SiFT v0.7 K_cli_finished'),
            'srv_finished': self.hkdf_expand(prk, b'SiFT v0.7 K_srv_finished'),
        }