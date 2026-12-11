import hashlib
from Crypto.PublicKey import ECC
from Crypto.Random import get_random_bytes
from Crypto.Hash import SHA256, HMAC
from Crypto.Signature import eddsa
import hmac
from Crypto.Protocol.DH import key_agreement, import_x25519_public_key
from Crypto.Protocol.KDF import HKDF

#It runs directly on top of TCP, since MTP cannot be used before its keys exist.

class SiFT_INIT_Error(Exception):
    def __init__(self, err_msg):
        self.err_msg = err_msg


class SiFT_INIT:
    def __init__(self, peer_socket):

        self.DEBUG = True

        # --------- CONSTANTS ------------
        #(FI): "SiFT v0.7 Init messages have an 8-byte header consiting of ver,typ,len"
        self.msg_hdr_ver = b'\x00\x07'
        self.size_msg_hdr = 8
        self.size_msg_hdr_ver = 2
        self.size_msg_hdr_typ = 2
        self.size_msg_hdr_len = 4

        # "After establishing the TCP connection, the client generates an ephemeral X25519 key pair (sk_cli, client_pk)
        # and a fresh 32-byte random nonce_cli, and sends the init_client_hello message."
        self.size_pub_key = 32 # "Public keys and the shared secret are 32 bytes long."
        self.size_nonce = 32
        self.size_signature = 64
        self.size_output = 32
        self.size_key = 32

        # types look at table starting line 139 in specification
        self.type_client_hello = b'\x00\x01'
        self.type_server_hello = b'\x00\x02'
        self.type_client_finished = b'\x00\x03'
        self.type_server_finished = b'\x00\x04'
        
         # every message has a fixed length (header included) -- start looking at line 141
        self.msg_lens = {
            self.type_client_hello:    self.size_msg_hdr + self.size_pub_key + self.size_nonce,                                        # 72
            self.type_server_hello:    self.size_msg_hdr + self.size_pub_key + self.size_nonce + self.size_pub_key + self.size_signature,  # 168
            self.type_client_finished: self.size_msg_hdr + self.size_output,                                                   # 40
            self.type_server_finished: self.size_msg_hdr + self.size_output                                                    # 40
        }

        # ASCII labels -- star looking at line 192
        self.label_signature =    b'SiFT v0.7'
        self.label_transcript =   b'SiFT v0.7 transcript'
        self.label_cli_to_srv =   b'SiFT v0.7 K_cli_to_srv'
        self.label_srv_to_cli =   b'SiFT v0.7 K_srv_to_cli'
        self.label_cli_finished = b'SiFT v0.7 K_cli_finished'
        self.label_srv_finished = b'SiFT v0.7 K_srv_finished'
        self.timeout = 10
        # --------- STATE ------------
        self.peer_socket = peer_socket

   # parses a message header and returns a dictionary containing the header fields
    def parse_msg_header(self, msg_hdr):
        parsed_msg_hdr, i = {}, 0
        parsed_msg_hdr['ver'], i = msg_hdr[i:i+self.size_msg_hdr_ver], i+self.size_msg_hdr_ver
        parsed_msg_hdr['typ'], i = msg_hdr[i:i+self.size_msg_hdr_typ], i+self.size_msg_hdr_typ
        parsed_msg_hdr['len'] = msg_hdr[i:i+self.size_msg_hdr_len]
        return parsed_msg_hdr

    # receives n bytes from the peer socket
    def receive_bytes(self, n):
        bytes_received = b''
        bytes_count = 0
        while bytes_count < n:
            try:
                chunk = self.peer_socket.recv(n-bytes_count)
            except:   # also catches the timeout
                raise SiFT_INIT_Error('Unable to receive via peer socket (timeout or broken connection)')
            if not chunk:
                raise SiFT_INIT_Error('Connection with peer is broken')
            bytes_received += chunk
            bytes_count += len(chunk)
        return bytes_received

    
    #(FI) it first reads the 8-byte header and checks that ver is `00 07`, that typ is the type of the one message expected at that point,
    # and that len is the fixed length of that type.
    def receive_msg(self, expected_type):
        self.peer_socket.settimeout(self.timeout)
        msg_hdr = self.receive_bytes(self.size_msg_hdr)
        parsed_msg_hdr = self.parse_msg_header(msg_hdr)

        # checks version
        if parsed_msg_hdr['ver'] != self.msg_hdr_ver:
            raise SiFT_INIT_Error('Incorrect version')

        # checks the type of one message
        if parsed_msg_hdr['typ'] != expected_type:
            raise SiFT_INIT_Error('Unexpected message type found in init message header')

        # makes sure len is fixed length
        msg_len = int.from_bytes(parsed_msg_hdr['len'], byteorder='big')
        if msg_len != self.msg_lens[expected_type]:
            raise SiFT_INIT_Error('Invalid message length found in init message header')
        msg_body = self.receive_bytes(msg_len - self.size_msg_hdr)

        # DEBUG
        if self.DEBUG:
            print('Init message received (' + str(msg_len) + '):')
            print('HDR (' + str(len(msg_hdr)) + '): ' + msg_hdr.hex())
            print('BDY (' + str(len(msg_body)) + '): ' + msg_body.hex())
            print('------------------------------------------')
        # DEBUG

        return msg_hdr, msg_body
    
    #sent bytes provided through the socket
    def send_bytes(self, bytes_to_send):
        try:
            self.peer_socket.sendall(bytes_to_send)
        except:
            raise SiFT_INIT_Error('Unable to send via peer socket')

    # builds and sends an Init message returns the complete message (header + body)
    def send_msg(self, msg_type, msg_body):
        # header = ver | typ | len   (len = length of the whole message)
        msg_len = self.msg_lens[msg_type].to_bytes(self.size_msg_hdr_len, byteorder='big')
        msg_hdr = self.msg_hdr_ver + msg_type + msg_len

        # DEBUG
        if self.DEBUG:
            print('Init message to send (' + str(len(msg_hdr) + len(msg_body)) + '):')
            print('HDR (' + str(len(msg_hdr)) + '): ' + msg_hdr.hex())
            print('BDY (' + str(len(msg_body)) + '): ' + msg_body.hex())
            print('------------------------------------------')
        # DEBUG

        self.send_bytes(msg_hdr + msg_body)
        return msg_hdr + msg_body



    #Graph starting in line 141 for the info in the building and parsing
    
    # client hello body = client_pk (32) | nonce_cli (32)
    def build_client_hello(self, client_hello_struct):
        return client_hello_struct['client_pk'] + client_hello_struct['nonce_cli']


    # server hello body = server_pk (32) | nonce_srv (32) | PK_srv (32) | signature (64)
    def parse_server_hello(self, server_hello_body):
        server_hello_struct, i = {}, 0
        server_hello_struct['server_pk'], i = server_hello_body[i:i+self.size_pub_key], i+self.size_pub_key
        server_hello_struct['nonce_srv'], i = server_hello_body[i:i+self.size_nonce], i+self.size_nonce
        server_hello_struct['PK_srv'], i = server_hello_body[i:i+self.size_pub_key], i+self.size_pub_key
        server_hello_struct['signature'] = server_hello_body[i:i+self.size_signature]
        return server_hello_struct



    # (FI): "The client reconstructs SigData from the ClientHello it sent (and not from any received data) 
    # and the first 104 bytes of the ServerHello it received, and verifies the signature with Ed25519-Verify and PK_srv."
    def signature_verification(self, PK_srv, client_hello, server_hello_unsigned, signature):
        sig_data = self.label_signature + client_hello + server_hello_unsigned
        try:
            pubkey = eddsa.import_public_key(PK_srv)
            verifier = eddsa.new(pubkey, 'rfc8032')
            verifier.verify(sig_data, signature)
        except ValueError:
            raise SiFT_INIT_Error('Server signature is invalid')


    # (FI): "only if the signature is correct, the client computes the fingerprint SHA-256(PK_srv), where the input is the raw 32-byte public key, 
    # displays it to the user as 64 hexadecimal characters"
    def fingerprint(self, PK_srv):
        hash_fn = SHA256.new()
        hash_fn.update(PK_srv)
        return hash_fn.hexdigest()


    # (FI): "Both parties compute the shared secret SS from their own ephemeral private key and the ephemeral public key of the other part"
    def compute_shared_secret(self, sk_cli, server_pk):
        try:
            server_pk_key = import_x25519_public_key(server_pk)
            ss = key_agreement(eph_priv=sk_cli, eph_pub=server_pk_key, kdf=lambda x: x)
        except ValueError:
            raise SiFT_INIT_Error('Invalid X25519 public key received')

        if ss == bytes(len(ss)):
            raise SiFT_INIT_Error('Shared secret is all zero')
        return ss


    # (FI): "The transcript hash H is computed as follows: H = SHA-256(ASCII("SiFT v0.7 transcript") || ClientHello || ServerHello)""
    def compute_transcript_hash(self, client_hello, server_hello):
        hash_fn = SHA256.new()
        hash_fn.update(self.label_transcript)
        hash_fn.update(client_hello)
        hash_fn.update(server_hello)
        return hash_fn.digest()


    #(FI): A pseudorandom key PRK is computed from it with HKDF-Extract, using H as the salt. 
    # Then four independent 32-byte keys are derived from PRK with HKDF-Expand, using different info strings -- Look at line 206->
    def derive_keys(self, ss, transcript_hash):
        keys = {}
        keys['K_cli_to_srv'] =   HKDF(ss, self.size_key, transcript_hash, SHA256, context=self.label_cli_to_srv)
        keys['K_srv_to_cli'] =   HKDF(ss, self.size_key, transcript_hash, SHA256, context=self.label_srv_to_cli)
        keys['K_cli_finished'] = HKDF(ss, self.size_key, transcript_hash, SHA256, context=self.label_cli_finished)
        keys['K_srv_finished'] = HKDF(ss, self.size_key, transcript_hash, SHA256, context=self.label_srv_finished)
        return keys


    # Checks key and same handshake
    def compute_finished(self, key, transcript_hash):
        mac_fn = HMAC.new(key, digestmod=SHA256)
        mac_fn.update(transcript_hash)
        return mac_fn.digest()


    def handle_init_client(self, accept_key):
        # 1. client hello: new X25519 key pair + 32-byte random nonce -- line 162
        sk_cli = ECC.generate(curve='Curve25519')
        client_hello_struct = {}
        client_hello_struct['client_pk'] = sk_cli.public_key().export_key(format='raw')
        client_hello_struct['nonce_cli'] = get_random_bytes(self.size_nonce)

        try:
            client_hello = self.send_msg(self.type_client_hello, self.build_client_hello(client_hello_struct))
        except SiFT_INIT_Error as e:
            raise SiFT_INIT_Error('Unable to send client hello --> ' + e.err_msg)
        

        # 2. server hello
        try:
            msg_hdr, msg_body = self.receive_msg(self.type_server_hello)
        except SiFT_INIT_Error as e:
            raise SiFT_INIT_Error('Unable to receive server hello response --> ' + e.err_msg)
        
        server_hello = msg_hdr + msg_body
        server_hello_struct = self.parse_server_hello(msg_body)

        # 3. server verification: signature first, and only then ask the user
        server_hello_unsigned = server_hello[:-self.size_signature]   # first 104 bytes
        self.signature_verification(server_hello_struct['PK_srv'], client_hello, server_hello_unsigned, server_hello_struct['signature'])

        # TODO accept/reject the given key
        
        if accept_key(self.fingerprint(server_hello_struct['PK_srv'])) != True:
            raise SiFT_INIT_Error('Server key was rejected by the user')

        # 4. shared secret
        ss = self.compute_shared_secret(sk_cli, server_hello_struct['server_pk'])

        # 5. key derivation
        transcript_hash = self.compute_transcript_hash(client_hello, server_hello)
        keys = self.derive_keys(ss, transcript_hash)
        del sk_cli, ss   # Spec line 229: ephemeral secrets are discarded

        # 6. client finished
        client_finished = self.compute_finished(keys['K_cli_finished'], transcript_hash)
        try:
            self.send_msg(self.type_client_finished, client_finished)
        except SiFT_INIT_Error as e:
            raise SiFT_INIT_Error('Unable to send client finished --> ' + e.err_msg)
        

        # 8. completion: check the server finished value (Spec line 183, constant-time comparison)
        try:
            msg_hdr, msg_body = self.receive_msg(self.type_server_finished)
        except SiFT_INIT_Error as e:
            raise SiFT_INIT_Error('Unable to receive server finished response --> ' + e.err_msg)
        
        expected_server_finished = self.compute_finished(keys['K_srv_finished'], transcript_hash)
        if not hmac.compare_digest(msg_body, expected_server_finished):
            raise SiFT_INIT_Error('Server finished value is invalid')

        self.peer_socket.settimeout(None)   # back to normal for MTP
        return keys['K_cli_to_srv'], keys['K_srv_to_cli']

    def derive_keys_server(self, sk_eph, client_pk_raw, client_hello_msg, server_hello_msg):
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
        try:
            # type, body, hdr+body
            # msg_type, payload, client_hello_msg
            msg_hdr, msg_body = self.receive_msg(self.type_client_hello)
        except SiFT_INIT_Error as e:
            raise SiFT_INIT_Error('Unable to receive client hello --> ' + e.err_msg)
        
        client_hello_msg = msg_hdr + msg_body
        client_pk_raw = msg_body[:32]

        sk_eph = ECC.generate(curve='Curve25519')
        server_pk = sk_eph.public_key().export_key(format='raw')
        nonce_srv = get_random_bytes(32)
        PK_srv = sk_srv.public_key().export_key(format='raw')

        unsigned_body = server_pk + nonce_srv + PK_srv                  # 96 bytes
        unsigned_hdr = self.msg_hdr_ver + self.type_server_hello + (168).to_bytes(4, 'big')
        sig_data = b'SiFT v0.7' + client_hello_msg + unsigned_hdr + unsigned_body   # 185 bytes
        signature = eddsa.new(sk_srv, 'rfc8032').sign(sig_data)         # 64 bytes

        try:
            server_hello_msg = self.send_msg(self.type_server_hello, unsigned_body + signature)
        except SiFT_INIT_Error as e:
            raise SiFT_INIT_Error('Unable to send sever hello --> ' + e.err_msg)

        keys, H = self.derive_keys_server(sk_eph, client_pk_raw, client_hello_msg, server_hello_msg)

        try:
            msg_hdr, payload = self.receive_msg(self.type_client_finished)
        except SiFT_INIT_Error as e:
            raise SiFT_INIT_Error('Unable to receive client finished --> ' + e.err_msg)

        expected = hmac.new(keys['cli_finished'], H, hashlib.sha256).digest()
        if not hmac.compare_digest(payload, expected):
            raise SiFT_INIT_Error('Key confirmation failed (client finished is wrong)')

        try:
            self.send_msg(self.type_server_finished,
                                  hmac.new(keys['srv_finished'], H, hashlib.sha256).digest())
        except SiFT_INIT_Error as e:
            raise SiFT_INIT_Error('Unable to send server finished --> ' + e.err_msg)

        return keys['cli_to_srv'], keys['srv_to_cli']