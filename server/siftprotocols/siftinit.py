
# __Client hello__: After establishing the TCP connection, the client generates an ephemeral X25519 key pair (sk_cli, client_pk) and a fresh 32-byte random nonce_cli, and sends the init_client_hello message.
# client generates ephemeral key pair
# client generates 32-byte nonce
# client sends Client hello

# __Server hello__: When the server receives the init_client_hello message, it generates an ephemeral X25519 key pair (sk_srv, server_pk) and a fresh 32-byte random nonce_srv, computes the signature as specified below, and sends the init_server_hello message.
# Server receives Client hello
# generates ephemeral key pair
# generates fresh 32-byte nonce
# computes signature, signing with static private key
# 

from Crypto.PublicKey import ECC
from Crypto.Random import get_random_bytes
from Crypto.Hash import SHA256
from Crypto.Signature import eddsa

# from siftprotocols.siftmtp import SiFT_MTP, SiFT_MTP_Error

class SiFT_INIT_Error(Exception):
    def __init__(self, err_msg):
        self.err_msg = err_msg

class SiFT_INIT:
    def __init__(self):
        self.version_major = 0
        self.version_minor = 7
        self.msg_hdr_ver = b'\x00\x07'
        self.size_msg_hdr = 8
        self.size_msg_hdr_ver = 2
        self.size_msg_hdr_typ = 2
        self.size_msg_hdr_len = 2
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
            msg_type, payload = self.receive_msg()
        except  SiFT_INIT_Error as e:
            raise SiFT_INIT_Error('Unable to receive server hello --> ' + e.err_msg)

        if msg_type != self.type_init_server_hello:
            raise SiFT_INIT_Error('Server hello expected, but received something else')

        return self.parse_server_hello(payload)

    #TODO
    #3. __Server verification__: 
    # client receives the init_server_hello message, 
    # verifies the signature with the received PK_srv.
    #  Only if the signature is correct, the client computes the PK_srv 
    # Edit: they used SHA-256 for PK_srv

    def signature_verification(self, pk_srv_raw, signed_data, signature):
        PK_srv = SHA256.new(pk_srv_raw).hexdigest()


  
    
    def server_hello(self, sk_srv):
        try:
            msg_type, payload = self.receive_msg()
        except  SiFT_INIT_Error as e:
            raise SiFT_INIT_Error('Unable to receive client hello --> ' + e.err_msg)

        if msg_type != self.type_init_client_hello:
            raise SiFT_INIT_Error('Client hello expected, but received something else')

        client_pk_raw, nonce_cli = self.parse_client_hello(payload)
        # build the server hello per the spec, then send it with
        # self.mtp.send_msg(self.mtp.type_init_server_hello, ...)
        return client_pk_raw, nonce_cli

#TODO 4. __Shared secret__:
#  Both parties compute the shared secret SS 
# from their own ephemeral private key and the
#  ephemeral public key of the other party:

	# ```
	# SS = X25519(sk_cli, server_pk)    (client)
	# SS = X25519(sk_srv, client_pk)    (server)
	# ```
	
