from Crypto.PublicKey import ECC
from Crypto.Random import get_random_bytes
from Crypto.Hash import SHA256
from Crypto.Signature import eddsa

from siftprotocols.siftmtp import SiFT_MTP, SiFT_MTP_Error

class SiFT_INIT_Error(Exception):
    def __init__(self, err_msg):
        self.err_msg = err_msg

class SiFT_INIT:
    def __init__(self, mtp):
        self.mtp = mtp
        self.size_pk = 32
        self.size_nonce = 32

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
            self.mtp.send_msg(self.mtp.type_init_client_hello, payload)
        except SiFT_MTP_Error as e:
            raise SiFT_INIT_Error('Unable to send client hello --> ' + e.err_msg)

        return sk_cli, nonce_cli

    def receive_server_hello(self):
        try:
            msg_type, payload = self.mtp.receive_msg()
        except  SiFT_MTP_Error as e:
            raise SiFT_INIT_Error('Unable to receive server hello --> ' + e.err_msg)

        if msg_type != self.mtp.type_init_server_hello:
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
            msg_type, payload = self.mtp.receive_msg()
        except  SiFT_MTP_Error as e:
            raise SiFT_INIT_Error('Unable to receive client hello --> ' + e.err_msg)

        if msg_type != self.mtp.type_init_client_hello:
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
	
