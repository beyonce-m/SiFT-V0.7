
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