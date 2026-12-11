**Team One Design Analysis, By Team Three**

**Discussion with Design Team:**
When talking with the design team, we discussed the choice to create a new message transfer system running directly on TCP, with its expanded header and strict message body lengths, which was intended to prevent any pre-access to the MTP. We also discussed the freshness ensured by the Client Hello and Server Hello, which aids the verification of the validity of the fingerprint and the verification of a trusted server.

**Security Analysis**
The protocol succeeds in regards to its primary goal, the creation of a shared secret known only between the two parties, and the successful derivation of keys from this shared secret that can then be used for future MTP messages. As the protocol uses eliptic curve cryptography, this ensures that only the two parties can compute the shared secret, as as per the protocol, both sides then derive their identical keys. 
This protocol prevents man-in-the-middle attacks effectively. Firstly, as the entire client hello message is passed to the signature, which includes the session's unique nonce, and this signature is then verified, this verifies the freshness of the signature, as this session's data and its data alone is being signed--preventing reuse of old signatures--and also then verifies the server's identity via its ability to sign fresh data--proving that the real server is there and responding. Thus, it succeeds on server authetification as well, particularly as the client is given the opportunity to approve or disapprove the server's signed public key hash.
Integrity is also protected, as the information in the Client Hello and Server Hello is then relied upon for all further derivations; both parties can only share keys if they have receieved the same Hello messages, and this is confirmed in the Finished messages.
This protocol also provides forward security with its use of per-session ephemeral keys.
Finally, secure cryptographic algorithms are implemented throughout to achieve the above security guarantees.

**Specification Evaluation**
Overall, we were satisfied with the quality of this specification; the documentation was very detailed, and the diagrams were well-designed. Whenever questions arose, their answer could be found in the documentation.