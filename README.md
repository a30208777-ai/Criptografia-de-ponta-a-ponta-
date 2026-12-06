# Criptografia-de-ponta-a-ponta-
This is a code that allows the use of encryption; otherwise, all data is encrypted and sent to our databases where only two people (the company and the user) can use it Key 

## e2ee.py
Sem RSA. Fluxo: X25519 (chave efêmera) → HKDF-SHA512 → embaralhamento de bytes
com chave própria → AES-256-GCM → ChaCha20-Poly1305 → AES-256-GCM-SIV (chaves independentes).
`python3 e2ee.py keygen ana | enc ana.pub < msg > c | dec ana.key < c | test`
Requer `pip install cryptography`.
