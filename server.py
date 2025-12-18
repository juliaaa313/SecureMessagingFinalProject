#--------Falsk app + imports 

# Flask gives endpoints like /public-key, /register, /send, /inbox 
from flask import Flask, request, jsonify  

# RSA + OAEP is for encrypting/decrypting the AES session key 
# AES - CBC encrypts the message bytes
from Crypto.PublicKey import RSA            
from Crypto.Cipher import PKCS1_OAEP, AES

# HMAC - SHA256 ensures integrity 
from Crypto.Hash import HMAC, SHA256
from Crypto.Random import get_random_bytes  

# base64 allows safe bytes sending as JSON string 
import base64
import json
app = Flask(__name__)


#--------Server RSA keypair (created once when server starts)

# New RSA key pair for the server (private and public)
server_key = RSA.generate(2048) # 2048 - key size 

# Takes public key from the key pair and converts it into a text format (PEM) 
# .decode() turns raw bytes into readable string 
server_public_pem = server_key.publickey().export_key().decode()


#--------In memory database 

clients = {}    # stores who is registeres and their public key 
inboxes = {}    # stores delivered messages (still encrypted) until the user pulls them 


#--------Helpers 

def b64e(b: bytes) -> str:
    # Converts raw bytes into a Base 64  string so it can be safely sent or stored 
    return base64.b64encode(b).decode()

def b64d(s:str) -> bytes:
    # Converts a Base 64 string back into the original raw bytes 
    return base64.b64decode(s.encode())

def aes_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    # Encrypts data using AES in CBC mode 
    # Adds PKCS#7 padding so the data fits AES block size (16 bytes) 
    cipher = AES.new(key, AES.MODE_CBC, iv)
    pad = 16 - (len(plaintext) % 16) 
    padded = plaintext + bytes([pad]) * pad 
    return cipher.encrypt(padded)

def aes_decrypt (key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    # Decrypts AES-CBC encrypted data
    # Removes PKCS#7 padding to recover the original plaintext 
    cipher = AES.new(key, AES.MODE_CBC, iv)
    padded = cipher.decrypt(ciphertext)
    pad = padded[-1]
    return padded[:-pad]

def compute_hmac(key: bytes, encKeyB64: str, ivB64: str, ctB64: str) -> bytes:
    # Generates an HMAC-SHA256 value to verify message integrity 
    # Ensures the encrypted kry, IV, and ciphertext were not altered 
    data = f"{encKeyB64}.{ivB64}.{ctB64}".encode()
    h = HMAC.new(key, digestmod=SHA256)
    h.update(data)
    return h.digest()

#--------Route: clients fetch the public key 

@app.get("/public-key") 

# Allows clinets to fetch the server's RSA public key
def public_key():
    return jsonify({"publicKeyPem": server_public_pem})

#--------Route: register a client username + public key 

@app.post("/register")

# Lets server know how to encrypt messages for the user using public key 
def register():
    data = request.json
    
    username = (data.get("username") or "").strip()
    pub_pem = data["publicKeyPem"]

    if not username or not pub_pem:
        return jsonify({"ok": False, "error": "Missing username/publicKeyPem"}), 400

    clients[username] = pub_pem
    inboxes.setdefault(username, [])

    print(f"Registered: {username}")
    return jsonify({"ok": True})

#--------Route: send message (decrypt from sender -> re-encrypt for recipient)

@app.post("/send")
def send():
    data = request.json 

    # 1) Decrypt AES session key using server private key 
    enc_key_bytes = b64d(data["encKeyB64"])
    aes_key = PKCS1_OAEP.new(server_key, hashAlgo=SHA256).decrypt(enc_key_bytes)

    # 2) Verify HMAC (integrity check)
    expected = compute_hmac(
        aes_key, 
        data["encKeyB64"],
        data["ivB64"],
        data["ciphertextB64"],
    )
    if expected != b64d(data["hmacB64"]):
        return jsonify({"ok": False, "error": "HMAC failed"}), 401
    
    # 3) AES decrypt the plaintext message bytes 
    plaintext_bytes = aes_decrypt(
        aes_key, 
        b64d(data["ivB64"]),
        b64d(data["ciphertextB64"]),
    )

    # 4) Parse message JSON for routing 
    message = json.loads(plaintext_bytes.decode())
    sender = message.get("from")
    recipient = message.get("to")

    print(f"Decrypted message: {sender} -> {recipient} at {message.get('timestamp')}")

    if recipient not in clients:
        return jsonify({"ok": False, "error": "Recipient not registered"}), 404
    
    inboxes.setdefault(recipient, [])   #ensure inbox exists 
    
    # 5) Re-encrypt for recipient (new AES key + new IV)
    new_key = get_random_bytes(32)
    new_iv = get_random_bytes(16)
    new_ct = aes_encrypt(new_key, new_iv, plaintext_bytes)

    # 6) Encrypt new AES key to recipient's RSA public key 
    rec_pub = RSA.import_key(clients[recipient])
    enc_new_key = PKCS1_OAEP.new(rec_pub, hashAlgo=SHA256).encrypt(new_key)

    encKeyB64 = b64e(enc_new_key)
    ivB64 = b64e(new_iv)
    ctB64 = b64e(new_ct)
    hmacB64 = b64e(compute_hmac(new_key, encKeyB64, ivB64, ctB64))

    # 7) Store in recipient inbox 
    inboxes[recipient].append({
        "encKeyB64": encKeyB64,
        "ivB64": ivB64,
        "ciphertextB64": ctB64,
        "hmacB64": hmacB64,
    })
    return jsonify({"ok": True})

#--------Route: inbox pull
@app.get("/inbox")
def inbox():
    user = request.args.get("user")
    msgs = inboxes.get(user,[])
    inboxes[user] = []  #clear after pulling
    return jsonify({"ok": True, "messages": msgs})


#--------Run 
if __name__ == "__main__":
    app.run(port=3000)

