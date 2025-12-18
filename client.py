# python3 client.py 
# requests talk to Flask server 
# json convert python dicts <-> JSON string 
# base64 convert bytes <-> strings 
import requests, json, base64       

# encrypt/decrypt AES session key 
from Crypto.PublicKey import RSA 
from Crypto.Cipher import PKCS1_OAEP, AES 

# integrity check for tamper detection 
from Crypto.Hash import HMAC, SHA256
# create secure random AES keys + IVs 
from Crypto.Random import get_random_bytes
# timestamp 
from datetime import datetime 
from hmac import compare_digest

SERVER = "http://localhost:3000"

#------Base64 helpers
# encryption outputs bytes, but JSON can only send text so
# Base64 converts bytes <-> stirng 
def b64e(b):
    return base64.b64encode(b).decode()

def b64d(s):
    return base64.b64decode(s.encode())


#------AES encrypt/decrypt (CBC + padding)
# AES encrypts the message 
def aes_encrypt(key, iv, plaintext):
    cipher = AES.new(key, AES.MODE_CBC, iv)
    pad = 16 - (len(plaintext) % 16)
    padded = plaintext + bytes([pad]) * pad
    return cipher.encrypt(padded)

def aes_decrypt(key, iv, ciphertext):
    cipher = AES.new(key, AES.MODE_CBC, iv)
    padded = cipher.decrypt(ciphertext)

    pad = padded[-1]
    if pad < 1 or pad > 16:
        raise ValueError("Bad padding")
    return padded[:-pad]


#------HMAC functions
# detect tampering. If ciphertext/iv/key filed is changed, HMAC won't match 
def compute_hmac(key, encKeyB64, ivB64, ctB64):
    data = f"{encKeyB64}.{ivB64}.{ctB64}".encode()
    h = HMAC.new(key, digestmod=SHA256)
    h.update(data)
    return h.digest()

#------Client setup 
# create client identity (RSA key pair) and prepare the public key to send 
while True:
    username = input("Username: ").strip()
    if username:
        break
    print("Username cannot be empty.")

client_key = RSA.generate(2048)  # client private key (keep local)
client_pub_pem = client_key.publickey().export_key().decode()  # public key (send to server)

#------Register client with the server 
# tells server the username and public key associated with it 

reg = requests.post(f"{SERVER}/register", json={
    "username": username,
    "publicKeyPem": client_pub_pem
})
reg.raise_for_status()


#------Fetch server public key 
# client needs server's public key so it can encrypt the AES session key 
pk = requests.get(f"{SERVER}/public-key")
pk.raise_for_status()
server_pub = RSA.import_key(pk.json()["publicKeyPem"])


#------Main command loop 
# runs until user picks to quit 
while True:
    cmd = input("\n(send / inbox / quit): ").strip().lower()

    #send command. runs until the message is sent 
    if cmd == "send":
        to = input("To: ").strip()
        msg = input("Message: ").strip()
        
        #input validations 
        if not to:
            print("Recipient cannot be empty.")
            continue
        if not msg:
            print("Message cannot be empty.")
            continue
        
        #build message payload 
        #Creates a structured message
        payload = {
            "from": username,
            "to": to,
            "student": {
                "id": "123456",
                "name": "Student Name"
            },
            "message": msg,
            "timestamp": datetime.now().isoformat()
        }
        #Converts the dictionary into bytes for encryption
        plaintext = json.dumps(payload).encode()
        
        #encrypts the message AES 
        #generates a random AES-256 key and IV
        #encrypts the message using AES-CBC
        aes_key = get_random_bytes(32)
        iv = get_random_bytes(16)
        ct = aes_encrypt(aes_key, iv, plaintext)

        #Protect AES key 
        #Encrypts the AES key using the server’s public RSA key
        enc_key = PKCS1_OAEP.new(server_pub, hashAlgo=SHA256).encrypt(aes_key)

        #prepare data for network transmission
        #convert encypted data to base64 string 
        encKeyB64 = b64e(enc_key)
        ivB64 = b64e(iv)
        ctB64 = b64e(ct)
        #generate hmac to detect tampering 
        hmacB64 = b64e(compute_hmac(aes_key, encKeyB64, ivB64, ctB64))
        

        #send to server 
        try:
            #sends encrypted message to server 
            r = requests.post(f"{SERVER}/send", json={
                "from": username,
                "to": to,
                "encKeyB64": encKeyB64,
                "ivB64": ivB64,
                "ciphertextB64": ctB64,
                "hmacB64": hmacB64
            })
            r.raise_for_status()
            resp = r.json()

            if resp.get("ok"):
                print("Message sent.")
            else:
                print(resp.get("error", "Failed to send message."))
        
        #handles not registered recipients 
        except requests.exceptions.HTTPError:
            # Server responded with an error
            try:
                err = r.json().get("error", "User is not registered.")
            except Exception:
                err = "User is not registered."
            print(err)

        #handles server errors 
        except requests.exceptions.RequestException as e:
            # Network or connection error
            print("Could not send message.")
            print("Reason:", str(e))

    
    # message receiving 
    elif cmd == "inbox":
        try:
            #request inbox from server  
            response = requests.get(f"{SERVER}/inbox", params={"user": username}, timeout=5)
            response.raise_for_status()
            data = response.json()

            msgs = data.get("messages", [])

            #handles empty imbox 
            if not msgs:
                print("\nNo new messages.")
                continue

            # message processing 
            for m in msgs:
                # 1) Decrypt AES session key
                # usese client private RSA key 
                aes_key = PKCS1_OAEP.new(client_key, hashAlgo=SHA256).decrypt(
                    b64d(m["encKeyB64"])
                )

                # 2) Verify HMAC
                expected_h = compute_hmac(
                    aes_key,
                    m["encKeyB64"],
                    m["ivB64"],
                    m["ciphertextB64"]
                )
                # rejects the message if altered 
                if not compare_digest(expected_h, b64d(m["hmacB64"])):
                    print("\n--- Tampered Message ---")
                    print("Integrity check failed (HMAC mismatch).")
                    print("------------------------")
                    continue

                # 3) AES decrypt message
                plaintext = aes_decrypt(
                    aes_key,
                    b64d(m["ivB64"]),
                    b64d(m["ciphertextB64"])
                )

                payload = json.loads(plaintext)

                # 4) Print
                print("\n--- New Message ---")
                print(f"From: {payload.get('from')}")
                print(payload.get("message"))
                print("-------------------")

        #handles errors in inbox
        except Exception as e:
            print("\nCould not retrieve inbox.")
            print("Reason:", str(e))

    elif cmd == "quit":
        break


