# -------------------------------
# RSA Decryption (pure Python + flag extraction)
# -------------------------------

def clean_hex(hex_lines):
    hex_str = "".join(hex_lines.split()).replace(":", "")
    return int(hex_str, 16)

# ------------------------------------
# STEP 1: Paste OpenSSL output here
# ------------------------------------
modulus_hex = """
00:ee:c2:47:18:0c:87:09:02:e2:cf:09:37:f4:77:
85:b3:7c:49:24:64:59:21:db:a2:ab:1f:2f:09:93:
9d:f9:50:6a:20:bb:ec:09:09:4e:4e:f7:b6:ac:d1:
f6:f9:1f:e0:4a:fd:9e:e1:78:fd:ed:d5:da:e8:14:
28:27:f1:bb:6b:a6:3a:5d:d3:76:cc:10:51:e0:21:
cf:89:bb:49:9f:80:76:ec:0f:3e:e0:6e:64:7a:c3:
3a:b1:76:47:d8:27:58:07:e9:43:b5:4f:90:4d:14:
19:a8:de:30:18:ff:fd:09:04:10:90:03:40:49:3e:
0c:f9:4f:8c:22:a9:74:61:1d
"""

private_exponent_hex = """
59:1d:40:45:d4:9f:2e:18:da:a8:e5:ca:f1:bf:0e:
b3:30:47:68:82:df:d5:c8:51:8d:c7:44:da:31:33:
bc:53:6c:59:2d:6a:ea:f0:83:3e:ec:2c:4d:92:cc:
b8:ad:52:1d:0b:4e:9a:df:7a:ff:a3:5b:62:55:eb:
ab:05:09:ab:6a:ad:ed:72:9f:4a:9a:20:f9:fd:b7:
46:2c:38:5d:34:be:a6:48:2d:20:3c:e1:8b:f5:ed:
04:1c:7b:82:9f:44:f4:83:5a:70:f4:2f:93:a1:59:
c8:56:4f:be:8f:ff:4d:97:7a:f3:f9:62:d4:98:6d:
e2:d8:c4:95:a4:33:d4:ad
"""

# -------------------------------
# STEP 2: Convert to integers
# -------------------------------
n = clean_hex(modulus_hex)
d = clean_hex(private_exponent_hex)

# -------------------------------
# STEP 3: Read binary ciphertext
# -------------------------------
with open("cipher", "rb") as f:
    c_bytes = f.read()
c = int.from_bytes(c_bytes, byteorder='big')

# -------------------------------
# STEP 4: RSA Decrypt
# -------------------------------
m = pow(c, d, n)
msg_bytes = m.to_bytes((m.bit_length() + 7) // 8, 'big')

# -------------------------------
# STEP 5: Remove PKCS#1 v1.5 padding if present
# -------------------------------
if msg_bytes[0:2] == b'\x00\x02':
    sep_index = msg_bytes.find(b'\x00', 2)
    if sep_index != -1:
        msg_bytes = msg_bytes[sep_index+1:]

# -------------------------------
# STEP 6: Extract flag only
# -------------------------------
text = msg_bytes.decode(errors='ignore')
start = text.find("flag{")
end = text.find("}", start)
if start != -1 and end != -1:
    flag = text[start:end+1]
    print("Extracted flag:", flag)
    
    # Write flag to file
    with open("decrypted.txt", "w") as f:
        f.write(flag)
else:
    print("Flag not found")
    with open("decrypted.txt", "wb") as f:
        f.write(msg_bytes)

print("Decryption complete. Output written to 'decrypted.txt'")

