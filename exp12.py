from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad


def aes_ecb_encrypt(plaintext, key):
    cipher = AES.new(key, AES.MODE_ECB)
    padded_text = pad(plaintext.encode(), AES.block_size)
    return cipher.encrypt(padded_text)


def aes_ecb_decrypt(ciphertext, key):
    cipher = AES.new(key, AES.MODE_ECB)
    decrypted = cipher.decrypt(ciphertext)
    return unpad(decrypted, AES.block_size).decode()


def aes_cbc_encrypt(plaintext, key):
    iv = get_random_bytes(AES.block_size)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    padded_text = pad(plaintext.encode(), AES.block_size)
    ciphertext = cipher.encrypt(padded_text)
    return iv, ciphertext


def aes_cbc_decrypt(iv, ciphertext, key):
    cipher = AES.new(key, AES.MODE_CBC, iv)
    decrypted = cipher.decrypt(ciphertext)
    return unpad(decrypted, AES.block_size).decode()


def display_blocks(ciphertext):
    blocks = []
    for i in range(0, len(ciphertext), AES.block_size):
        block = ciphertext[i:i + AES.block_size]
        blocks.append(block)
        print(f"Block {i // AES.block_size + 1}: {block.hex()}")
    return blocks


print("=" * 70)
print("AES SECURITY ANALYSIS: ECB vs CBC")
print("=" * 70)

key = b"0123456789ABCDEF"

plaintext = (
    "TEMP=30C;TEMP=30C;TEMP=30C;"
    "TEMP=30C;TEMP=30C;TEMP=30C;"
)

print("\nOriginal Plaintext:")
print(plaintext)

print("\n" + "-" * 70)
print("AES-ECB ENCRYPTION")
print("-" * 70)

ecb_ciphertext = aes_ecb_encrypt(plaintext, key)

print("\nECB Ciphertext:")
print(ecb_ciphertext.hex())

ecb_decrypted = aes_ecb_decrypt(ecb_ciphertext, key)

print("\nECB Decrypted Plaintext:")
print(ecb_decrypted)

print("\nECB Ciphertext Blocks:")
ecb_blocks = display_blocks(ecb_ciphertext)

print("\nTotal ECB Blocks:", len(ecb_blocks))
print("Unique ECB Blocks:", len(set(ecb_blocks)))

print("\n" + "-" * 70)
print("AES-CBC ENCRYPTION")
print("-" * 70)

cbc_iv, cbc_ciphertext = aes_cbc_encrypt(plaintext, key)

print("\nCBC Initialization Vector (IV):")
print(cbc_iv.hex())

print("\nCBC Ciphertext:")
print(cbc_ciphertext.hex())

cbc_decrypted = aes_cbc_decrypt(cbc_iv, cbc_ciphertext, key)

print("\nCBC Decrypted Plaintext:")
print(cbc_decrypted)

print("\nCBC Ciphertext Blocks:")
cbc_blocks = display_blocks(cbc_ciphertext)

print("\nTotal CBC Blocks:", len(cbc_blocks))
print("Unique CBC Blocks:", len(set(cbc_blocks)))

print("\n" + "=" * 70)
print("SECURITY ANALYSIS")
print("=" * 70)

if len(set(ecb_blocks)) < len(ecb_blocks):
    print("\nECB Observation:")
    print("Repeated ciphertext blocks are present.")
    print("This can reveal patterns in the plaintext.")
else:
    print("\nECB Observation:")
    print("No repeated ciphertext blocks were observed.")

if len(set(cbc_blocks)) == len(cbc_blocks):
    print("\nCBC Observation:")
    print("Ciphertext blocks are different.")
    print("The repeated plaintext pattern is hidden.")
else:
    print("\nCBC Observation:")
    print("Repeated ciphertext blocks were observed.")

print("\n" + "=" * 70)
print("DECRYPTION VERIFICATION")
print("=" * 70)

print("\nECB: Decryption successful." if ecb_decrypted == plaintext else "\nECB: Decryption failed.")
print("CBC: Decryption successful." if cbc_decrypted == plaintext else "CBC: Decryption failed.")

print("\n" + "=" * 70)
print("CONCLUSION")
print("=" * 70)

print("""
AES successfully encrypted and decrypted the given plaintext.

ECB mode can reveal patterns because identical plaintext
blocks are encrypted independently.

CBC mode uses an Initialization Vector (IV) and chaining,
which prevents the same plaintext pattern from directly
producing the same ciphertext pattern.

Therefore, the experiment demonstrates that the choice of
block cipher mode is an important part of cryptographic
system design.
""")
