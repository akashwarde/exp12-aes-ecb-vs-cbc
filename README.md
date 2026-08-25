# Experiment 12 — AES Security Analysis: ECB vs CBC

## Aim
To implement AES using ECB and CBC modes, perform encryption and decryption, and analyze repeated plaintext patterns by comparing ciphertext blocks.

## Requirements
- Python 3.x
- Visual Studio Code
- Python extension for VS Code
- PyCryptodome

## Installation
```bash
python -m pip install -r requirements.txt
```

## Run
```bash
python exp12.py
```

## What the program does
1. Uses AES-128 with a 16-byte key.
2. Uses repeated plaintext.
3. Applies PKCS#7 padding.
4. Encrypts/decrypts using ECB.
5. Displays ECB ciphertext blocks and total/unique counts.
6. Generates a random 16-byte IV.
7. Encrypts/decrypts using CBC.
8. Displays the CBC IV, ciphertext blocks, and total/unique counts.
9. Performs security analysis.
10. Verifies both decryptions.

## Repository Structure
```text
exp12-aes-ecb-vs-cbc/
├── exp12.py
├── requirements.txt
├── .gitignore
├── README.md
└── docs/
    └── exp12.pdf
```

## Notes
CBC output changes between runs because the IV is randomly generated. The actual number of repeated ECB blocks depends on plaintext alignment with AES's 16-byte block boundaries.

## Conclusion
ECB encrypts blocks independently and can reveal repeated-block patterns. CBC uses chaining and an Initialization Vector (IV), making repeated plaintext patterns less directly visible.
