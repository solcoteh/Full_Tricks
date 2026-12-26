# ssh-Attack-with-id_rsa

**Repository:** [solcoteh/ssh-Attack-with-id_rsa](https://github.com/solcoteh/ssh-Attack-with-id_rsa)

## Overview

`ssh-Attack-with-id_rsa` is a Python script that tests a single `id_rsa` private key against a list of SSH usernames on a target host. It is useful in authorized engagements where a leaked or recovered private key is available and the associated username is unknown.

It is a key-based login tester (username enumeration / key reuse check), not a password brute-forcer.

## What It Does

1. Asks for the target IP address and the path to a username list (one name per line).
2. Asks for the path to the `id_rsa` private key and an optional passphrase.
3. Attempts an SSH connection with `paramiko` for each username using that key.
4. Stops at the first successful login and prints the matching username.

## Usage

```bash
pip install paramiko
python3 ssh-Attack-with-id_rsa.py
```

```text
Please enter your IP address: 192.168.1.10
Please enter the path to your file with usernames: usernames.txt
Please enter the path to your id_rsa file: id_rsa
Enter passphrase (if any, leave blank if none):
```

Output on success:

```text
Successful SSH connection as user: admin
```

## Notes

- Accepts unknown host keys automatically (`AutoAddPolicy`).
- Requires authorization on the target host; use only in labs, CTFs, or scoped penetration tests.

## Related Notes

- [Full_Trick.md](../General/Full_Trick.md) — SSH usage, port forwarding, and enumeration
- [Password-Attacks.md](../Password-Attacks/Password-Attacks.md) — SSH and service authentication attacks
