# multibit-export

Get your private keys out of old **MultiBit Classic** wallet files without running MultiBit or Java.

One Python file. No dependencies, no network access, and it never writes to disk. You need your
wallet file and its password. It cannot recover a forgotten password.

| File | Supported |
|---|---|
| `*.wallet` (encrypted or not) | Yes |
| `*.wallet.cipher` (encrypted backup) | Yes |
| `*.key` (exported keys, encrypted or not) | Yes |
| MultiBit **HD** (`mbhd.wallet.aes`) | No, use its wallet words instead |
| Very old pre-protobuf `.wallet` files | No |

## Before you start

- Anyone who sees a private key can take the coins. Never paste one into a website, chat, email or
  "recovery service". Nobody helping you with this tool needs your key, password or wallet file.
- Work on a **copy** of your wallet files and keep the originals.
- The script is short. Read it, or have someone you trust read it. For the most safety, run it offline.

## Use

Needs Python 3.8 or later. The Python built into macOS will not work because it lacks scrypt; install one
from [python.org](https://www.python.org/downloads/) or Homebrew.

1. List the addresses. No password needed:

   ```
   python3 -I multibit_export.py /path/to/wallet-or-folder
   ```

   Look the addresses up on a block explorer. If they are empty, you can stop here.
   The balance the script prints is from when the file was last saved, not today's.

2. Test your password. This prints no keys:

   ```
   python3 -I multibit_export.py /path/to/wallet-or-folder --check
   ```

   Each key is checked against its stored public key, so `UNLOCKED` means it really works.
   `.key` and `.cipher` files may have a different password from the wallet.

3. Show the private keys, in WIF format:

   ```
   python3 -I multibit_export.py /path/to/wallet-or-folder --show
   ```

4. Move the coins to a wallet with its own fresh backup:
   - **Electrum**: create a new standard wallet, then Wallet > Private keys > Sweep.
   - **Exodus desktop**: Bitcoin > menu > Move Funds.

   Check the amount and the network fee before confirming. Transactions cannot be reversed.

5. Clear your clipboard and close the terminal window.

## How it works

- `.wallet`: bitcoinj protobuf. Keys are AES-256-CBC, with the key from scrypt (N=16384, r=8, p=1)
  over the UTF-16BE password.
- `.wallet.cipher`: `mendoza` header, version, salt, IV, then a whole wallet encrypted the same way.
- `.key`: OpenSSL `Salted__` format, AES-256-CBC with an MD5-derived key.

Formats were taken from the [MultiBit source](https://github.com/Multibit-Legacy/multibit) and bitcoinj 0.11.

## Test

```
python3 test_multibit_export.py
```

## License

MIT. No warranty. Not affiliated with MultiBit, KeepKey, Electrum or Exodus.
