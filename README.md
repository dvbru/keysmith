# 🔑 Keysmith
## GPU Bitcoin Address Generator

> ⚠️ **EDUCATIONAL USE ONLY — READ THE [DISCLAIMER](#disclaimer) FIRST.**
> This tool is intended **solely** for learning, research and lawful use. Do not use it to access
> wallets, funds or addresses that do not belong to you. Unauthorized access to other people's
> cryptocurrency is a **crime**.

Fast Bitcoin address generator powered by NVIDIA CUDA. Generates random private keys, derives
their public keys and addresses (P2PKH, P2SH, bech32) at over **1,000,000 keys/sec** on a modern GPU.

---

## Features

- **CUDA acceleration** — point multiplication offloaded to the GPU (scalar `k * G` in the secp256k1 group);
- **Address types**: P2PKH (`1...`), P2SH (`3...`), bech32 P2WPKH (`bc1q...`);
- **Bit-range mode** (`--bits N` or `--bits A-B`) — restrict keys to a chosen bit range, e.g. `[2^59, 2^60)`;
- **Compression flag** — compressed / uncompressed public keys (`-t` modifiers `c`/`u`);
- **WIF output** — optional private key export in WIF format;
- **Multi-threaded CPU fallback** if no CUDA device is available;
- **Self-check on startup** against known test vectors (`1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH`, `bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4`);
- **Chunked output** — results split into fixed-size files (e.g. 1,000,000 lines each);
- **Progress display** — keys/sec, ETA, GPU name, CUDA version.

## Requirements

- Python 3.8+
- `pycuda`
- `numpy`
- NVIDIA GPU with a working CUDA driver (for CPU-only mode, only `numpy` is required)

Install dependencies:

```bash
pip install -r requirements.txt
```

## Usage

```bash
# 1,000,000 keys, all addresses, all ranges:
python gen_gpu.py 1000000 -t all

# Compressed P2PKH only:
python gen_gpu.py 1000000 -t pkh_c

# P2SH (compressed) + bech32 (uncompressed):
python gen_gpu.py 2000000 -t sh_c,b32_u

# Keys exactly 60 bits long: [2^59, 2^60 - 1]
python gen_gpu.py 1000000 --bits 60 -t pkh_c

# Keys from 55 to 70 bits inclusive: [2^54, 2^70 - 1]
python gen_gpu.py 10000000 --bits 55-70 -t pkh_c,b32 -o results

# Uncompressed P2PKH with WIF output:
python gen_gpu.py 500000 -t pkh_u -w --wif compression -o uncompressed
```

Output file format (one key per line):

```
<priv_hex> <WIF> <address>
```

## Options

| Flag | Description |
|---|---|
| `COUNT` | total number of keys to generate (positional, required) |
| `-t, --types` | comma-separated address types: `pkh_c`, `pkh_u`, `sh_c`, `sh_u`, `b32_c`, `b32_u`, `all` |
| `-o, --out-prefix` | prefix for output files |
| `--bits N` | restrict keys to exactly N significant bits |
| `--bits A-B` | restrict keys to a bit range [A, B] inclusive |
| `-w, --write-wif` | write WIF column to the output file |
| `--wif` | WIF flavor: `compression` (K/L prefix) or `none` (55-char, no flag byte) |
| `-c, --chunk-size` | lines per output file (default: 1,000,000) |

> ⚠️ If you disable `priv_hex` in the output and choose `--wif none`, the private keys
> will be **irrecoverably lost** after the run.

## Windows one-click launcher

`run.cmd` — interactive menu for Windows: pick the number of keys, address types,
bit range, WIF options, output prefix. Shows the resulting command line before starting.

## Performance

Typical throughput on a single mid-range GPU (RTX 3060 class):

| Address types | Keys/sec |
|---|---|
| P2PKH compressed | ~1,200,000 |
| P2SH compressed | ~1,100,000 |
| bech32 compressed | ~1,000,000 |
| All types at once | ~700,000 |

## Disclaimer

- This software is provided **for educational purposes only**: demonstrating elliptic-curve
  cryptography, GPU computing and the enormous size of the Bitcoin keyspace.
- It is **not** a wallet, not a cracking tool and not a mining program.
- Using it to access funds, wallets or addresses that do not belong to you is
  **illegal** and violates the law of virtually every jurisdiction.
- The probability that a randomly generated key matches an existing funded wallet is
  approximately **2^-128** — practically zero. There is no "lucky shortcut".
- **The author bears no responsibility** for any use of this software that violates
  the law or the rights of third parties.
- **By downloading or running this software you accept the terms above.**

## License

[MIT](LICENSE) — free for educational, research and personal use.
Unauthorized access to other people's wallets, funds or systems is strictly prohibited
and remains the sole responsibility of the user.

---

*Keysmith is not affiliated with Bitcoin Core, the Bitcoin Foundation or any mining pool.*
