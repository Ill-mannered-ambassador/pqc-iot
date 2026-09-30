# pqc-iot

Post-quantum secure client–server messaging for a constrained IoT device.

The client is bare-metal firmware running on a simulated RISC-V SoC
(LiteX + Verilator, VexRiscv CPU at 1 MHz, no OS). The server is a Linux
program on the host. The two talk over UDP through a TAP interface and use
wolfCrypt for all cryptography:

| Purpose | Algorithm | Standard |
|---|---|---|
| Key exchange | ML-KEM-768 (Kyber) | FIPS 203 |
| Server authentication | ML-DSA-65 (Dilithium) | FIPS 204 |
| Key derivation | HKDF-SHA256, salted with a transcript hash | RFC 5869 |
| Message encryption | AES-256-GCM | SP 800-38D |

---

## Protocol

```
 device (RISC-V firmware)                         server (host)
 192.168.1.50:9001                                192.168.1.100:9000

 1  HELLO  ───────────────────────────────────────▶
                                                   fresh ML-KEM-768 keypair
 2         ◀─────────────────────────────────────── MSG_KEM_PK   (1184 B)
 2b        ◀─────────────────────────────────────── MSG_SIG x4   (3309 B ML-DSA-65
                                                    signature over the public key)
    verify signature against the server public
    key pinned in the firmware; abort on failure
 3  encapsulate → (ciphertext, shared secret)
 4  MSG_KEM_CT (1088 B) ──────────────────────────▶ decapsulate → shared secret
 5  key = HKDF(ss, salt = SHA256(pk ‖ ct),          key = HKDF(ss, salt = SHA256(pk ‖ ct),
               info = "pqc-iot v1 aes256gcm")                    info = "pqc-iot v1 aes256gcm")
 6  MSG_DATA  counter ‖ AES-256-GCM(ct) ‖ tag ────▶ replay check, decrypt, verify tag
```

Every datagram starts with a 3-byte header: `type (1) | payload length (2, big-endian)`.
The full wire format is documented in [`common/proto.h`](common/proto.h).

Design points:

- **Roles suit the constrained side.** The device never generates a KEM
  keypair and never signs. It only encapsulates and verifies, the cheaper
  half of each operation.
- **Ephemeral KEM keys.** The server makes a new ML-KEM keypair for every
  session and frees it straight after decapsulation, giving forward secrecy.
- **Pinned server identity.** The server's long-term ML-DSA-65 public key is
  compiled into the firmware. The device checks the server's signature over
  the ML-KEM public key before using it, so a man-in-the-middle cannot
  substitute its own key.
- **Transcript binding.** The HKDF salt is `SHA256(pk ‖ ct)`. If either
  message is altered in flight, the two sides derive different keys and the
  first GCM tag check fails.
- **Nonces.** The 96-bit GCM nonce is a direction tag plus a 64-bit counter.
  It is never reused under one key. The server rejects any counter that is
  not strictly increasing, which stops replays.
- **Fragmentation.** The 3309-byte signature does not fit in one datagram.
  It is sent as 4 `MSG_SIG` fragments of at most 1024 bytes each, and the
  device reassembles them. The server spaces the fragments out so the
  simulated MAC's receive slots are not overrun.

---

## Repository layout

```
common/proto.h        wire format, sizes, framing and nonce helpers (shared by both sides)
firmware/main.c       RISC-V client firmware (built inside the simulator tree)
server/server.c       host-side UDP server
tools/gen_identity.c  one-time generator for the server's ML-DSA-65 identity
gen_seed.sh           generates the firmware's build-time RNG seed
captures/             packet captures of the key exchange
Makefile              builds the host-side programs (server, gen_identity)
```

Files produced during setup, all gitignored:

| File | Produced by | Used by |
|---|---|---|
| `server/server_identity.key` | `tools/gen_identity` | server (ML-DSA private key) |
| `firmware/server_id.h` | `tools/gen_identity` | firmware (pinned ML-DSA public key) |
| `firmware/seed.h` | `gen_seed.sh` | firmware (build-time RNG seed) |

---

## Setup

Commands are for Arch Linux. Ubuntu equivalents are given where they differ.
Commands assume two directories:

```bash
export PQC=~/pqc-iot                 # this repository
export SIM=~/Constraint_Env_Sim      # the LiteX simulation environment
```

### 1. System packages

```bash
# Arch
sudo pacman -S --needed base-devel git python cmake autoconf automake libtool \
    verilator libevent json-c tcpdump wireshark-cli riscv64-elf-gcc

# Ubuntu
sudo apt install build-essential git python3-venv cmake autoconf automake libtool \
    verilator libevent-dev libjson-c-dev tcpdump tshark
```

### 2. LiteX simulation environment

This follows the organisers' guide at
<https://github.com/QTrino-Labs-Pvt-Ltd/Constraint_Env_Sim>.

```bash
git clone https://github.com/QTrino-Labs-Pvt-Ltd/Constraint_Env_Sim.git $SIM
cd $SIM
python3 -m venv litex-env
source litex-env/bin/activate
chmod +x litex_setup.py
./litex_setup.py --init --install
pip3 install meson ninja
sudo ./litex_setup.py --gcc=riscv          # Ubuntu only: RISC-V GCC toolchain
```

On Arch, skip the `--gcc=riscv` line. The `riscv64-elf-gcc` package from
step 1 is the toolchain, and LiteX finds it automatically. The setup script
would instead install `riscv64-linux-gnu-gcc`, which is not needed.

Keep `litex-env` activated in every terminal that runs `litex_sim` or
`litex_bare_metal_demo`.

### 3. wolfSSL for the host

The server and `gen_identity` link against a host build of wolfSSL with
ML-KEM and ML-DSA enabled. The firmware does not use this build. It uses the
wolfSSL copy bundled in `$SIM/boot`.

```bash
git clone --depth 1 --branch v5.9.4-stable https://github.com/wolfSSL/wolfssl.git ~/wolfssl
cd ~/wolfssl
./autogen.sh
./configure --enable-mlkem --enable-mldsa --enable-hkdf
make -j"$(nproc)"
sudo make install                 # installs to /usr/local
```

Make sure the dynamic linker can find `/usr/local/lib`. Arch does not search
it by default:

```bash
echo /usr/local/lib | sudo tee /etc/ld.so.conf.d/usr-local.conf
sudo ldconfig
```

### 4. Build the host programs

```bash
cd $PQC
make
```

This produces `server/server` and `tools/gen_identity`.

### 5. Provision the server identity and the firmware seed

Run both from the repository root, because they write to relative paths:

```bash
cd $PQC
./tools/gen_identity      # -> server/server_identity.key, firmware/server_id.h
./gen_seed.sh             # -> firmware/seed.h
```

`gen_identity` only needs to run once. Running it again rotates the server
identity, after which the firmware must be rebuilt (step 6) or it will reject
the server's signature.

### 6. Build the firmware

Copy the firmware sources into the simulator's `boot/` directory. The
firmware replaces the demo `main.c`.

```bash
cp $PQC/firmware/main.c        $SIM/boot/main.c
cp $PQC/common/proto.h         $SIM/boot/proto.h
cp $PQC/firmware/server_id.h   $SIM/boot/server_id.h
cp $PQC/firmware/seed.h        $SIM/boot/seed.h
cp $PQC/firmware/user_settings.h $SIM/boot/wolfssl/wolfcrypt/user_settings.h
```

The last file enables ML-DSA verification in the firmware's wolfCrypt build,
on top of the organisers' default ML-KEM configuration.

Generate the simulated SoC with Ethernet support once. This compiles the SoC
support libraries, including `libliteeth`, into `build/sim`. When the BIOS
prompt appears, stop it with `Ctrl+C`:

```bash
cd $SIM
source litex-env/bin/activate
sudo env "PATH=$PATH" litex_sim --csr-json csr.json --cpu-type=vexriscv \
    --cpu-variant=full --integrated-main-ram-size=0x06400000 --with-ethernet
```

Then compile the firmware into `boot.bin`:

```bash
litex_bare_metal_demo --build-path=build/sim
```

### 7. Create the network interface

The simulator bridges the SoC's Ethernet MAC to a TAP interface on the host
called `tap0`. The host side is `192.168.1.100` and the device is
`192.168.1.50`. Creating it in advance lets you start the packet capture
before the device boots:

```bash
sudo ip tuntap add dev tap0 mode tap user "$USER"
sudo ip addr add 192.168.1.100/24 dev tap0
sudo ip link set tap0 up
```

`tap0` is removed on reboot. `litex_sim` re-applies the same address when it
attaches, so this step is harmless to repeat.

---

## Running

Use three terminals, started **in this order**. The device sends `HELLO`
right after boot and gives up if nobody answers, so the server must already
be running.

**Terminal 1: server**

```bash
cd $PQC
./server/server
```

**Terminal 2: packet capture**

```bash
sudo tcpdump -i tap0 -w $PQC/captures/session.pcap udp
```

**Terminal 3: device**

```bash
cd $SIM
source litex-env/bin/activate
sudo env "PATH=$PATH" litex_sim --csr-json csr.json --cpu-type=vexriscv \
    --cpu-variant=full --integrated-main-ram-size=0x06400000 --with-ethernet \
    --ram-init=boot.bin
```

Verilator rebuilds the simulator first, which takes a minute or two. The
SoC then boots at a simulated 1 MHz, so the handshake takes real time to
finish: the ML-DSA verification is the slowest step. When the device prints
`session complete`, stop the simulator and tcpdump with `Ctrl+C`.

### Expected output

Device (terminal 3). The hex values change every session:

```
=== PQC IoT client (ML-KEM-768 / ML-DSA-65 / AES-256-GCM) ===
[net] eth_init...
[net] link up, server resolved
[1] HELLO sent
[2] public key received (1184 bytes)
    pk[0..15] :3a91...
[2b] ML-DSA-65 signature verified against pinned server key
[3] encapsulated, ciphertext 1088 bytes
    shared secret :5f0c...
[4] ciphertext sent
[5] session key derived
    key :c2e7...
[6] encrypted message sent (31 plaintext bytes)
    plaintext was: sensor: temp=23.4C humidity=41%
=== session complete ===
```

Server (terminal 1):

```
server identity loaded (ML-DSA-65)
=== PQC IoT server (ML-KEM-768 / ML-DSA-65 / AES-256-GCM) ===
listening on 0.0.0.0:9000

rx type=0x10 len=0 from 192.168.1.50:9001
  fresh ephemeral keypair generated, public key sent (1184 bytes)
    pk[0..15] 3a91...
  signed ML-KEM public key, sent 4 signature fragments (3309 bytes)

rx type=0x02 len=1088 from 192.168.1.50:9001
    shared secret 5f0c...
    session key   c2e7...
  key agreement complete

rx type=0x03 len=55 from 192.168.1.50:9001
  authenticated, counter=0, 31 bytes
  plaintext: sensor: temp=23.4C humidity=41%
```

The run is correct when three things hold:

- the shared secret and session key printed by the device match the ones
  printed by the server;
- the device printed `signature verified`;
- the server printed the plaintext after `authenticated`.

---

## Packet verification

Open the capture in Wireshark with the display filter `udp.port == 9000`, or
list it from the terminal:

```bash
tshark -r captures/session.pcap -Y 'udp.port == 9000' \
    -T fields -e ip.src -e ip.dst -e data.len -e data.data \
  | cut -c1-90
```

The first byte of every payload is the message type, so each step of the
handshake can be identified by type and size alone:

| Direction | Type byte | UDP payload | Meaning |
|---|---|---|---|
| device → server | `10` | 3 B | HELLO |
| server → device | `01` | 1187 B | ML-KEM-768 public key (3 + 1184) |
| server → device | `04` | 1031 B ×3, 244 B ×1 | ML-DSA-65 signature fragments (4 × 4-byte fragment header + 3309) |
| device → server | `02` | 1091 B | ML-KEM-768 ciphertext (3 + 1088) |
| device → server | `03` | 58 B | counter ‖ AES-256-GCM ciphertext ‖ tag |

The 1184-byte public key and 1088-byte ciphertext are the sizes fixed by
FIPS 203 for ML-KEM-768, and 3309 bytes is the ML-DSA-65 signature size from
FIPS 204. No classical key exchange (ECDH or RSA) could produce these
messages. The plaintext sensor reading appears nowhere in the capture.

`captures/` also holds captures from earlier stages of development, taken
before server authentication was added.

---

## Security notes and limitations

- **Device entropy.** The simulated SoC has no hardware random number
  generator. The firmware seeds its DRBG with
  `HMAC-SHA256(build seed, server public key ‖ counter)`. The build seed is
  generated per build by `gen_seed.sh` and is never committed. Because the
  server's public key changes every session, the encapsulation randomness is
  fresh per session. Someone who extracts the seed from a flashed image could
  still reproduce it, and closing that gap needs a hardware TRNG or secure
  element.
- **Debug output.** Both sides print the shared secret and session key so
  the demo can show that they match. A production build would not.
- **One-way authentication.** The device authenticates the server. The
  server does not authenticate the device.

---

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `server/server_identity.key: No such file or directory` | Run `./tools/gen_identity` from the repository root, and start the server from the root too. |
| `error while loading shared libraries: libwolfssl.so` | Run the `ld.so.conf.d` + `ldconfig` step in section 3. |
| Firmware build fails on `seed.h` or `server_id.h` | Step 5 was skipped, or its output was not copied into `$SIM/boot`. |
| Device prints `ARP resolution failed` | `tap0` is missing or down, or does not have `192.168.1.100`. Repeat step 7. |
| Device prints `expected 1184 byte public key, got -1` | The server was not running when the device sent HELLO. Start the server first. |
| Device prints `SIGNATURE INVALID` | The pinned key and the server key differ, which happens after re-running `gen_identity` without rebuilding the firmware. Repeat step 6. |
| `litex_sim: command not found` under `sudo` | Activate `litex-env` and keep the `env "PATH=$PATH"` part of the command. |
