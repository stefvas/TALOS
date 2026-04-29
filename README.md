# TALOS — Live Migration of Enclave Applications

Benchmark framework for evaluating the TALOS live migration protocol, including
the Proof-of-eXecution (PoX) phase which uses a Syscall Control-Flow Graph
(SC-CFG) to verify application reinitialization integrity.

---

## Repository layout

```
.
│   ├── run_benchmark.py       # Main benchmark runner
│   ├── tracer.c               # ptrace-based SC-CFG tracer (baseline)
│   ├── tracer                 # Compiled tracer binary (see build below)
│   ├── talos/
│   │   ├── protocol.py        # TALOS migration protocol implementation
│   │   ├── workloads.py       # Redis / SQLite / LlamaCpp workload drivers
│   │   ├── crypto.py          # Cryptographic primitives (AES-GCM, HKDF, …)
│   │   └── introspect.py      # ELF section/symbol introspection
│   ├── gramine/
│   │   └── gramine_tracer.py  # Gramine-native SC-CFG tracer (TEE-safe)
├── talos_gramine.patch        # Gramine v1.9 source patch (this repo)
└── README.md                  # This file
```

---

## Prerequisites

### System packages

```bash
sudo apt-get install -y \
    build-essential gcc \
    redis-server \
    sqlite3 \
    python3 python3-pip \
    patchelf \
    gramine          # installs gramine-direct, libsysdb.so, etc.
```

> Tested on Ubuntu 24.04 LTS, Gramine v1.9.

### Python packages

```bash
pip3 install cryptography psutil
```

---

## SC-CFG Tracers

The PoX phase measures the SC-CFG of an application during its reinitialization
window. Two tracer backends are provided:

### 1. ptrace-based tracer (default, no Gramine required)

Traces a native process using `ptrace`. Works on any Linux system. Cannot be
used inside a TEE because `ptrace` is not available to enclaves.

**Build:**

```bash
gcc -O2 -o benchmark/tracer benchmark/tracer.c
```

**Manual usage:**

```bash
./tracer <max_syscalls> <binary> [args...]
# Example:
./tracer 300 /usr/bin/redis-server --port 17999 --dir /tmp --save "" \
    --loglevel warning --daemonize no --protected-mode no
```

Output is a JSON object on stdout:

```json
{
  "elapsed_ms": 2.1,
  "syscall_count": 154,
  "edge_count": 20,
  "pid": 12345,
  "syscalls": [12, 21, ...],
  "edges": [[12,21],[21,9],...]
}
```

---

### 2. Gramine-native tracer (TEE-safe)

Embeds the SC-CFG recorder directly inside Gramine's LibOS syscall dispatcher
(`libsysdb.so`). Activated by two environment variables — no manifest changes,
no ptrace. Produces the same JSON format as the ptrace tracer.

This backend is required when running workloads inside a Gramine enclave (SGX
or Gramine-Direct as a simulation environment).

**Activation env vars:**

| Variable             | Description                                         |
|----------------------|-----------------------------------------------------|
| `TALOS_MAX_SYSCALLS` | Number of syscalls to capture (then flushes JSON)   |
| `TALOS_SYSLOG_PATH`  | Absolute host path where JSON output is written     |

If either variable is absent, the tracer is a no-op with zero overhead.

**Manual usage:**

```bash
mkdir /tmp/talos_test && cat > /tmp/talos_test/app.manifest << 'MANIFEST'
libos.entrypoint = "/usr/bin/redis-server"
loader.entrypoint.uri = "file:/usr/lib/x86_64-linux-gnu/gramine/libsysdb.so"
loader.log_level = "none"
loader.insecure__use_cmdline_argv = true
loader.insecure__use_host_env = true
sgx.file_check_policy = "allow_all_but_log"
sys.stack.size = "8M"
fs.mounts = [
  { path = "/lib",     uri = "file:/usr/lib/x86_64-linux-gnu/gramine/runtime/glibc" },
  { path = "/lib/x86_64-linux-gnu",   uri = "file:/lib/x86_64-linux-gnu" },
  { path = "/usr/lib/x86_64-linux-gnu", uri = "file:/usr/lib/x86_64-linux-gnu" },
  { path = "/usr/bin", uri = "file:/usr/bin" },
  { path = "/bin",     uri = "file:/bin" },
  { path = "/etc",     uri = "file:/etc" },
  { path = "/tmp",     uri = "file:/tmp" },
]
MANIFEST

TALOS_MAX_SYSCALLS=300 TALOS_SYSLOG_PATH=/tmp/talos_test/out.json \
    gramine-direct app /usr/bin/redis-server \
        --port 17999 --dir /tmp --save "" --loglevel warning \
        --daemonize no --protected-mode no

cat /tmp/talos_test/out.json
```

The Python wrapper `benchmark/gramine/gramine_tracer.py` automates manifest
generation and JSON collection:

```bash
python3 benchmark/gramine/gramine_tracer.py 300 /usr/bin/redis-server \
    --port 17999 --dir /tmp --save "" --loglevel warning \
    --daemonize no --protected-mode no
```

---

## Applying the Gramine patch

The Gramine-native tracer requires patching Gramine v1.9 source and rebuilding
`libsysdb.so`. The patch is fully self-contained in `talos_gramine.patch`.

### Steps

```bash
# 1. Clone Gramine v1.9
git clone --depth=1 --branch v1.9 https://github.com/gramineproject/gramine.git \
    gramine-src
cd gramine-src

# 2. Apply patch
git apply /path/to/talos_gramine.patch

# 3. Build (only LibOS needs rebuilding — no SGX required)
sudo apt-get install -y meson ninja-build nasm python3-pyelftools pkg-config
meson setup build -Ddirect=enabled -Dsgx=disabled -Dskeleton=disabled
ninja -C build libos/src/libsysdb.so

# 4. Strip RPATH (Gramine's PAL loader rejects DT_RUNPATH entries)
cp build/libos/src/libsysdb.so /tmp/libsysdb_patched.so
patchelf --remove-rpath /tmp/libsysdb_patched.so

# 5. Install
sudo cp /tmp/libsysdb_patched.so \
    /usr/lib/x86_64-linux-gnu/gramine/libsysdb.so

# 6. Verify
nm /usr/lib/x86_64-linux-gnu/gramine/libsysdb.so | grep talos_tracer
# Expected output:
#   T talos_tracer_exit
#   T talos_tracer_record
```

### What the patch modifies

| File | Change |
|------|--------|
| `libos/src/sys/libos_talos_tracer.c` | **New file.** Self-contained SC-CFG recorder. Activated by env vars. Writes JSON via PAL (bypasses LibOS VFS). |
| `libos/src/libos_init.c` | Captures `envp` into `g_initial_envp` before `RUN_INIT` so the tracer can read env vars at runtime. |
| `libos/src/libos_syscalls.c` | Calls `talos_tracer_record(sysnr)` after every dispatched syscall. |
| `libos/src/sys/libos_exit.c` | Calls `talos_tracer_exit()` in `process_exit()` to flush partial data when the process exits before reaching `max_sc`. |
| `libos/include/libos_internal.h` | Declares `talos_tracer_record()` and `talos_tracer_exit()`. |
| `libos/src/meson.build` | Adds `libos_talos_tracer.c` to the build. |

### Design notes

- **No manifest schema changes.** Gramine's manifest validator strips unknown keys. The tracer uses env vars (`loader.insecure__use_host_env = true` must be set).
- **No LibOS VFS.** JSON is written with `PalStreamOpen` + `PalStreamWrite` + `PalObjectDestroy`, directly to the host filesystem. This works even if the output path is not declared as an `fs.mount`.
- **No `%f` in snprintf.** Gramine's internal `vprintf_core` has no float support. Elapsed time is formatted as integer milliseconds with 3 decimal places using integer arithmetic.
- **Heap-allocated URI.** The PAL URI string is `malloc`'d to avoid stack overflow in the deep syscall-dispatch call stack.
- **Flush-on-exit.** `talos_tracer_exit()` uses an atomic CAS so it is safe to call from multiple threads; only the first successful CAS triggers the flush.

---

## Running the benchmark

### Quick start (ptrace, native Linux)

```bash
# Build the ptrace tracer first
gcc -O2 -o benchmark/tracer benchmark/tracer.c

cd benchmark

# Small sanity run (1 iteration, 1KB state, Redis only)
python3 run_benchmark.py --sizes 1K --iterations 1 --workloads redis

# Full paper benchmark (5 iterations, all sizes, Redis + SQLite)
python3 run_benchmark.py \
    --sizes 1K 10K 100K 1M 10M 100M 1G \
    --iterations 5 \
    --workloads redis sqlite
```

### With the Gramine-native tracer

```bash
cd benchmark

# Apply patch and rebuild libsysdb.so first (see above)

python3 run_benchmark.py \
    --sizes 1K 10K 100K 1M \
    --iterations 5 \
    --workloads redis sqlite \
    --gramine
```

### CLI reference

```
usage: run_benchmark.py [-h] [-n ITERATIONS]
                        [--sizes SIZES [SIZES ...]]
                        [--workloads WORKLOADS [WORKLOADS ...]]
                        [--gramine]
                        [--redis-port REDIS_PORT]
                        [--llama-model LLAMA_MODEL]

options:
  -n, --iterations N     Iterations per (workload × size) scenario  [default: 100]
  --sizes                Space-separated state sizes: 1K 10K 100K 1M 10M 100M 1G 4G 8G 16G
  --workloads            Workloads to run: redis sqlite llama         [default: all three]
  --gramine              Use the Gramine-native SC-CFG tracer instead of ptrace
  --redis-port           Base port for Redis instances                [default: 16379]
  --llama-model          Path to a GGUF model for LlamaCpp            [default: tinyllama]
```


---

## Workloads

### Redis

Starts `redis-server` with a fresh data directory, loads `N` bytes of key-value
state via the Redis protocol, then dumps the RDB snapshot.

Requires `redis-server` and `redis-cli` on `PATH`.

### SQLite

Creates a SQLite database, inserts rows until the database file reaches `N`
bytes, then checkpoints the WAL.

Requires `sqlite3` on `PATH` (and the Python `sqlite3` module, which is in
the standard library).

### LlamaCpp

Runs a single inference step with `llama-cli`, saves the KV-cache state, and
measures the time to restore and continue.

Requires a built `llama-cli` binary (default: `/tmp/llama.cpp/build/bin/llama-cli`)
and a GGUF model (default: `benchmark/models/tinyllama-1.1b-q4_k_m.gguf`).

**Build llama.cpp:**

```bash
git clone https://github.com/ggerganov/llama.cpp /tmp/llama.cpp
cmake -B /tmp/llama.cpp/build -S /tmp/llama.cpp -DLLAMA_NATIVE=OFF
cmake --build /tmp/llama.cpp/build --target llama-cli -j$(nproc)
```

**Download the TinyLlama model:**

```bash
pip3 install huggingface-hub
huggingface-cli download \
    TheBloke/TinyLlama-1.1B-Chat-v1.0-GGUF \
    tinyllama-1.1b-chat-v1.0.Q4_K_M.gguf \
    --local-dir benchmark/models/
```

---

## Protocol phases

The TALOS migration protocol is implemented in `benchmark/talos/protocol.py`.
Each invocation of `run_migration()` measures the following phases:

| Phase | Description |
|-------|-------------|
| `verify_tmn` | Verify Target Migration Node attestation report |
| `extract_state` | Extract and encrypt application state (AES-256-GCM) |
| `mask_state` | Apply one-time-pad masking to state blob |
| `verify_smn` | Verify Source Migration Node attestation report |
| `unmask_state` | Remove OTP mask on destination side |
| `dump_state` | Write state to destination memory |
| `sc_cfi` | **PoX — SC-CFG collection** (tracer or gramine_tracer) |
| `elf_conf` | ELF configuration verification (section/symbol introspection) |
| `digest_cmp` | Digest comparison of state before/after transfer |

Ablation: `run_pox=False` skips `sc_cfi` and `elf_conf`, giving the baseline
TALOS-PoX timing for overhead calculation.



