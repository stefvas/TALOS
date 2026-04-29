"""
TALOS Workload Managers — Redis and SQLite setup, state extraction, and verification.
"""
import os
import time
import socket
import sqlite3
import hashlib
import subprocess
import tempfile
from pathlib import Path


class RedisWorkload:
    """Manages Redis instances for migration benchmarking."""

    def __init__(self, port=16379, data_dir=None):
        self.port = port
        self.data_dir = Path(data_dir or tempfile.mkdtemp(prefix="talos_redis_"))
        self.data_dir.mkdir(exist_ok=True)
        self.process = None
        self.rdb_file = self.data_dir / "dump.rdb"

    def start(self):
        self.process = subprocess.Popen(
            ["redis-server", "--port", str(self.port),
             "--dir", str(self.data_dir), "--dbfilename", "dump.rdb",
             "--save", "", "--loglevel", "warning",
             "--daemonize", "no", "--protected-mode", "no"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self._wait_ready()

    def _wait_ready(self, timeout=10):
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(0.5)
                s.connect(("127.0.0.1", self.port))
                s.close()
                return
            except (ConnectionRefusedError, socket.timeout, OSError):
                time.sleep(0.05)
        raise TimeoutError(f"Redis not ready on port {self.port}")

    def fill_data(self, target_bytes):
        """Fill Redis with approximately target_bytes of non-compressible data."""
        # Flush existing data
        subprocess.run(["redis-cli", "-p", str(self.port), "FLUSHALL"],
                       capture_output=True, timeout=5)
        value_size = 100
        num_keys = max(1, target_bytes // (value_size + 20))

        batch_size = 5000
        for start in range(0, num_keys, batch_size):
            end = min(start + batch_size, num_keys)
            resp_cmds = []
            for i in range(start, end):
                key = f"key:{i}"
                # Non-compressible unique value per key
                val = hashlib.sha256(str(i).encode()).hexdigest()
                val = (val * 2)[:value_size]
                resp_cmds.append(
                    f"*3\r\n$3\r\nSET\r\n"
                    f"${len(key)}\r\n{key}\r\n"
                    f"${len(val)}\r\n{val}\r\n")
            subprocess.run(
                ["redis-cli", "-p", str(self.port), "--pipe"],
                input="".join(resp_cmds).encode(),
                capture_output=True, timeout=60)
        return num_keys

    def extract_state(self):
        subprocess.run(
            ["redis-cli", "-p", str(self.port), "BGSAVE"],
            capture_output=True, timeout=10)
        for _ in range(40):
            time.sleep(0.2)
            if self.rdb_file.exists():
                # Check if save completed by trying LASTSAVE
                subprocess.run(
                    ["redis-cli", "-p", str(self.port), "LASTSAVE"],
                    capture_output=True, timeout=5)
        time.sleep(0.3)
        if self.rdb_file.exists():
            return self.rdb_file.read_bytes()
        return b"\x00" * 1024

    def get_dbsize(self):
        result = subprocess.run(
            ["redis-cli", "-p", str(self.port), "DBSIZE"],
            capture_output=True, text=True, timeout=5)
        try:
            return int(result.stdout.strip().split(":")[-1])
        except (ValueError, IndexError):
            return -1

    def stop(self):
        try:
            subprocess.run(
                ["redis-cli", "-p", str(self.port), "SHUTDOWN", "NOSAVE"],
                capture_output=True, timeout=5)
        except Exception:
            pass
        if self.process:
            try:
                self.process.terminate()
                self.process.wait(timeout=5)
            except Exception:
                self.process.kill()
            self.process = None

    def get_binary_path(self):
        result = subprocess.run(["which", "redis-server"],
                                capture_output=True, text=True)
        return result.stdout.strip()

    def get_launch_args(self):
        return ["--port", str(self.port + 1000),
                "--dir", str(self.data_dir), "--dbfilename", "dump.rdb",
                "--save", "", "--loglevel", "warning",
                "--daemonize", "no", "--protected-mode", "no"]


class SQLiteWorkload:
    """Manages SQLite databases for migration benchmarking."""

    def __init__(self, data_dir=None):
        self.data_dir = Path(data_dir or tempfile.mkdtemp(prefix="talos_sqlite_"))
        self.data_dir.mkdir(exist_ok=True)
        self.db_path = self.data_dir / "benchmark.db"

    def fill_data(self, target_bytes):
        row_size = 120
        num_rows = max(1, target_bytes // row_size)
        conn = sqlite3.connect(str(self.db_path))
        c = conn.cursor()
        c.execute("DROP TABLE IF EXISTS data")
        c.execute("CREATE TABLE data (id INTEGER PRIMARY KEY, payload TEXT)")
        batch = 5000
        for i in range(0, num_rows, batch):
            chunk = min(batch, num_rows - i)
            # Non-compressible unique payload per row
            rows = [(i + j,
                     hashlib.sha256(str(i + j).encode()).hexdigest()[:100])
                    for j in range(chunk)]
            c.executemany("INSERT INTO data VALUES (?, ?)", rows)
        conn.commit()
        conn.close()
        return num_rows

    def extract_state(self):
        return self.db_path.read_bytes()

    def get_binary_path(self):
        result = subprocess.run(["which", "sqlite3"],
                                capture_output=True, text=True)
        return result.stdout.strip()

    def get_launch_args(self):
        return [str(self.db_path), "SELECT count(*) FROM data;"]

    def stop(self):
        pass


class LlamaCppWorkload:
    """Manages llama.cpp for migration benchmarking.

    Uses the model file as realistic volatile state (model weights + KV cache).
    For sizes beyond the model file, appends synthetic KV-cache data.
    """

    LLAMA_CLI = "/tmp/llama.cpp/build/bin/llama-cli"
    DEFAULT_MODEL = str(Path(__file__).parent.parent / "models"
                        / "tinyllama-1.1b-q4_k_m.gguf")

    def __init__(self, model_path=None, data_dir=None):
        self.model_path = model_path or self.DEFAULT_MODEL
        self.data_dir = Path(data_dir or tempfile.mkdtemp(prefix="talos_llama_"))
        self.data_dir.mkdir(exist_ok=True)
        self.state_file = self.data_dir / "llama_state.bin"
        self._state_data = None

    def fill_data(self, target_bytes):
        """Build a volatile state blob of target_bytes.

        Starts from the real GGUF model weights and pads with synthetic
        KV-cache data (non-compressible) to reach the target size.
        """
        model_bytes = Path(self.model_path).read_bytes()
        model_size = len(model_bytes)

        if target_bytes <= model_size:
            # Use a prefix of the model
            self._state_data = model_bytes[:target_bytes]
        else:
            # Model weights + synthetic KV-cache padding
            pad_needed = target_bytes - model_size
            chunk_size = 1024 * 1024  # 1MB chunks
            parts = [model_bytes]
            remaining = pad_needed
            counter = 0
            while remaining > 0:
                sz = min(chunk_size, remaining)
                parts.append(os.urandom(sz))
                remaining -= sz
                counter += 1
            self._state_data = b"".join(parts)

        self.state_file.write_bytes(self._state_data)
        return len(self._state_data)

    def extract_state(self):
        if self._state_data is not None:
            return self._state_data
        if self.state_file.exists():
            return self.state_file.read_bytes()
        return b"\x00" * 1024

    def get_binary_path(self):
        return self.LLAMA_CLI

    def get_launch_args(self):
        return ["-m", self.model_path, "-p", "test", "-n", "1",
                "--log-disable"]

    def stop(self):
        # Clean up state file
        if self.state_file.exists():
            try:
                self.state_file.unlink()
            except OSError:
                pass
        self._state_data = None
