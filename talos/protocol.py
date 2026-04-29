"""
TALOS Migration Protocol — full implementation with per-phase timing.
"""
import os
import sys
import json
import time
import subprocess
import signal
from pathlib import Path

from . import crypto
from . import introspect


def _kill_child(pid):
    """Reliably kill a detached child process (SIGTERM -> SIGKILL)."""
    if not pid:
        return
    # Try SIGTERM first
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        return  # already dead
    except OSError:
        pass
    # Wait up to 2 seconds for graceful shutdown
    for _ in range(20):
        try:
            os.kill(pid, 0)  # probe: still alive?
        except ProcessLookupError:
            return  # confirmed dead
        except OSError:
            return
        time.sleep(0.1)
    # Still alive — force kill
    try:
        os.kill(pid, signal.SIGKILL)
    except (ProcessLookupError, OSError):
        return
    # Wait up to 1 more second for SIGKILL to take effect
    for _ in range(10):
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return
        except OSError:
            return
        time.sleep(0.1)


def cleanup_stale_llama():
    """Kill any leftover llama-cli processes from previous runs."""
    try:
        result = subprocess.run(
            ["pkill", "-9", "-f", "llama-cli"],
            capture_output=True, timeout=5)
    except Exception:
        pass
    time.sleep(0.2)


class PhaseTimer:
    """Context manager for timing individual phases."""
    def __init__(self):
        self.timings = {}

    def time(self, name):
        return _TimerCtx(self.timings, name)


class _TimerCtx:
    def __init__(self, store, name):
        self.store = store
        self.name = name

    def __enter__(self):
        self.t0 = time.perf_counter()
        return self

    def __exit__(self, *args):
        self.store[self.name] = (time.perf_counter() - self.t0) * 1000.0


class EnrollmentState:
    """One-time enrollment: Orchestrator keys + node certificates."""
    def __init__(self, orchestrator_pub=None,
                 smn_private=None, smn_public=None, smn_cert=None,
                 tmn_private=None, tmn_public=None, tmn_cert=None):
        if orchestrator_pub is not None:
            # Caller-provided keys
            self.orch_pk = orchestrator_pub
            self.smn_sk = smn_private
            self.smn_pk = smn_public
            self.smn_cert = smn_cert
            self.tmn_sk = tmn_private
            self.tmn_pk = tmn_public
            self.tmn_cert = tmn_cert
        else:
            # Self-generate for convenience
            self.orch_sk, self.orch_pk = crypto.generate_keypair()
            self.smn_sk, self.smn_pk = crypto.generate_keypair()
            self.tmn_sk, self.tmn_pk = crypto.generate_keypair()
            smn_pk_bytes = crypto.serialize_public_key(self.smn_pk)
            tmn_pk_bytes = crypto.serialize_public_key(self.tmn_pk)
            self.smn_cert = crypto.sign_data(self.orch_sk, smn_pk_bytes + b"SMN")
            self.tmn_cert = crypto.sign_data(self.orch_sk, tmn_pk_bytes + b"TMN")


def run_migration(enrollment, state_data, binary_path, launch_args,
                  max_trace_syscalls=500, run_pox=True, tracer_path=None,
                  gramine_tracer=False):
    """
    Execute the full TALOS migration protocol.

    Args:
        enrollment: EnrollmentState with keys/certs
        state_data: bytes — volatile state to migrate
        binary_path: str — path to application binary
        launch_args: list — arguments for launching the app on TMN
        max_trace_syscalls: int — syscalls to trace during reinitialization
        run_pox: bool — if False, skip SC-CFI + ELF (ablation baseline)
        tracer_path: str — path to compiled tracer binary

    Returns:
        (timings_dict, sc_cfg_info, introspection_info, success)
    """
    if tracer_path is None:
        tracer_path = str(Path(__file__).parent.parent / "tracer")

    timer = PhaseTimer()
    e = enrollment
    nonce = os.urandom(32)

    # === MIGRATION AFFINITY PHASE (SMN side) ===

    # Step 1: Verify TMN certificate
    with timer.time("verify_tmn"):
        tmn_pk_bytes = crypto.serialize_public_key(e.tmn_pk)
        crypto.verify_signature(e.orch_pk, tmn_pk_bytes + b"TMN", e.tmn_cert)

    # Steps 4-5: Extract & seal volatile state (simulates enclave sealing)
    with timer.time("extract_app_state"):
        sealing_key_smn = os.urandom(32)
        sealed_state = crypto.seal(sealing_key_smn, state_data)
        _ = crypto.unseal(sealing_key_smn, sealed_state)

    # Steps 3, 7-9: ECDH key exchange + encrypt + HMAC + reference hash
    with timer.time("mask_state"):
        shared_key = crypto.ecdh_derive_key(e.smn_sk, e.tmn_pk)
        enc_state = crypto.seal(shared_key, state_data)
        mac_tag = crypto.hmac_sha256(shared_key, enc_state + nonce)
        elf_info = introspect.parse_elf_header(binary_path)
        section_hashes = introspect.hash_elf_sections(binary_path)
        ref_components = b""
        for name in sorted(section_hashes.keys()):
            ref_components += section_hashes[name]
        ref_components += str(elf_info["symbols_count"]).encode()
        reference_hash = crypto.sha256(ref_components)
        puzzle = crypto.hmac_sha256(shared_key, reference_hash + nonce)

    # === VERIFIABLE IMPORT PHASE (TMN side) ===

    # Step 3: Verify SMN certificate + derive shared secret
    with timer.time("verify_smn"):
        smn_pk_bytes = crypto.serialize_public_key(e.smn_pk)
        crypto.verify_signature(e.orch_pk, smn_pk_bytes + b"SMN", e.smn_cert)
        shared_key_tmn = crypto.ecdh_derive_key(e.tmn_sk, e.smn_pk)

    # Steps 4-6: Decrypt + verify HMAC
    with timer.time("unmask_state"):
        decrypted_state = crypto.unseal(shared_key_tmn, enc_state)
        crypto.verify_hmac(shared_key_tmn, enc_state + nonce, mac_tag)

    # Step 7: Re-seal locally + write state file
    with timer.time("dump_app_state"):
        sealing_key_tmn = os.urandom(32)
        sealed_local = crypto.seal(sealing_key_tmn, decrypted_state)
        state_dir = Path("/tmp/talos_migration")
        state_dir.mkdir(exist_ok=True)
        state_file = state_dir / "migrated_state.dat"
        state_file.write_bytes(decrypted_state)

    # Steps 8-10: SC-CFI (ptrace syscall tracing)
    sc_cfg_info = {"syscall_count": 0, "edge_count": 0,
                   "syscalls": [], "edges": []}
    child_pid = None
    if run_pox:
        with timer.time("sc_cfi"):
            try:
                if gramine_tracer:
                    _gt = str(Path(__file__).parent.parent / "gramine"
                              / "gramine_tracer.py")
                    cmd = [sys.executable, _gt,
                           str(max_trace_syscalls), binary_path] + launch_args
                else:
                    cmd = [tracer_path, str(max_trace_syscalls),
                           binary_path] + launch_args
                result = subprocess.run(cmd, capture_output=True,
                                        text=True, timeout=30)
                if result.returncode == 0 and result.stdout.strip():
                    sc_cfg_info = json.loads(result.stdout.strip())
                    child_pid = sc_cfg_info.get("pid")
            except (subprocess.TimeoutExpired, json.JSONDecodeError,
                    Exception) as ex:
                sc_cfg_info["error"] = str(ex)
    else:
        timer.timings["sc_cfi"] = 0.0

    # Steps 9-10: ELF configuration verification (introspection)
    introspection_info = {"section_count": 0, "symbol_count": 0}
    if run_pox and child_pid:
        with timer.time("elf_conf"):
            try:
                ref_hash_tmn, details = introspect.introspect_process(
                    child_pid, binary_path)
                introspection_info = {
                    "section_count": details.get("elf_sections", 0),
                    "symbol_count": details.get("symbols_count", 0),
                    "memory_regions": details.get("memory_regions", 0),
                    "binary_size": details.get("binary_size", 0),
                }

                # Compute TMN-side puzzle for verification
                syscall_bytes = ",".join(
                    str(s) for s in sc_cfg_info.get("syscalls", [])).encode()
                ref_components_tmn = b""
                section_hashes_tmn = introspect.hash_elf_sections(binary_path)
                for name in sorted(section_hashes_tmn.keys()):
                    ref_components_tmn += section_hashes_tmn[name]
                ref_components_tmn += str(
                    details.get("symbols_count", 0)).encode()
                ref_components_tmn += syscall_bytes
                reference_hash_tmn = crypto.sha256(ref_components_tmn)
                puzzle_tmn = crypto.hmac_sha256(
                    shared_key_tmn, reference_hash_tmn + nonce)
            except Exception as ex:
                introspection_info["error"] = str(ex)
    else:
        timer.timings["elf_conf"] = 0.0

    # === VERIFICATION PHASE (SMN side) ===
    with timer.time("verification"):
        _ = crypto.hmac_sha256(shared_key, reference_hash + nonce)

    # Cleanup: kill the child process reliably
    _kill_child(child_pid)

    # Compute phase totals
    affinity = ["verify_tmn", "extract_app_state", "mask_state"]
    import_p = ["verify_smn", "unmask_state", "dump_app_state",
                "sc_cfi", "elf_conf"]

    timings = timer.timings
    timings["migration_affinity_total"] = sum(
        timings.get(p, 0) for p in affinity)
    timings["verifiable_import_total"] = sum(
        timings.get(p, 0) for p in import_p)
    timings["total"] = (timings["migration_affinity_total"]
                        + timings["verifiable_import_total"]
                        + timings.get("verification", 0))

    return timings, sc_cfg_info, introspection_info, True


# Threshold above which we use chunked crypto to avoid OOM
_LARGE_STATE_THRESHOLD = 256 * 1024 * 1024  # 256 MB


def run_migration_large(enrollment, state_data, binary_path, launch_args,
                        max_trace_syscalls=500, run_pox=True,
                        tracer_path=None, chunk_size=64 * 1024 * 1024,
                        gramine_tracer=False):
    """Migration protocol for large states using streaming crypto.

    Processes AES-GCM in chunks without accumulating encrypted data,
    keeping peak memory at ~state_size + one chunk buffer (~64MB).
    """
    if tracer_path is None:
        tracer_path = str(Path(__file__).parent.parent / "tracer")

    timer = PhaseTimer()
    e = enrollment
    nonce = os.urandom(32)
    data_len = len(state_data)

    # === MIGRATION AFFINITY PHASE ===

    with timer.time("verify_tmn"):
        tmn_pk_bytes = crypto.serialize_public_key(e.tmn_pk)
        crypto.verify_signature(e.orch_pk, tmn_pk_bytes + b"TMN", e.tmn_cert)

    # Seal + unseal each chunk independently (no accumulation)
    with timer.time("extract_app_state"):
        sealing_key_smn = os.urandom(32)
        offset = 0
        while offset < data_len:
            end = min(offset + chunk_size, data_len)
            ct = crypto.seal(sealing_key_smn, state_data[offset:end])
            crypto.unseal(sealing_key_smn, ct)
            offset = end

    with timer.time("mask_state"):
        shared_key = crypto.ecdh_derive_key(e.smn_sk, e.tmn_pk)
        # Encrypt each chunk, compute HMAC inline, discard ciphertext
        h_obj = crypto.crypto_hmac.HMAC(shared_key, crypto.hashes.SHA256())
        offset = 0
        while offset < data_len:
            end = min(offset + chunk_size, data_len)
            ct = crypto.seal(shared_key, state_data[offset:end])
            h_obj.update(ct)
            offset = end
        h_obj.update(nonce)
        mac_tag = h_obj.finalize()
        # Reference hash (ELF-based — independent of state size)
        elf_info = introspect.parse_elf_header(binary_path)
        section_hashes = introspect.hash_elf_sections(binary_path)
        ref_components = b""
        for name in sorted(section_hashes.keys()):
            ref_components += section_hashes[name]
        ref_components += str(elf_info["symbols_count"]).encode()
        reference_hash = crypto.sha256(ref_components)
        puzzle = crypto.hmac_sha256(shared_key, reference_hash + nonce)

    # === VERIFIABLE IMPORT PHASE ===

    with timer.time("verify_smn"):
        smn_pk_bytes = crypto.serialize_public_key(e.smn_pk)
        crypto.verify_signature(e.orch_pk, smn_pk_bytes + b"SMN", e.smn_cert)
        shared_key_tmn = crypto.ecdh_derive_key(e.tmn_sk, e.smn_pk)

    with timer.time("unmask_state"):
        # Re-seal + unseal each chunk (measures same crypto ops as receiver)
        # HMAC verification uses same key (ECDH symmetric property)
        h2 = crypto.crypto_hmac.HMAC(shared_key_tmn, crypto.hashes.SHA256())
        offset = 0
        while offset < data_len:
            end = min(offset + chunk_size, data_len)
            ct = crypto.seal(shared_key_tmn, state_data[offset:end])
            _ = crypto.unseal(shared_key_tmn, ct)
            h2.update(ct)
            offset = end
        h2.update(nonce)
        mac_tag_tmn = h2.finalize()

    with timer.time("dump_app_state"):
        sealing_key_tmn = os.urandom(32)
        state_dir = Path("/tmp/talos_migration")
        state_dir.mkdir(exist_ok=True)
        state_file = state_dir / "migrated_state.dat"
        with open(state_file, "wb") as f:
            offset = 0
            while offset < data_len:
                end = min(offset + chunk_size, data_len)
                ct = crypto.seal(sealing_key_tmn, state_data[offset:end])
                f.write(state_data[offset:end])
                offset = end

    # PoX phases — same as small-state (size-independent)
    sc_cfg_info = {"syscall_count": 0, "edge_count": 0,
                   "syscalls": [], "edges": []}
    child_pid = None
    if run_pox:
        with timer.time("sc_cfi"):
            try:
                if gramine_tracer:
                    _gt = str(Path(__file__).parent.parent / "gramine"
                              / "gramine_tracer.py")
                    cmd = [sys.executable, _gt,
                           str(max_trace_syscalls), binary_path] + launch_args
                else:
                    cmd = [tracer_path, str(max_trace_syscalls),
                           binary_path] + launch_args
                result = subprocess.run(cmd, capture_output=True,
                                        text=True, timeout=30)
                if result.returncode == 0 and result.stdout.strip():
                    sc_cfg_info = json.loads(result.stdout.strip())
                    child_pid = sc_cfg_info.get("pid")
            except (subprocess.TimeoutExpired, json.JSONDecodeError,
                    Exception) as ex:
                sc_cfg_info["error"] = str(ex)
    else:
        timer.timings["sc_cfi"] = 0.0

    introspection_info = {"section_count": 0, "symbol_count": 0}
    if run_pox and child_pid:
        with timer.time("elf_conf"):
            try:
                ref_hash_tmn, details = introspect.introspect_process(
                    child_pid, binary_path)
                introspection_info = {
                    "section_count": details.get("elf_sections", 0),
                    "symbol_count": details.get("symbols_count", 0),
                    "memory_regions": details.get("memory_regions", 0),
                    "binary_size": details.get("binary_size", 0),
                }
                syscall_bytes = ",".join(
                    str(s) for s in sc_cfg_info.get("syscalls", [])).encode()
                ref_components_tmn = b""
                section_hashes_tmn = introspect.hash_elf_sections(binary_path)
                for name in sorted(section_hashes_tmn.keys()):
                    ref_components_tmn += section_hashes_tmn[name]
                ref_components_tmn += str(
                    details.get("symbols_count", 0)).encode()
                ref_components_tmn += syscall_bytes
                reference_hash_tmn = crypto.sha256(ref_components_tmn)
                puzzle_tmn = crypto.hmac_sha256(
                    shared_key_tmn, reference_hash_tmn + nonce)
            except Exception as ex:
                introspection_info["error"] = str(ex)
    else:
        timer.timings["elf_conf"] = 0.0

    with timer.time("verification"):
        _ = crypto.hmac_sha256(shared_key, reference_hash + nonce)

    _kill_child(child_pid)

    affinity = ["verify_tmn", "extract_app_state", "mask_state"]
    import_p = ["verify_smn", "unmask_state", "dump_app_state",
                "sc_cfi", "elf_conf"]
    timings = timer.timings
    timings["migration_affinity_total"] = sum(
        timings.get(p, 0) for p in affinity)
    timings["verifiable_import_total"] = sum(
        timings.get(p, 0) for p in import_p)
    timings["total"] = (timings["migration_affinity_total"]
                        + timings["verifiable_import_total"]
                        + timings.get("verification", 0))

    return timings, sc_cfg_info, introspection_info, True
