"""
TALOS ELF Introspection — /proc/pid/maps + ELF header parsing.
"""
import os
import struct
import hashlib


def read_proc_maps(pid):
    """Read /proc/pid/maps and return list of (start, end, perms, path)."""
    regions = []
    maps_path = f"/proc/{pid}/maps"
    try:
        with open(maps_path, "r") as f:
            for line in f:
                parts = line.strip().split(None, 5)
                if len(parts) < 5:
                    continue
                addr_range = parts[0].split("-")
                start = int(addr_range[0], 16)
                end = int(addr_range[1], 16)
                perms = parts[1]
                path = parts[5] if len(parts) > 5 else ""
                regions.append((start, end, perms, path.strip()))
    except (PermissionError, FileNotFoundError):
        pass
    return regions


def read_proc_mem_region(pid, start, size, max_bytes=4096):
    """Read bytes from /proc/pid/mem at given offset."""
    mem_path = f"/proc/{pid}/mem"
    read_size = min(size, max_bytes)
    try:
        with open(mem_path, "rb") as f:
            f.seek(start)
            return f.read(read_size)
    except (PermissionError, OSError):
        return b""


def parse_elf_header(binary_path):
    """Parse ELF header and section headers from binary on disk."""
    info = {"sections": [], "symbols_count": 0, "binary_size": 0}
    try:
        info["binary_size"] = os.path.getsize(binary_path)
        with open(binary_path, "rb") as f:
            magic = f.read(4)
            if magic != b"\x7fELF":
                return info
            ei_class = struct.unpack("B", f.read(1))[0]
            is_64 = (ei_class == 2)
            f.seek(0)
            if is_64:
                # ELF64 header
                hdr = f.read(64)
                e_shoff = struct.unpack_from("<Q", hdr, 40)[0]
                e_shentsize = struct.unpack_from("<H", hdr, 58)[0]
                e_shnum = struct.unpack_from("<H", hdr, 60)[0]
                e_shstrndx = struct.unpack_from("<H", hdr, 62)[0]

                # Read section header string table
                f.seek(e_shoff + e_shstrndx * e_shentsize)
                shstr_hdr = f.read(e_shentsize)
                shstr_offset = struct.unpack_from("<Q", shstr_hdr, 24)[0]
                shstr_size = struct.unpack_from("<Q", shstr_hdr, 32)[0]
                f.seek(shstr_offset)
                shstrtab = f.read(shstr_size)

                # Parse each section
                for i in range(e_shnum):
                    f.seek(e_shoff + i * e_shentsize)
                    sh = f.read(e_shentsize)
                    sh_name_idx = struct.unpack_from("<I", sh, 0)[0]
                    sh_type = struct.unpack_from("<I", sh, 4)[0]
                    sh_offset = struct.unpack_from("<Q", sh, 24)[0]
                    sh_size = struct.unpack_from("<Q", sh, 32)[0]

                    # Get section name
                    name_end = shstrtab.find(b"\x00", sh_name_idx)
                    name = shstrtab[sh_name_idx:name_end].decode("ascii", errors="replace")

                    info["sections"].append({
                        "name": name, "type": sh_type,
                        "offset": sh_offset, "size": sh_size
                    })
                    # SHT_SYMTAB=2, SHT_DYNSYM=11
                    if sh_type in (2, 11) and sh_size > 0:
                        info["symbols_count"] += sh_size // 24  # Elf64_Sym = 24 bytes
    except Exception:
        pass
    return info


def hash_elf_sections(binary_path, section_names=(".text", ".data", ".rodata")):
    """Hash specified ELF sections for integrity verification."""
    section_hashes = {}
    try:
        elf = parse_elf_header(binary_path)
        with open(binary_path, "rb") as f:
            for sec in elf["sections"]:
                if sec["name"] in section_names and sec["size"] > 0:
                    f.seek(sec["offset"])
                    data = f.read(sec["size"])
                    section_hashes[sec["name"]] = hashlib.sha256(data).digest()
    except Exception:
        pass
    return section_hashes


def introspect_process(pid, binary_path):
    """
    Full TALOS introspection: memory layout + ELF verification.
    Returns (reference_hash, details_dict).
    """
    regions = read_proc_maps(pid)
    elf_info = parse_elf_header(binary_path)
    section_hashes = hash_elf_sections(binary_path)

    # Build composite reference: regions + section hashes + symbol count
    hasher = hashlib.sha256()
    for start, end, perms, path in regions:
        hasher.update(f"{start:x}-{end:x} {perms} {path}\n".encode())
    for name in sorted(section_hashes.keys()):
        hasher.update(section_hashes[name])
    hasher.update(str(elf_info["symbols_count"]).encode())

    details = {
        "memory_regions": len(regions),
        "elf_sections": len(elf_info["sections"]),
        "symbols_count": elf_info["symbols_count"],
        "binary_size": elf_info["binary_size"],
        "section_hashes": {k: v.hex()[:16] for k, v in section_hashes.items()},
    }
    return hasher.digest(), details
