# list_ebpf_map_fds.py
#
# volshell script (Volatility 3, Linux mode). Produces two tables:
#
#   Table 1 - fd -> map : every file descriptor open against an eBPF map,
#             and which process holds it (walks tasks + fds, matches
#             file->f_op against the kernel symbol bpf_map_fops).
#
#   Table 2 - program -> map : every loaded eBPF program (enumerated via the
#             built-in linux.ebpf plugin, which walks prog_idr) and the maps
#             it uses, read from prog->aux->used_maps[].
#
# Run with:
#   volshell -f image.lime -l --script list_ebpf_map_fds.py
#   (or, from the interactive shell:  rs('list_ebpf_map_fds.py')  )

from volatility3.framework import exceptions
from volatility3.framework.objects import utility
from volatility3.plugins.linux import lsof
from volatility3.plugins.linux import ebpf
from volatility3.framework import automagic
from volatility3.framework import plugins as framework_plugins

# enum bpf_map_type -> name (common values; may vary by kernel version,
# the raw value remains authoritative).
BPF_MAP_TYPE = {
    0: "UNSPEC", 1: "HASH", 2: "ARRAY", 3: "PROG_ARRAY", 4: "PERF_EVENT_ARRAY",
    5: "PERCPU_HASH", 6: "PERCPU_ARRAY", 7: "STACK_TRACE", 8: "CGROUP_ARRAY",
    9: "LRU_HASH", 10: "LRU_PERCPU_HASH", 11: "LPM_TRIE", 12: "ARRAY_OF_MAPS",
    13: "HASH_OF_MAPS", 14: "DEVMAP", 15: "SOCKMAP", 16: "CPUMAP", 17: "XSKMAP",
    18: "SOCKHASH", 19: "CGROUP_STORAGE", 20: "REUSEPORT_SOCKARRAY",
    21: "PERCPU_CGROUP_STORAGE", 22: "QUEUE", 23: "STACK", 24: "SK_STORAGE",
    25: "DEVMAP_HASH", 26: "STRUCT_OPS", 27: "RINGBUF", 28: "INODE_STORAGE",
    29: "TASK_STORAGE", 30: "BLOOM_FILTER", 31: "USER_RINGBUF", 32: "CGRP_STORAGE",
    33: "ARENA",
}

# enum bpf_prog_type -> name (common values; may vary by kernel version).
BPF_PROG_TYPE = {
    0: "UNSPEC", 1: "SOCKET_FILTER", 2: "KPROBE", 3: "SCHED_CLS", 4: "SCHED_ACT",
    5: "TRACEPOINT", 6: "XDP", 7: "PERF_EVENT", 8: "CGROUP_SKB", 9: "CGROUP_SOCK",
    10: "LWT_IN", 11: "LWT_OUT", 12: "LWT_XMIT", 13: "SOCK_OPS", 14: "SK_SKB",
    15: "CGROUP_DEVICE", 16: "SK_MSG", 17: "RAW_TRACEPOINT", 18: "CGROUP_SOCK_ADDR",
    19: "LWT_SEG6LOCAL", 20: "LIRC_MODE2", 21: "SK_REUSEPORT", 22: "FLOW_DISSECTOR",
    23: "CGROUP_SYSCTL", 24: "RAW_TRACEPOINT_WRITABLE", 25: "CGROUP_SOCKOPT",
    26: "TRACING", 27: "STRUCT_OPS", 28: "EXT", 29: "LSM", 30: "SK_LOOKUP",
    31: "SYSCALL", 32: "NETFILTER",
}

kernel_name = self.config["kernel"]
vmlinux = context.modules[kernel_name]
has_bpf_map_type = vmlinux.has_type("bpf_map")

# Pointer values read by Volatility are masked with the layer's address_mask
# (canonical high bits stripped), whereas raw bytes read by hand keep the full
# 64 bits. To use a map's kernel address as a join key on both sides, normalize
# every address through the same mask first.
try:
    _addr_mask = context.layers[vmlinux.layer_name].address_mask
except Exception:
    _addr_mask = (1 << 48) - 1


def norm_addr(addr):
    return (addr & _addr_mask) if isinstance(addr, int) else addr


def _safe_int(obj):
    try:
        return int(obj)
    except (exceptions.InvalidAddressException, AttributeError, TypeError):
        return None


def map_summary(bpf_map):
    """Return (id, name, type_name) for a bpf_map object. Fields that are
    absent/unreadable fall back to defaults."""
    mid = _safe_int(getattr(bpf_map, "id", None))
    mid = mid if mid is not None else "?"
    try:
        mname = utility.array_to_string(bpf_map.name)
    except (exceptions.InvalidAddressException, AttributeError):
        mname = ""
    mt = _safe_int(getattr(bpf_map, "map_type", None))
    mtype = BPF_MAP_TYPE.get(mt, str(mt)) if mt is not None else "?"
    return mid, mname, mtype


# =====================================================================
# Table 1 : fd -> map
# =====================================================================
print("=" * 70)
print(" Table 1 - file descriptors pointing to eBPF maps")
print("=" * 70)

# Correlation state shared by tables 1, 2 and 3, keyed by the map's kernel
# address (the exact identity common to both the fd side and the program side).
map_holders = {}   # map_addr -> set of (pid, comm)        (user processes via fd)
map_programs = {}  # map_addr -> set of (prog_id, prog_name)
map_meta = {}      # map_addr -> (map_id, map_name, map_type)

if not vmlinux.has_symbol("bpf_map_fops"):
    print("[!] Symbol 'bpf_map_fops' not found: cannot detect map fds.")
else:
    bpf_map_fops_addr = vmlinux.get_absolute_symbol_address("bpf_map_fops")

    fd_rows = []
    seen = set()  # dedup: threads share the fd table

    for fd_internal in lsof.Lsof.list_fds(context, kernel_name):
        task = fd_internal.task
        fd_num, filp, _full_path = fd_internal.fd_fields

        # Reliable identification: f_op == bpf_map_fops
        fop = _safe_int(getattr(filp, "f_op", None))
        if fop != bpf_map_fops_addr:
            continue

        tgid = int(task.tgid)
        fd_num = int(fd_num)
        key = (tgid, fd_num)
        if key in seen:
            continue
        seen.add(key)

        comm = utility.array_to_string(task.comm)
        map_addr = _safe_int(getattr(filp, "private_data", None))

        mid, mname, mtype = "?", "", "?"
        if has_bpf_map_type and map_addr:
            try:
                bpf_map = vmlinux.object("bpf_map", offset=map_addr, absolute=True)
                mid, mname, mtype = map_summary(bpf_map)
            except exceptions.InvalidAddressException:
                pass

        # Record the (user process -> map) side of the correlation.
        if map_addr:
            mkey = norm_addr(map_addr)
            map_holders.setdefault(mkey, set()).add((tgid, comm))
            map_meta[mkey] = (mid, mname, mtype)

        fd_rows.append({
            "pid": tgid, "tid": int(task.pid), "comm": comm, "fd": fd_num,
            "map_addr": map_addr, "id": mid, "name": mname, "type": mtype,
        })

    if not fd_rows:
        print("[*] No fd pointing to an eBPF map found.")
    else:
        print(f"[*] {len(fd_rows)} fds pointing to eBPF maps found.\n")
        print(f"{'PID':>7} {'TID':>7}  {'COMM':<16} {'FD':>4}  "
              f"{'MAP_ID':>7}  {'TYPE':<16} {'NAME':<16} ADDRESS")
        print("-" * 90)
        for r in fd_rows:
            addr = hex(r["map_addr"]) if r["map_addr"] else "?"
            print(f"{r['pid']:>7} {r['tid']:>7}  {r['comm']:<16} {r['fd']:>4}  "
                  f"{str(r['id']):>7}  {r['type']:<16} {r['name']:<16} {addr}")


# =====================================================================
# Table 2 : eBPF program -> map
# =====================================================================
print("\n" + "=" * 70)
print(" Table 2 - eBPF programs and the maps they use")
print("=" * 70)

# Pointer width for reading the used_maps[] array (struct bpf_map **).
try:
    ptr_size = vmlinux.get_type("pointer").size
except Exception:
    ptr_size = 8
kernel_layer = context.layers[vmlinux.layer_name]

# get_ebpf_programs() is an *instance* method (unlike Lsof.list_fds, which is a
# classmethod), so the plugin must be instantiated first. We build it the same
# way volshell's gt()/dpo() do internally: via construct_plugin(), which re-runs
# the (cached) automagic against the current context to satisfy the kernel
# requirement.
ebpf_programs = None
try:
    automagics = automagic.choose_automagic(automagic.available(context), ebpf.EBPF)
    ebpf_plugin = framework_plugins.construct_plugin(
        context, automagics, ebpf.EBPF, "plugins.volshell_ebpf", None, None
    )
    ebpf_programs = ebpf_plugin.get_ebpf_programs(context, kernel_name)
except Exception as err:
    print(f"[!] Could not instantiate the linux.ebpf plugin: {err}")
    print("    Requires a recent Volatility 3 with the linux.ebpf module.")
    ebpf_programs = []

prog_rows = []
for prog in ebpf_programs:
    try:
        aux = prog.aux
    except exceptions.InvalidAddressException:
        continue

    pid_ = _safe_int(getattr(aux, "id", None))
    prog_id = pid_ if pid_ is not None else "?"
    try:
        prog_name = utility.array_to_string(aux.name)
    except (exceptions.InvalidAddressException, AttributeError):
        prog_name = ""
    pt = _safe_int(getattr(prog, "type", None))
    prog_type = BPF_PROG_TYPE.get(pt, str(pt)) if pt is not None else "?"

    cnt = _safe_int(getattr(aux, "used_map_cnt", None)) or 0
    used_maps_addr = _safe_int(getattr(aux, "used_maps", None)) or 0

    if used_maps_addr == 0 or cnt <= 0:
        prog_rows.append((prog_id, prog_name, prog_type, "-", "", "-"))
        continue

    cnt = min(cnt, 4096)  # safety bound against corrupted counts
    for i in range(cnt):
        try:
            raw = kernel_layer.read(used_maps_addr + i * ptr_size, ptr_size)
        except exceptions.InvalidAddressException:
            continue
        map_addr = int.from_bytes(raw, "little")
        if not map_addr:
            continue
        try:
            bpf_map = vmlinux.object("bpf_map", offset=map_addr, absolute=True)
        except exceptions.InvalidAddressException:
            continue
        mid, mname, mtype = map_summary(bpf_map)
        prog_rows.append((prog_id, prog_name, prog_type, mid, mname, mtype))

        # Record the (program -> map) side of the correlation.
        mkey = norm_addr(map_addr)
        map_programs.setdefault(mkey, set()).add((prog_id, prog_name))
        map_meta[mkey] = (mid, mname, mtype)

if not prog_rows:
    print("[*] No eBPF program found (or linux.ebpf unavailable in this version).")
else:
    print(f"[*] {len(prog_rows)} program/map associations found.\n")
    print(f"{'PROG_ID':>7}  {'PROG_NAME':<16} {'PROG_TYPE':<18} "
          f"{'MAP_ID':>6}  {'MAP_TYPE':<16} MAP_NAME")
    print("-" * 90)
    for prog_id, prog_name, prog_type, mid, mname, mtype in prog_rows:
        print(f"{str(prog_id):>7}  {prog_name:<16} {prog_type:<18} "
              f"{str(mid):>6}  {mtype:<16} {mname}")


# =====================================================================
# Table 3 : user process -> eBPF program, correlated by shared maps
# =====================================================================
# A user process and an eBPF program are linked when they reference the SAME
# map object: the process holds an fd to it (recorded in table 1) and the
# program lists it in aux->used_maps (recorded in table 2). The join key is the
# map's kernel address, which is identical on both sides for the same object.
print("\n" + "=" * 70)
print(" Table 3 - user processes linked to eBPF programs via shared maps")
print("=" * 70)

links = []  # (pid, comm, prog_id, prog_name, map_id, map_name, map_type)
for map_addr, holders in map_holders.items():
    progs = map_programs.get(map_addr)
    if not progs:
        # Map held by a process but used by no enumerated program: no link.
        continue
    mid, mname, mtype = map_meta.get(map_addr, ("?", "", "?"))
    for pid, comm in sorted(holders, key=lambda h: (h[0], h[1])):
        for prog_id, prog_name in sorted(progs, key=lambda p: (str(p[0]), p[1])):
            links.append((pid, comm, prog_id, prog_name, mid, mname, mtype))

if not links:
    print("[*] No process <-> program link found through shared maps.")
    print("    (Requires table 1 to have run, and at least one map shared")
    print("     between a holding process and an enumerated program.)")
else:
    print(f"[*] {len(links)} process <-> program links via shared maps.\n")
    print(f"{'PID':>7} {'COMM':<16}  {'PROG_ID':>7} {'PROG_NAME':<16} "
          f"{'MAP_ID':>6} {'MAP_TYPE':<16} SHARED_MAP_NAME")
    print("-" * 95)
    for pid, comm, prog_id, prog_name, mid, mname, mtype in links:
        print(f"{pid:>7} {comm:<16}  {str(prog_id):>7} {prog_name:<16} "
              f"{str(mid):>6} {mtype:<16} {mname}")
