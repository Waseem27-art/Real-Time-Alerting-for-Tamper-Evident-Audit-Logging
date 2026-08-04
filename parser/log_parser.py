"""
log_parser.py
Parser for Nitro batch audit logs.

LOG FORMAT AND DECODING (important):
Nitro records are DECODED TO SYSCALL NAMES at capture time by Nitro's own
Decoder.py (its sys_map converts each syscall number to a name before writing),
so a Nitro log line looks like:

  LOG_MESSAGE kernel_ts_time: <ts>, size: <size>, syscall_num: <n>, crypt_enc: <hex>
      SYSCALL: (name)
      PID : (pid)           ← note: space before colon
      PATH: (b'/some/path') [optional — bytes literal format]
      FD: (num)             [optional]
      ADDR: (num)           [optional — mmap]
      FLAG&PROT: (num)      [optional — mmap / mprotect]
      FAMILY: (num)         [optional — socket]
      TYPE: (num)           [optional — socket]
      PROTOCOL: (num)       [optional — socket]
      KILLED_PID: (num)     [optional — kill/tgkill]
      OFD: (num)            [optional — dup2/dup3]
      FDIN: (num)           [optional — tee/splice]
      FDOUT: (num)          [optional — tee/splice]
      LEN: (num)            [optional — tee/splice / mprotect]
      START: (num)          [optional — mprotect]
      REQUEST: (num)        [optional — ptrace]
      P_PID: (num)          [optional — ptrace]
      FLAG: (num)           [optional — clone/clone3]
      ERROR_CODE: (num)     [optional — exit/exit_group]
      USOCKVEC: (num)       [optional — socketpair]
      U_SOCKADDR: (num)     [optional — accept/connect/etc.]
      U_ADDRLEN: (num)      [optional — accept/connect/etc.]
      RUID/EUID/SUID/RGID/EGID/SGID: (num)  [optional — setresuid etc.]
      ARG: (...)            [optional — openat flags]

This parser reads the syscall NAME directly from the "SYSCALL: (<name>)" field
by regex (SYSCALL_LINE below). It does NOT map syscall numbers itself — the
number->name mapping lives entirely in Nitro's Decoder.py and is applied before
this parser ever sees the log. There is therefore no syscall-number table in
this module; adding one would be misleading, since raw numbers never reach here.
(The `syscall_num` field in the batch header is the COUNT of syscalls declared
in that batch, not an index into any map.)

SYSCALL COVERAGE:
Nitro instruments 68 syscalls (68 enter-tracepoints in Nitro.c; a matching
68-entry sys_map numbered 0-67 in Decoder.py). These span process/execution
control (execve, execveat, fork, vfork, clone, clone3, kill, tgkill, ptrace,
exit, exit_group), file/directory operations (open, openat, creat, truncate,
ftruncate, unlink, unlinkat, mkdir, mkdirat, rmdir, chdir, fchdir, chmod,
fchmod, fchmodat, mknod, mknodat, dup, dup2, dup3, fcntl, tee, splice,
vmsplice, read, readv, pread64, preadv, preadv2, write, writev, pwrite64,
pwritev, pwritev2), privilege changes (setuid, setgid, setresuid, setresgid,
setregid, setfsuid, setfsgid), memory (mmap, mprotect), and network activity
(socket, socketpair, connect, accept, accept4, sendto, sendmsg, sendmmsg,
recvfrom, recvmsg, recvmmsg, getpeername, pipe, pipe2).

NOTE: Nitro's set does NOT include the rename family (rename/renameat/
renameat2); any rename-based feature downstream is therefore constant-zero.
The authoritative syscall list is Decoder.py's sys_map; consult it rather than
duplicating it here.
"""

import re
from dataclasses import dataclass, field
from typing import List, Optional, Dict, Any


@dataclass
class SyscallRecord:
    """One syscall entry within a batch."""
    name: str
    pid: Optional[int] = None
    path: Optional[str] = None
    fd: Optional[int] = None
    killed_pid: Optional[int] = None
    # All other fields stored here (addr, flag_prot, family, type, protocol, etc.)
    extra_fields: Dict[str, Any] = field(default_factory=dict)


@dataclass
class Batch:
    """One LOG_MESSAGE batch from a Nitro log."""
    kernel_ts: int           # kernel_ts_time value (0 for init batches)
    size: int                # byte size of this batch
    syscall_num: int         # number of syscalls declared in header
    crypt_enc: str           # cryptographic tag (hex string)
    syscalls: List[SyscallRecord] = field(default_factory=list)
    batch_index: int = 0     # position in file (0-indexed)

    @property
    def syscall_names(self) -> List[str]:
        return [s.name for s in self.syscalls]

    @property
    def unique_pids(self) -> set:
        return {s.pid for s in self.syscalls if s.pid is not None}

    @property
    def unique_paths(self) -> set:
        return {s.path for s in self.syscalls if s.path is not None}

    @property
    def unique_fds(self) -> set:
        return {s.fd for s in self.syscalls if s.fd is not None}


# ── Regex patterns ────────────────────────────────────────────────────────────

BATCH_HEADER = re.compile(
    r'LOG_MESSAGE\s+kernel_ts_time:\s*(\d+),\s*'
    r'size:\s*(\d+),\s*'
    r'syscall_num:\s*(\d+),\s*'
    r'crypt_enc:\s*(0x[0-9a-fA-F]+)'
)

SYSCALL_LINE = re.compile(r'SYSCALL:\s*\(([^)]+)\)')
PID_LINE     = re.compile(r'PID\s*:\s*\((\d+)\)')

# PATH: handles b'/path', b"/path", and b'path with spaces'
# Also handles escaped quotes within the path (edge case)
PATH_LINE    = re.compile(r"PATH:\s*\(b['\"]([^'\"]*)['\"](?:[^)]*)\)")

# Standard integer fields
FD_LINE      = re.compile(r'\bFD:\s*\((\d+)\)')
KILLED_LINE  = re.compile(r'KILLED_PID:\s*\((\d+)\)')
ADDR_LINE    = re.compile(r'\bADDR:\s*\((-?\d+)\)')
FLAGPROT_LINE = re.compile(r'FLAG&PROT:\s*\((-?\d+)\)')
FAMILY_LINE  = re.compile(r'\bFAMILY:\s*\((\d+)\)')
TYPE_LINE    = re.compile(r'\bTYPE:\s*\((\d+)\)')
PROTOCOL_LINE = re.compile(r'\bPROTOCOL:\s*\((\d+)\)')
OFD_LINE     = re.compile(r'\bOFD:\s*\((\d+)\)')
FDIN_LINE    = re.compile(r'\bFDIN:\s*\((\d+)\)')
FDOUT_LINE   = re.compile(r'\bFDOUT:\s*\((\d+)\)')
LEN_LINE     = re.compile(r'\bLEN:\s*\((\d+)\)')
START_LINE   = re.compile(r'\bSTART:\s*\((-?\d+)\)')
FLAG_LINE    = re.compile(r'\bFLAG:\s*\((-?\d+)\)')
REQUEST_LINE = re.compile(r'\bREQUEST:\s*\((\d+)\)')
P_PID_LINE   = re.compile(r'\bP_PID:\s*\((\d+)\)')
ERROR_LINE   = re.compile(r'\bERROR_CODE:\s*\((-?\d+)\)')
USOCKVEC_LINE = re.compile(r'\bUSOCKVEC:\s*\((-?\d+)\)')
U_SOCKADDR_LINE = re.compile(r'\bU_SOCKADDR:\s*\((-?\d+)\)')
U_ADDRLEN_LINE  = re.compile(r'\bU_ADDRLEN:\s*\((-?\d+)\)')

# UID/GID fields
RUID_LINE   = re.compile(r'\bRUID:\s*\((-?\d+)\)')
EUID_LINE   = re.compile(r'\bEUID:\s*\((-?\d+)\)')
SUID_LINE   = re.compile(r'\bSUID:\s*\((-?\d+)\)')
RGID_LINE   = re.compile(r'\bRGID:\s*\((-?\d+)\)')
EGID_LINE   = re.compile(r'\bEGID:\s*\((-?\d+)\)')
SGID_LINE   = re.compile(r'\bSGID:\s*\((-?\d+)\)')

# All extra field patterns in one list for clean iteration
_EXTRA_FIELD_PATTERNS = [
    ('addr',       ADDR_LINE),
    ('flag_prot',  FLAGPROT_LINE),
    ('family',     FAMILY_LINE),
    ('type',       TYPE_LINE),
    ('protocol',   PROTOCOL_LINE),
    ('ofd',        OFD_LINE),
    ('fdin',       FDIN_LINE),
    ('fdout',      FDOUT_LINE),
    ('len',        LEN_LINE),
    ('start',      START_LINE),
    ('flag',       FLAG_LINE),
    ('request',    REQUEST_LINE),
    ('p_pid',      P_PID_LINE),
    ('error_code', ERROR_LINE),
    ('usockvec',   USOCKVEC_LINE),
    ('u_sockaddr', U_SOCKADDR_LINE),
    ('u_addrlen',  U_ADDRLEN_LINE),
    ('ruid',       RUID_LINE),
    ('euid',       EUID_LINE),
    ('suid',       SUID_LINE),
    ('rgid',       RGID_LINE),
    ('egid',       EGID_LINE),
    ('sgid',       SGID_LINE),
]


def parse_log(filepath: str) -> List[Batch]:
    """
    Parse a Nitro log file and return a list of Batch objects.
    Each Batch contains its header fields and a list of SyscallRecords.
    """
    with open(filepath, 'r', errors='replace') as f:
        content = f.read()

    # Split the file into raw batch strings at every LOG_MESSAGE
    raw_batches = re.split(r'(?=LOG_MESSAGE)', content)
    raw_batches = [b.strip() for b in raw_batches if b.strip()]

    batches = []
    for idx, raw in enumerate(raw_batches):
        batch = _parse_single_batch(raw, idx)
        if batch is not None:
            batches.append(batch)

    return batches


def _parse_single_batch(raw: str, idx: int) -> Optional[Batch]:
    """Parse one raw batch string into a Batch object."""
    header_match = BATCH_HEADER.search(raw)
    if not header_match:
        return None

    batch = Batch(
        kernel_ts   = int(header_match.group(1)),
        size        = int(header_match.group(2)),
        syscall_num = int(header_match.group(3)),
        crypt_enc   = header_match.group(4),
        batch_index = idx,
    )

    # Parse syscall records from lines after the header
    lines = raw[header_match.end():].splitlines()

    current_syscall: Optional[SyscallRecord] = None
    for line in lines:
        line = line.strip()
        if not line:
            continue

        # New SYSCALL line → save previous and start new
        syscall_m = SYSCALL_LINE.search(line)
        if syscall_m:
            if current_syscall is not None:
                batch.syscalls.append(current_syscall)
            current_syscall = SyscallRecord(name=syscall_m.group(1))
            continue

        if current_syscall is None:
            continue  # skip lines before first SYSCALL

        # PID (note: Nitro logs "PID : (n)" with space before colon)
        pid_m = PID_LINE.search(line)
        if pid_m:
            current_syscall.pid = int(pid_m.group(1))
            continue

        # PATH — stored as bytes literal b'/path' in Nitro output
        path_m = PATH_LINE.search(line)
        if path_m:
            current_syscall.path = path_m.group(1)
            continue

        # FD — use \b to avoid matching FDIN/FDOUT
        fd_m = FD_LINE.search(line)
        if fd_m:
            current_syscall.fd = int(fd_m.group(1))
            continue

        # KILLED_PID
        killed_m = KILLED_LINE.search(line)
        if killed_m:
            current_syscall.killed_pid = int(killed_m.group(1))
            continue

        # All remaining structured fields → stored in extra_fields
        for field_name, pattern in _EXTRA_FIELD_PATTERNS:
            m = pattern.search(line)
            if m:
                current_syscall.extra_fields[field_name] = int(m.group(1))
                break

    # Don't forget the last syscall
    if current_syscall is not None:
        batch.syscalls.append(current_syscall)

    return batch


if __name__ == '__main__':
    import sys
    if len(sys.argv) < 2:
        print("Usage: python3 log_parser.py <logfile>")
        sys.exit(1)

    filepath = sys.argv[1]
    batches = parse_log(filepath)
    total_syscalls = sum(len(b.syscalls) for b in batches)
    print(f"Parsed {len(batches)} batches from {filepath}")
    print(f"Total syscalls recorded: {total_syscalls}")
    print(f"\nFirst 3 batches:")
    for b in batches[:3]:
        print(f"  Batch {b.batch_index}: ts={b.kernel_ts}, "
              f"{len(b.syscalls)} syscalls, "
              f"pids={b.unique_pids}, "
              f"calls={b.syscall_names}")

    # Batch count sanity check
    zero_ts = sum(1 for b in batches if b.kernel_ts == 0)
    if zero_ts:
        print(f"\nNote: {zero_ts} batches have kernel_ts=0 (kernel init — expected)")
