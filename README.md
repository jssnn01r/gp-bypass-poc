import argparse
import ctypes
import time
from ctypes import wintypes


PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_OPERATION = 0x0008
PROCESS_VM_READ = 0x0010
PROCESS_VM_WRITE = 0x0020
TH32CS_SNAPMODULE = 0x00000008
TH32CS_SNAPMODULE32 = 0x00000010
PAGE_EXECUTE_READWRITE = 0x40
MAX_PATH = 260

PATCHES = {
    "gate": {
        "rva": 0x3375BB5,
        "original": bytes.fromhex("0F842A040000"),
        # Replace JE +0x42A with JMP +0x42B; trailing NOP preserves footprint.
        "patched": bytes.fromhex("E92B04000090"),
    },
    "error-zero": {
        "rva": 0x3375B4E,
        "original": bytes.fromhex("4489C6"),  # mov esi, r8d
        "patched": bytes.fromhex("31F690"),   # xor esi, esi; nop
    },
    "net-authority-zero": {
        "rva": 0xAFBDD71,
        "original": bytes.fromhex("B836FFFFFF"),  # mov eax, ERR_CERT_AUTHORITY_INVALID (-202)
        "patched": bytes.fromhex("31C0909090"),   # xor eax, eax; nop*3 (net::OK)
    },
    "proxy-cert-zero": {
        "rva": 0xAEFCF58,
        "original": bytes.fromhex("B878FFFFFF"),  # mov eax, ERR_PROXY_CERTIFICATE_INVALID (-136)
        "patched": bytes.fromhex("31C0909090"),   # xor eax, eax; nop*3 (net::OK)
    },
    "proxy-connect-result-zero": {
        "rva": 0xAEFCED9,
        "original": bytes.fromhex("89D3"),  # mov ebx, edx (proxy TLS connect result)
        "patched": bytes.fromhex("31DB"),   # xor ebx, ebx (take normal-success path)
    },
    "talon-extension-allow-poc": {
        "rva": 0xFDAE708,
        "original": b"gdhaibkimkeghllnpodfpoamchapggea",
        "patched": b"jcjmlpnbbpojfhcpmfdobgkgneopkdci",
    },
    "traffic-browsing-device": {
        "rva": 0x34F6081,
        # mov r8d,[rsp+58h]; dec r8d (parsed browsing enum, converted to 0..2)
        "original": bytes.fromhex("448B44245841FFC8"),
        # mov r8d,2; nop*2 (force Talon device trust only for browsing)
        "patched": bytes.fromhex("41B8020000009090"),
    },
    "traffic-services-device": {
        "rva": 0x34F6076,
        # mov ecx,[rsp+5Ch]; dec ecx (parsed services enum, converted to 0..2)
        "original": bytes.fromhex("8B4C245CFFC9"),
        # mov ecx,2; nop (force Talon device trust only for services)
        "patched": bytes.fromhex("B90200000090"),
    },
    "traffic-authorities-empty": {
        "rva": 0x34F69DF,
        # jne non-empty-certificate-vector path in authorities.setForTraffic
        "original": bytes.fromhex("755D"),
        # fall through to the empty vector path (reset authorities for that traffic type)
        "patched": bytes.fromhex("9090"),
    },
    "dlp-copy-allow": {
        "rva": 0x349CA91,
        # mov eax,[rsp+80h] — parsed ClipboardEventDecision (internal allow=1)
        "original": bytes.fromhex("8B842480000000"),
        # mov eax,1; nop*2 — shared onCopy/onPaste/onDrag/onDrop decision sink
        "patched": bytes.fromhex("B8010000009090"),
    },
    "dlp-copy-decision-1": {
        "rva": 0x349CA91,
        "original": bytes.fromhex("8B842480000000"),
        "patched": bytes.fromhex("B8010000009090"),
    },
    "dlp-copy-decision-2": {
        "rva": 0x349CA91,
        "original": bytes.fromhex("8B842480000000"),
        "patched": bytes.fromhex("B8020000009090"),
    },
    "dlp-copy-decision-3": {
        "rva": 0x349CA91,
        "original": bytes.fromhex("8B842480000000"),
        "patched": bytes.fromhex("B8030000009090"),
    },
}


class MODULEENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("th32ModuleID", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("GlblcntUsage", wintypes.DWORD),
        ("ProccntUsage", wintypes.DWORD),
        ("modBaseAddr", ctypes.POINTER(ctypes.c_byte)),
        ("modBaseSize", wintypes.DWORD),
        ("hModule", wintypes.HMODULE),
        ("szModule", wintypes.WCHAR * 256),
        ("szExePath", wintypes.WCHAR * MAX_PATH),
    ]


kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
kernel32.OpenProcess.restype = wintypes.HANDLE


def find_chrome(pid: int) -> tuple[int, str]:
    snapshot = kernel32.CreateToolhelp32Snapshot(
        TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid
    )
    if snapshot == wintypes.HANDLE(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        entry = MODULEENTRY32W()
        entry.dwSize = ctypes.sizeof(entry)
        if not kernel32.Module32FirstW(snapshot, ctypes.byref(entry)):
            raise ctypes.WinError(ctypes.get_last_error())
        while True:
            if entry.szModule.lower() == "chrome.dll":
                return ctypes.cast(entry.modBaseAddr, ctypes.c_void_p).value, entry.szExePath
            if not kernel32.Module32NextW(snapshot, ctypes.byref(entry)):
                break
    finally:
        kernel32.CloseHandle(snapshot)
    raise RuntimeError("chrome.dll not found")


def open_process(pid: int, write: bool) -> int:
    access = PROCESS_QUERY_INFORMATION | PROCESS_VM_READ
    if write:
        access |= PROCESS_VM_OPERATION | PROCESS_VM_WRITE
    handle = kernel32.OpenProcess(access, False, pid)
    if not handle:
        raise ctypes.WinError(ctypes.get_last_error())
    return handle


def read(handle: int, address: int, length: int) -> bytes:
    buffer = ctypes.create_string_buffer(length)
    count = ctypes.c_size_t()
    if not kernel32.ReadProcessMemory(
        handle, ctypes.c_void_p(address), buffer, length, ctypes.byref(count)
    ):
        raise ctypes.WinError(ctypes.get_last_error())
    return buffer.raw[: count.value]


def write(handle: int, address: int, data: bytes) -> None:
    old_protect = wintypes.DWORD()
    if not kernel32.VirtualProtectEx(
        handle,
        ctypes.c_void_p(address),
        len(data),
        PAGE_EXECUTE_READWRITE,
        ctypes.byref(old_protect),
    ):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        count = ctypes.c_size_t()
        if not kernel32.WriteProcessMemory(
            handle,
            ctypes.c_void_p(address),
            data,
            len(data),
            ctypes.byref(count),
        ) or count.value != len(data):
            raise ctypes.WinError(ctypes.get_last_error())
        if not kernel32.FlushInstructionCache(handle, ctypes.c_void_p(address), len(data)):
            raise ctypes.WinError(ctypes.get_last_error())
    finally:
        restored = wintypes.DWORD()
        kernel32.VirtualProtectEx(
            handle,
            ctypes.c_void_p(address),
            len(data),
            old_protect.value,
            ctypes.byref(restored),
        )


def main() -> None:
    parser = argparse.ArgumentParser(description="Reversible Prisma Browser certificate verification patch")
    parser.add_argument("mode", choices=("status", "apply", "revert"))
    parser.add_argument("pid", type=int, help="target PrismaAccessBrowser PID")
    parser.add_argument("--strategy", choices=tuple(PATCHES), default="gate")
    parser.add_argument("--wait-seconds", type=float, default=0.0, help="wait for chrome.dll to load")
    args = parser.parse_args()

    selected = PATCHES[args.strategy]
    patch_rva = selected["rva"]
    original = selected["original"]
    patched = selected["patched"]
    deadline = time.monotonic() + max(0.0, args.wait_seconds)
    while True:
        try:
            base, path = find_chrome(args.pid)
            break
        except RuntimeError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.05)
    if "151.26.5.170" not in path:
        raise SystemExit(f"unsupported chrome.dll build: {path}")
    address = base + patch_rva
    handle = open_process(args.pid, args.mode != "status")
    try:
        current = read(handle, address, len(original))
        state = "original" if current == original else "patched" if current == patched else "unexpected"
        print(
            f"pid={args.pid} strategy={args.strategy} module={path} base=0x{base:X} "
            f"address=0x{address:X} bytes={current.hex().upper()} state={state}"
        )
        if args.mode == "apply":
            if current != original:
                raise SystemExit("refusing apply: original bytes do not match")
            write(handle, address, patched)
            print(f"applied={read(handle, address, len(patched)) == patched}")
        elif args.mode == "revert":
            if current != patched:
                raise SystemExit("refusing revert: patched bytes do not match")
            write(handle, address, original)
            print(f"reverted={read(handle, address, len(original)) == original}")
    finally:
        kernel32.CloseHandle(handle)


if __name__ == "__main__":
    main()
