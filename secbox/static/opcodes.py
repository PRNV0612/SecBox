"""Architecture-neutral opcode features.

Instructions from x86/x86-64, ARM/AArch64 and MIPS are mapped onto 16 shared
classes, so the same program compiled for different CPUs (common for IoT
botnets such as Mirai) produces similar histograms. Features:
  - class histogram (16, normalised)
  - class-bigram matrix (16x16 = 256, normalised): captures short idioms such as
    arith->logic loops (hand-rolled crypto/XOR decoders) or sysinfo->cmp
    (timing/CPUID sandbox checks).
"""
from __future__ import annotations

import capstone as cs
import numpy as np

CLASSES = ["mov", "arith", "logic", "cmp", "jmp", "call", "ret", "syscall",
           "stack", "crypto", "simd", "float", "string", "sysinfo", "nop", "other"]
IDX = {c: i for i, c in enumerate(CLASSES)}
N = len(CLASSES)
DIM = N + N * N

# ELF e_machine name (as printed by LIEF) -> capstone (arch, mode, family)
ARCH = {
    "X86_64": (cs.CS_ARCH_X86, cs.CS_MODE_64, "x86"),
    "I386": (cs.CS_ARCH_X86, cs.CS_MODE_32, "x86"),
    "AARCH64": (cs.CS_ARCH_ARM64, cs.CS_MODE_ARM, "arm"),
    "ARM": (cs.CS_ARCH_ARM, cs.CS_MODE_ARM, "arm"),
    "MIPS": (cs.CS_ARCH_MIPS, cs.CS_MODE_MIPS32, "mips"),
}

_X86_ARITH = ("add", "sub", "inc", "dec", "mul", "imul", "div", "idiv", "neg", "adc", "sbb", "adcx", "adox")
_X86_LOGIC = ("and", "or", "xor", "not", "shl", "shr", "sar", "sal", "rol", "ror", "rcl", "rcr", "andn", "bswap")
_X86_STR = ("movs", "stos", "lods", "scas", "cmps")
_X86_SYSINFO = ("cpuid", "rdtsc", "rdtscp", "rdrand", "rdseed", "xgetbv", "sgdt", "sidt", "sldt", "str", "smsw", "in", "out")
_X86_CRYPTO = ("aes", "sha1", "sha256", "pclmul", "vaes", "vpclmul", "gf2p8")

_ARM_ARITH = ("add", "sub", "mul", "mla", "mls", "madd", "msub", "udiv", "sdiv", "neg", "adc", "sbc", "rsb", "rsc", "smull", "umull", "smulh", "umulh")
_ARM_LOGIC = ("and", "orr", "eor", "bic", "orn", "eon", "lsl", "lsr", "asr", "ror", "ubfx", "sbfx", "bfi", "bfxil", "ubfiz", "sbfiz", "mvn", "rev", "clz", "rbit", "uxt", "sxt", "extr")
_ARM_MOV = ("mov", "ldr", "str", "adr", "ldur", "stur", "ldar", "stlr", "ldx", "stx", "lda", "stl", "csel", "csinc", "cset", "csneg", "csinv")
_ARM_SIMD = ("ld1", "ld2", "ld3", "ld4", "st1", "st2", "st3", "st4", "dup", "ins", "umov", "smov", "movi", "zip", "uzp", "trn", "tbl", "tbx", "addv", "cnt", "uaddlv", "ext", "xtn", "shl", "ushr", "sshr")
_MIPS_MOV = ("lw", "sw", "lb", "sb", "lh", "sh", "lbu", "lhu", "move", "li", "lui", "lwl", "lwr", "swl", "swr", "mfhi", "mflo", "mthi", "mtlo", "movn", "movz", "ld", "sd")


_ARM_COND = ("eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "al")


def classify(m: str, fam: str) -> int:
    m = m.lower()
    if fam == "arm":
        m = m.split(".")[0] if m.endswith((".w", ".n")) else m
        if m.startswith("it") and len(m) <= 4:
            return IDX["cmp"]  # Thumb IT block = predicated execution
        c = _classify(m, fam)
        if c == IDX["other"] and len(m) > 3 and m[-2:] in _ARM_COND:
            c = _classify(m[:-2], fam)  # strip ARM32 condition code (moveq -> mov)
        return c
    return _classify(m, fam)


def _classify(m: str, fam: str) -> int:
    if fam == "x86":
        base = m.split()[-1] if m.startswith(("rep", "lock", "bnd", "notrack")) else m
        if base in ("syscall", "sysenter", "int", "int80", "int3"):
            return IDX["syscall"]
        if base in _X86_SYSINFO:
            return IDX["sysinfo"]
        if base.startswith(_X86_CRYPTO):
            return IDX["crypto"]
        if base in ("nop", "endbr64", "endbr32", "pause", "fnop") or base.startswith("nop"):
            return IDX["nop"]
        if base.startswith(_X86_STR):
            return IDX["string"]
        if base.startswith("call"):
            return IDX["call"]
        if base.startswith(("ret", "iret")):
            return IDX["ret"]
        if base.startswith(("j", "loop")):
            return IDX["jmp"]
        if base in ("push", "pop", "pushal", "popal", "pushfq", "popfq", "pushf", "popf", "enter", "leave"):
            return IDX["stack"]
        if base in ("cmp", "test", "bt", "bts", "btr", "btc") or base.startswith(("set",)):
            return IDX["cmp"]
        if base.startswith(("mov", "lea", "xchg", "cmov", "cwd", "cdq", "cqo", "cbw", "cwde", "cdqe", "xlat")):
            return IDX["mov"]
        if base.startswith(_X86_ARITH):
            return IDX["arith"]
        if base.startswith(_X86_LOGIC):
            return IDX["logic"]
        if base.startswith("f"):
            return IDX["float"]
        if base.startswith("cvt"):
            return IDX["simd"]
        if base in ("hlt", "ud2", "cld", "std", "clc", "stc", "cmc"):
            return IDX["other"]
        if base in ("bsf", "bsr", "tzcnt", "lzcnt", "popcnt"):
            return IDX["logic"]
        if base.startswith(("v", "p")) or base.endswith(("ps", "pd", "ss", "sd", "dq")):
            return IDX["simd"]
        return IDX["other"]
    if fam == "arm":
        if m in ("svc", "swi", "hvc", "smc"):
            return IDX["syscall"]
        if m in ("mrs", "msr", "isb", "dsb", "dmb"):
            return IDX["sysinfo"]  # e.g. reading CNTVCT_EL0 for timing checks
        if m.startswith(("aes", "sha", "pmull")):
            return IDX["crypto"]
        if m in ("nop", "hint", "bti", "yield", "pacia", "autia", "paciasp", "autiasp"):
            return IDX["nop"]
        if m in ("bl", "blr", "blx") or m.startswith(("bl.", "blx")):
            return IDX["call"]
        if m in ("ret", "retaa", "retab"):
            return IDX["ret"]
        if m in ("b", "br", "bx", "cbz", "cbnz", "tbz", "tbnz") or (m.startswith("b") and len(m) <= 4 and not m.startswith(("bic", "bfi", "bfc"))) or m.startswith("b."):
            return IDX["jmp"]
        if m.startswith(("push", "pop", "stp", "ldp", "stm", "ldm", "vpush", "vpop")):
            return IDX["stack"]
        if m.startswith(("cmp", "cmn", "tst", "teq", "ccmp", "ccmn", "fcmp")):
            return IDX["cmp"] if not m.startswith("fcmp") else IDX["float"]
        if m.startswith("f"):
            return IDX["float"]
        if m.startswith(("v",)) or m.startswith(_ARM_SIMD):
            return IDX["simd"]
        if m.startswith(_ARM_MOV):
            return IDX["mov"]
        if m.startswith(_ARM_ARITH):
            return IDX["arith"]
        if m.startswith(_ARM_LOGIC):
            return IDX["logic"]
        return IDX["other"]
    if fam == "mips":
        if m in ("syscall", "break", "teq"):
            return IDX["syscall"]
        if m in ("rdhwr", "mfc0", "mtc0"):
            return IDX["sysinfo"]
        if m in ("nop", "ssnop", "ehb"):
            return IDX["nop"]
        if m in ("jal", "jalr", "bal", "bgezal", "bltzal"):
            return IDX["call"]
        if m == "jr":
            return IDX["ret"]  # overwhelmingly `jr $ra`
        if m in ("j", "b") or m.startswith(("beq", "bne", "bgt", "blt", "bge", "ble", "bc1")):
            return IDX["jmp"]
        if m.startswith(("slt", "c.")):
            return IDX["cmp"]
        if m.startswith(_MIPS_MOV):
            return IDX["mov"]
        if m.startswith(("add", "sub", "mul", "div", "madd", "msub", "neg", "dadd", "dsub")):
            return IDX["arith"]
        if m.startswith(("and", "or", "xor", "nor", "sll", "srl", "sra", "rotr", "dsll", "dsrl", "ext", "ins", "seb", "seh", "wsbh")):
            return IDX["logic"]
        if m.endswith((".s", ".d")) or m.startswith(("lwc1", "swc1", "ldc1", "sdc1", "mfc1", "mtc1")):
            return IDX["float"]
        return IDX["other"]
    return IDX["other"]


def _arm_mode(chunks) -> int:
    """ARM32 binaries may be classic ARM or Thumb-2 (the armhf default). Decode a
    16 KB sample both ways and keep the mode with fewer undecodable bytes."""
    sample = b"".join(c for c, _ in chunks)[:16384]
    best, best_bad = cs.CS_MODE_ARM, None
    for mode in (cs.CS_MODE_ARM, cs.CS_MODE_THUMB):
        md = cs.Cs(cs.CS_ARCH_ARM, mode)
        md.skipdata = True
        bad = sum(1 for *_, mn, _o in md.disasm_lite(sample, 0) if mn == ".byte")
        if best_bad is None or bad < best_bad:
            best, best_bad = mode, bad
    return best


def opcode_features(chunks: list[tuple[bytes, int]], machine: str, big_endian: bool = False,
                    cap: int = 512 * 1024) -> tuple[np.ndarray, dict]:
    """chunks: [(code_bytes, virtual_address)] of executable regions, in order."""
    out = np.zeros(DIM, dtype=np.float32)
    info = {"arch": machine, "instructions": 0, "disassembled_bytes": 0, "supported": False,
            "sysinfo_mnemonics": {}}
    spec = ARCH.get(machine)
    if spec is None:
        return out, info
    arch, mode, fam = spec
    if fam == "mips":
        mode |= cs.CS_MODE_BIG_ENDIAN if big_endian else cs.CS_MODE_LITTLE_ENDIAN
    if machine == "ARM":
        mode = _arm_mode(chunks)
    md = cs.Cs(arch, mode)
    md.skipdata = True  # keep going over embedded data / bad bytes
    hist = np.zeros(N, dtype=np.float64)
    big = np.zeros((N, N), dtype=np.float64)
    prev, left = -1, cap
    sysinfo: dict[str, int] = {}
    for code, va in chunks:
        if left <= 0:
            break
        code = code[:left]
        left -= len(code)
        info["disassembled_bytes"] += len(code)
        for _addr, _size, mnem, ops in md.disasm_lite(code, va):
            c = classify(mnem, fam)
            if fam == "arm" and ((mnem.startswith(("pop", "ldm")) and "pc" in ops)
                                 or (mnem.startswith("bx") and ops == "lr")):
                c = IDX["ret"]
            hist[c] += 1
            if prev >= 0:
                big[prev, c] += 1
            prev = c
            if c == IDX["sysinfo"]:
                sysinfo[mnem] = sysinfo.get(mnem, 0) + 1
    n = hist.sum()
    info.update(instructions=int(n), supported=True, sysinfo_mnemonics=sysinfo,
                class_counts={CLASSES[i]: int(hist[i]) for i in range(N) if hist[i]})
    if n:
        out[:N] = hist / n
        b = big.sum()
        if b:
            out[N:] = (big / b).flatten()
    return out, info
