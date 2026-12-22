/*
  SecBox rules: behaviours of modern Linux threats and sandbox evasion.
  These are *heuristic* rules: each one is evidence, not a verdict. Severity
  in meta feeds the rule-based layer; the ML models make the final call.
*/
import "elf"

rule SECBOX_Container_Sandbox_Probe
{
  meta:
    description = "Checks for container/VM/analysis markers (sandbox evasion)"
    severity = "medium"
    attack = "T1497.001"
  strings:
    $c1 = "/.dockerenv" ascii
    $c2 = "/run/.containerenv" ascii
    $c3 = "/proc/1/cgroup" ascii
    $c4 = "kubepods" ascii
    $c5 = "/proc/self/status" ascii
    $c6 = "TracerPid" ascii
    $v1 = "/sys/class/dmi/id/product_name" ascii
    $v2 = "/sys/class/dmi/id/sys_vendor" ascii
    $v3 = "VBOX" ascii nocase
    $v4 = "VMware" ascii
    $v5 = "QEMU" ascii
    $v6 = "hypervisor" ascii
  condition:
    uint32(0) == 0x464c457f and 3 of them
}

rule SECBOX_Linux_Persistence_Paths
{
  meta:
    description = "References several Linux persistence locations"
    severity = "medium"
    attack = "T1053.003, T1543.002, T1098.004"
  strings:
    $p1 = "/etc/crontab" ascii
    $p2 = "/var/spool/cron" ascii
    $p3 = "/etc/rc.local" ascii
    $p4 = "/etc/init.d/" ascii
    $p5 = "/etc/systemd/system/" ascii
    $p6 = ".ssh/authorized_keys" ascii
    $p7 = "/etc/profile.d/" ascii
    $p8 = ".bashrc" ascii
  condition:
    uint32(0) == 0x464c457f and 3 of them
}

rule SECBOX_LD_PRELOAD_Rootkit
{
  meta:
    description = "Userland rootkit pattern: writes ld.so.preload and hooks readdir"
    severity = "high"
    attack = "T1574.006"
  strings:
    $a = "/etc/ld.so.preload" ascii
    $h1 = "readdir" ascii
    $h2 = "readdir64" ascii
    $h3 = "dlsym" ascii
    $h4 = "RTLD_NEXT" ascii
  condition:
    uint32(0) == 0x464c457f and $a and 2 of ($h*)
}

rule SECBOX_Fileless_Memfd_Exec
{
  meta:
    description = "memfd_create + exec from /proc/self/fd: fileless execution"
    severity = "high"
    attack = "T1620"
  strings:
    $m = "memfd_create" ascii
    $f1 = "/proc/self/fd/" ascii
    $f2 = "fexecve" ascii
    $f3 = "execveat" ascii
  condition:
    uint32(0) == 0x464c457f and $m and 1 of ($f*)
}

rule SECBOX_IoUring_Syscall_Evasion
{
  meta:
    description = "Uses io_uring directly; known technique to bypass syscall-based EDR (e.g. 2025 'Curing' PoC)"
    severity = "medium"
    attack = "T1562.001"
  strings:
    $s1 = "io_uring_setup" ascii
    $s2 = "io_uring_enter" ascii
    $s3 = "io_uring_register" ascii
    $s4 = "liburing" ascii
  condition:
    uint32(0) == 0x464c457f and 2 of them
}

rule SECBOX_Cryptominer
{
  meta:
    description = "Cryptocurrency miner configuration strings"
    severity = "high"
    attack = "T1496"
  strings:
    $s1 = "stratum+tcp://" ascii nocase
    $s2 = "stratum+ssl://" ascii nocase
    $s3 = "xmrig" ascii nocase
    $s4 = "randomx" ascii nocase
    $s5 = "cryptonight" ascii nocase
    $s6 = "\"donate-level\"" ascii
  condition:
    2 of them
}

rule SECBOX_IoT_Botnet_Downloader
{
  meta:
    description = "Mirai/Gafgyt-style dropper command lines"
    severity = "high"
    attack = "T1105"
  strings:
    $d1 = "wget http" ascii
    $d2 = "curl -O" ascii
    $d3 = "tftp -g" ascii
    $d4 = "busybox" ascii
    $c1 = "chmod 777" ascii
    $c2 = "chmod +x" ascii
    $k1 = "/dev/watchdog" ascii
    $k2 = "/dev/misc/watchdog" ascii
  condition:
    uint32(0) == 0x464c457f and 2 of ($d*) and 1 of ($c*) or (1 of ($k*) and 1 of ($d*))
}

rule SECBOX_Ransomware_Note_And_Crypto
{
  meta:
    description = "Ransom-note wording together with file-encryption primitives"
    severity = "high"
    attack = "T1486"
  strings:
    $n1 = "your files have been encrypted" ascii nocase
    $n2 = "bitcoin" ascii nocase
    $n3 = "decrypt" ascii nocase
    $n4 = ".onion" ascii nocase
    $e1 = "EVP_EncryptInit" ascii
    $e2 = "AES" ascii
    $e3 = "ChaCha" ascii nocase
    $e4 = "crypto_stream" ascii
  condition:
    2 of ($n*) and 1 of ($e*)
}

rule SECBOX_Packed_UPX_ELF
{
  meta:
    description = "UPX-packed ELF (common for IoT malware; also used legitimately)"
    severity = "low"
    attack = "T1027.002"
  strings:
    $u1 = "UPX!" ascii
    $u2 = "$Info: This file is packed with the UPX" ascii
  condition:
    uint32(0) == 0x464c457f and any of them
}

rule SECBOX_Anti_Debug_Ptrace
{
  meta:
    description = "Self-ptrace anti-debugging together with debugger checks"
    severity = "low"
    attack = "T1622"
  strings:
    $p = "ptrace" ascii
    $t = "TracerPid" ascii
    $g = "gdb" ascii
    $l = "LD_PRELOAD" ascii
  condition:
    uint32(0) == 0x464c457f and $p and 2 of ($t, $g, $l)
}
