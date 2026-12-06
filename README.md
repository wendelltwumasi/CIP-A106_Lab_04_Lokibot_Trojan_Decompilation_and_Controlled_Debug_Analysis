# CIP-A106_Lab_04_Lokibot_Trojan_Decompilation_and_Controlled_Debug_Analysis
Reverse-engineering and dynamic analysis of sample.bin (CIP-A106 Lab 4) in an isolated FLARE-VM using Detect It Easy, Ghidra v11.3.2, and x32dbg.
# CIP-A106 Lab 4: Reverse-Engineering & Malware Analysis (`sample.bin`)

**Analyst:** Wendell Twumasi  
**Course:** ICDFA – Advanced Critical Infrastructure Security  
**Lab:** CIP-A106 Lab 4  
**Date:** December 4, 2026 (Evidence captures dated December 4–5, 2026)  
**Environment:** Isolated Oracle VirtualBox FLARE-VM

---

## Executive Summary

Static and controlled dynamic reverse-engineering analysis of `sample.bin` (`1,217,024` bytes) was performed inside an isolated Oracle VirtualBox FLARE-VM guest using PowerShell, Detect It Easy (v3.10), Ghidra (v11.3.2), and `x32dbg`.

Detect It Easy identified the binary as a 32-bit x86 Windows PE with AutoIt (3.XX) signatures and compressed `.rsrc` data. `Exe2Aut` was not present on the VM image and produced no unpacked script output. In Ghidra (`CIP_A106_Lab04`), static inspection showed `274` functions, `16,533` defined data items, AutoIt-related Unicode strings (`AutoIt v3`, `TaskbarCreated`, `Script Paused`, `Exit`), and entry/CRT initialization routines. In `x32dbg`, controlled execution captured the entry breakpoint (PID `3508`, Main Thread `1884`, `00387DCD`) and a `VirtualAlloc` breakpoint hit (PID `2964`, Main Thread `624` at `<kernel32.VirtualAlloc>` `7746F9F0`) requesting `0x00034108` (`213,256`) bytes with protection `0x00000040` (`PAGE_EXECUTE_READWRITE`).

---

## Sample & Analysis Metadata

| Field | Value |
| :--- | :--- |
| **Target File** | `sample.bin` (`1,217,024` bytes) |
| **Observed Path** | `C:\Users\icdfa\Desktop\Sample3-rasomware\sample.bin` |
| **SHA-256** | `0DA91175E7D72A7FF2BCB3FD93F2BA7BBE4045F9C4DEE5C9685C7FDF6DA622A6` |
| **Format / Architecture** | 32-bit x86 / i386 Windows PE (Little-Endian); AutoIt (3.XX) indicators in DIE |
| **Ghidra Project** | `CIP_A106_Lab04` (Ghidra v11.3.2; `274` functions, `16,533` defined data items) |
| **Debugger Runs (`x32dbg`)** | PID `3508` (Main Thread `1884`, paused at `00387DCD`); PID `2964` (Main Thread `624`, `<kernel32.VirtualAlloc>` at `7746F9F0`) |

---

## Key Findings Across Stages

- **Packing & Unpacking (`DIE` / `Exe2Aut`):** Detect It Easy flagged AutoIt (3.XX) format and compressed data in `.rsrc`. Searches for `*exe2aut*` and `*autoit*` found no `Exe2Aut` binary on the VM, and `C:\Lab4_Output\Exe2Aut` contained no unpacked output.
- **Static Inspection (`Ghidra v11.3.2`):** Identified Unicode strings including `AutoIt v3` (`0048f96c`), `TaskbarCreated` (`0048f980`), `Script Paused` (`0048f9a0`), and `Exit` (`0048f9bc`), along with entry initialization (`entry` at `00427dcd` calling `_security_init_cookie()` and `FUN_00427c56()`).
- **Dynamic Debugging (`x32dbg`):** Observed entry breakpoint pause at `00387DCD` (PID `3508`) without instruction patching or custom anti-analysis bypasses, and broke at `<kernel32.VirtualAlloc>` (`7746F9F0`, PID `2964`) with requested size `[esp+8] = 00034108` (`213,256` bytes), protection `[esp+10] = 00000040` (`PAGE_EXECUTE_READWRITE`), and allocation type `[esp+C] = 00003000` (`MEM_COMMIT | MEM_RESERVE`).

---

## Limitations & Next Steps

- No decompiled AutoIt script was recovered because `Exe2Aut` was absent from the FLARE-VM image.
- Post-return `EAX` / memory-dump observations after the `VirtualAlloc` breakpoint and final synthesis notes should be finalized before submission.

---

## Repository Contents

- [`report/Reverse-Engineering-Malware-Analysis-Technical-Report.pdf`](report/Reverse-Engineering-Malware-Analysis-Technical-Report.pdf) – Full Lab 4 technical report with embedded captures.
- [`evidence/`](evidence/) – Supporting screenshots from `Exe2Aut` checks, Ghidra, and `x32dbg`.
```[cite: 23, 24, 28, 29, 30, 31, 32, 33, 34, 35, 36]

---

