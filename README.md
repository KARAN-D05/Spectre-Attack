# Spectre-Attack
An educational demo of Spectre variant 1 (bounds check bypass) in C for x86-64 Linux. The program shows how speculative execution can leak a secret through a cache timing side channel.
The program reads only memory inside its own process. It does not touch other processes, the kernel, or any other system.

## 🧠 What is Spectre?
Spectre is a class of hardware vulnerabilities disclosed in January 2018 by Paul Kocher and collaborators, and documented in *"Spectre Attacks: Exploiting Speculative Execution"* (2019). Variant 1, the subject of this demo, is tracked as CVE-2017-5753.

Spectre does not break memory protection by exploiting a software bug. It abuses an optimization that every modern high-performance CPU uses: speculative execution.

### Speculative execution
A CPU does not wait for each instruction to finish before starting the next. It predicts the outcome of branches, such as `if` statements, and keeps executing along the predicted path. If the prediction turns out to be correct, the work is kept and time is saved. If it is wrong, the CPU discards the results of the speculative instructions, restores its architectural state, and runs the correct path.

The key point is that discarding the results is not the same as undoing every effect. Speculative instructions can change microarchitectural state, most importantly the contents of the cache, and those changes are not rolled back.

### Bounds check bypass
Consider this common pattern:

```c
if (x < array1_size) {
    y = array2[array1[x] * 512];
}
```

The bounds check exists to keep `x` inside `array1`. Normally this is safe. But if `array1_size` is slow to load (for example, it is not in the cache), the CPU cannot resolve the check quickly. It predicts the branch, typically "in bounds" after the function has run many times with valid inputs, and speculatively executes the body. If `x` is out of bounds, the speculative load reads memory that the program should never touch, and then uses that value as an index into `array2`.

This is the attack. The speculative load of `array2[...]` leaves a footprint in the cache that depends on the secret byte. When the CPU detects the misprediction and squashes the speculative work, the architectural result is discarded, but the cache line remains loaded.

### Cache timing side channel
An attacker recovers the footprint by timing memory accesses. A cached access takes a few dozen cycles. An uncached access, served from main memory, takes hundreds. By flushing every candidate line, letting the victim run, and then timing each candidate, the attacker finds the one that is fast. That line's index is the secret byte.

This technique is called Flush+Reload. It needs no privileged access. It only needs to measure time accurately.

### Why it matters
- The leak happens even though the program never executes the out-of-bounds read architecturally.
- Software bounds checks alone are not sufficient on speculative CPUs.
- The vulnerability affects many processor families from several vendors, and it led to a wave of mitigations in compilers, operating systems, and browsers.

### Mitigations

- **Serializing barriers:** placing `lfence` after the bounds check stops speculation from running past it.
- **Index masking:** clamping the index so an out-of-bounds value cannot select a memory location. Linux uses `array_index_nospec()` for this.
- **Hardware and microcode changes:** some newer CPUs restrict speculative behavior, and the kernel reports its status in `/sys/devices/system/cpu/vulnerabilities/spectre_v1`.
- **Browser isolation:** browsers restrict high-resolution timers and isolate sites into separate processes to limit what speculation can reach.

## ⚙️ What this code does

`Spectre.c` implements the Spectre v1 gadget and the attack that recovers a secret through the cache.

### Setup
The secret string sits directly after a small public array inside one buffer:

```c
static uint8_t mem[ARRAY1_LEN + SECRET_LEN];
```

`array1` is the first 16 bytes. The secret lives right after it. A valid index is below 16. Indices 16 and above point into the secret, which is the out-of-bounds read the attack needs.

`array2` is the probe array. It has 256 slots spaced `STRIDE` bytes apart, one slot for each possible byte value. `STRIDE` is 512 bytes so that different slots map to different cache sets. A stride of 4096 caused every slot to collide in the same sets, which produced misleading results in testing.

### The gadget

```c
static void victim(size_t x) {
    if (x < array1_size) {
        temp &= array2[mem[x] * STRIDE];
    }
}
```

This is the vulnerable pattern. `array1_size` is `volatile`, so the compiler reloads it, and it is flushed before the attack so the check resolves slowly. `temp` is `volatile` so the compiler cannot remove the load.

### Timing

`timed_read()` measures the latency of one memory access:

```c
_mm_mfence();
t0 = __rdtscp(&aux);
(void)*p;
t1 = __rdtscp(&aux);
_mm_lfence();
```

The fences stop the CPU from reordering the timing instructions around the access, so the measured interval covers only that load.

### Calibration
`calibrate()` measures many cached accesses and many flushed accesses, takes the median of each, and returns the midpoint as the threshold. Anything faster than the threshold is treated as a cache hit. Because the threshold is computed on each run, it adapts to the machine, though noisy environments such as WSL2 make results vary.

### Training
`probe_round()` first calls `victim()` 31 times with in-bounds indices and flushes `array1_size` before each call. The branch predictor learns that the check usually passes. Then the probe array is flushed, so every candidate line starts uncached.

### The attack round
After training, `probe_round()` calls `victim(x)` with the target index, which points into the secret. The speculative load runs and touches the line for the secret byte. The probe then times all 256 slots in a scrambled order (`(i * 167 + 13) & 255`, which visits every slot exactly once) and counts each slot that is faster than the threshold.

### Control subtraction
Some probe lines are fast for reasons unrelated to the secret, such as hardware prefetching or cache state left by the surrounding code. To cancel that bias, `leak_byte()` runs each attempt twice: once with the malicious index, recording into `attack_hits`, and once with a safe in-bounds index, recording into `control_hits`. The final score for each candidate is `attack_hits - control_hits`, and the candidate with the highest score is the recovered byte.

### Voting over many attempts
A single attempt is noisy. `leak_byte()` repeats the round `ATTEMPTS` (2000) times per byte, which gives a clear majority for the true byte in most runs. Bytes where the vote is not decisive are printed as `?`.

### Recovering the string
`main()` walks through the secret one index at a time, calls `leak_byte()` for each, and prints the printable characters as they are found. Non-printable results are printed as `?`.

## 🔬 Limitations
- **Same-process secret:** the secret is in the same process as the victim. Real Spectre attacks cross a trust boundary, such as user to kernel, or one process to another. This demo shows the mechanism, not a cross-boundary exploit.
- **Single gadget:** real attacks search for gadgets in existing code. This demo uses a gadget written for the purpose.
- **Noisy timing:** the results depend on the CPU, the kernel, microcode mitigations, and the virtualization layer. Testing was done on WSL2, a virtual machine, where timing is less precise than on bare metal.
- **Probabilistic output:** the vote is statistical, so accuracy varies between runs.

## 📚 References

- Kocher et al., "Spectre Attacks: Exploiting Speculative Execution" (2019)
- Google Project Zero, "Reading privileged memory with a side-channel" (2018)
- Intel, "Speculative Execution Side Channel Mitigations" (whitepaper)
- Linux kernel documentation, "Spectre v1 mitigations"

## 📜License
- Source code and HDL files are licensed under the MIT License.
- Documentation, diagrams, images, and PDFs are licensed under Creative Commons Attribution 4.0 (CC BY 4.0). 
