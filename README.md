# Spectre Attack

<p align="center">
  <img src="images/spectre-logo.svg" width="150">
</p>

A demonstration of Spectre Variant 1 (Bounds Check Bypass) in C for x86-64 Linux. The program demonstrates how speculative execution can leak a secret through a cache-timing side channel.
The program reads only memory inside its own process. It does not access other processes, the kernel, or any external system.

## 🛠️ Tools & Technologies
![C](https://img.shields.io/badge/C-Programming-00599C?style=flat-square)
![x86-64](https://img.shields.io/badge/x86--64-Architecture-0071C5?style=flat-square)
![GCC](https://img.shields.io/badge/GCC-Compiler-4EAA25?style=flat-square)
![Linux](https://img.shields.io/badge/Linux-Environment-FCC624?style=flat-square)
![WSL2](https://img.shields.io/badge/WSL2-Development-4D4D4D?style=flat-square)
![RDTSCP](https://img.shields.io/badge/RDTSCP-Timing-8E24AA?style=flat-square)
![CLFLUSH](https://img.shields.io/badge/CLFLUSH-Cache_Control-D81B60?style=flat-square)
![Spectre](https://img.shields.io/badge/Spectre-V1-DC322F?style=flat-square)

## 🧠 What is Spectre?
Spectre is a class of hardware vulnerabilities disclosed in January 2018 by Paul Kocher and collaborators, and documented in *"Spectre Attacks: Exploiting Speculative Execution"* (2019). Variant 1, the subject of this demonstration, is tracked as CVE-2017-5753.

Spectre does not break memory protection by exploiting a conventional software bug. Instead, it abuses an optimization used by modern high-performance CPUs: speculative execution.

### Speculative execution
A CPU does not wait for every instruction to finish before starting the next. It predicts the outcomes of branches, such as `if` statements, and continues executing along the predicted path.

If the prediction is correct, the executed instructions can eventually retire, and their results become architecturally visible. If the prediction is incorrect, instructions executed along the wrong path are squashed before architectural retirement, and the processor resumes execution along the correct path.

The key point is that discarding speculative results is not the same as undoing every effect. Speculative instructions can modify microarchitectural state, particularly cache contents, and these effects are not necessarily rolled back.

### Bounds check bypass

Consider this common programming pattern:

```c
if (x < array1_size) {
    y = array2[array1[x] * 512];
}
```

The bounds check exists to ensure that `x` remains within the valid range of `array1`.

Normally, this is safe. However, if `array1_size` takes a long time to load (for example, because it is not present in the cache), the CPU may not be able to resolve the condition immediately.

The processor predicts the branch outcome based on its branch predictor's state. If previous executions have predominantly used valid indices, the predictor may predict that the condition will be true.

The processor can then speculatively execute the body before the bounds check is resolved.

If `x` is actually out of bounds, the speculative execution may access memory that the program should not architecturally access and use the loaded value as an index into `array2`.

This is the attack. The access to `array2[...]` can leave a footprint in the cache that depends on the secret byte. When the processor detects the branch misprediction, the speculative instructions are squashed, but the resulting cache effects can remain observable.

### Cache timing side channel
An attacker can recover this cache footprint by measuring memory access latency.

A cache hit generally has lower latency than an access requiring retrieval from a lower level of the memory hierarchy. The exact latency depends on the cache level, memory subsystem, and processor.

By flushing candidate cache lines, allowing the victim code to execute, and subsequently timing each candidate, the attacker can identify which location was likely accessed.

The index of that location corresponds to the secret byte.

This technique is called **Flush+Reload**. It uses cache-state observations and timing measurements to infer information about data accessed during speculative execution.

### Why it matters
- Information can leak even though the out-of-bounds access never retires architecturally.
- Conventional software bounds checks do not necessarily prevent speculative execution from accessing out-of-bounds data.
- The vulnerability affects multiple processor families and vendors and led to extensive mitigations in compilers, operating systems, firmware, and browsers.

### Mitigations
- **Speculation barriers:** placing an appropriate `LFENCE` after the bounds check can prevent subsequent instructions from executing speculatively beyond the barrier on supported Intel processors.
- **Index masking:** constraining an index so that an out-of-bounds value cannot select an unintended memory location. The Linux kernel uses `array_index_nospec()` for this purpose.
- **Hardware and microcode changes:** processor vendors have introduced hardware and microcode-based mitigations to restrict or mitigate certain speculative execution behaviors.
- **Operating system mitigations:** the Linux kernel reports the status of Spectre Variant 1 mitigations in `/sys/devices/system/cpu/vulnerabilities/spectre_v1`.
- **Browser isolation:** browsers use site isolation, process separation, and timer restrictions to reduce the potential impact of speculative execution side channels.

## ⚙️ What this code does

`Spectre.c` implements a Spectre Variant 1 gadget and a cache-timing experiment that attempts to recover a secret through speculative execution.

### Setup
The secret string is stored directly after a small public array inside the same memory buffer:

```c
static uint8_t mem[ARRAY1_LEN + SECRET_LEN];
```

The first 16 bytes represent the public array. The secret occupies the memory immediately following it.

A valid index is below 16. Indices 16 and above point into the secret, providing the out-of-bounds data that the experiment attempts to access speculatively.

`array2` is the probe array. It contains 256 candidate locations, separated by `STRIDE` bytes, with one location representing each possible byte value (0–255).

`STRIDE` is set to 512 bytes to separate candidate locations in memory and make their accesses distinguishable through timing measurements.

The stride also affects cache-set mapping, spatial locality, and potential measurement interference. It does not guarantee that every candidate maps to a different cache set.

A stride of 4096 bytes produced misleading results during testing on the target environment, likely due to cache-set mapping and associated measurement effects.

### The gadget

```c
static void victim(size_t x) {
    if (x < array1_size) {
        temp &= array2[mem[x] * STRIDE];
    }
}
```

This is the vulnerable pattern.

`array1_size` is declared `volatile`, encouraging the compiler to perform an actual memory read rather than treating its value as an ordinary constant or freely cached variable.

The program flushes `array1_size` before invoking the victim function to increase the time required to resolve the bounds check.

`temp` is also declared `volatile`, helping prevent the compiler from eliminating the operation.

However, `volatile` alone does not guarantee a particular instruction sequence or speculative execution behavior. The generated assembly ultimately determines whether the intended gadget is preserved.

### Timing

`timed_read()` measures the approximate latency of a memory access using `RDTSCP`:

```c
_mm_mfence();
t0 = __rdtscp(&aux);
(void)*p;
t1 = __rdtscp(&aux);
_mm_lfence();
```

The timestamp counter is read before and after the memory access, and the difference is used as the measured latency.

The memory fences provide ordering constraints around the measurement. However, this sequence does not guarantee perfectly serialized timing of the load on every processor.

Instruction ordering, speculative execution, interrupts, and other system activity can affect the measurement.

Consequently, the measured latency is an approximation rather than a perfectly isolated measurement of the load alone.

### Calibration

`calibrate()` measures a series of cached and flushed memory accesses.

It collects two timing distributions:

- Cached accesses (cache hits).
- Flushed accesses (expected cache misses).

The function sorts both distributions, calculates their medians, and returns the midpoint between the two values as the detection threshold.

Any subsequent access faster than this threshold is classified as a cache hit.

Because the threshold is calculated at runtime, it adapts to the observed timing characteristics of the machine. However, this simple calibration method is sensitive to noise and does not guarantee optimal separation between hits and misses.

Noisy environments, such as WSL2 and virtual machines, can make the measurements less reliable.

### Training

`probe_round()` first calls `victim()` 31 times using valid, in-bounds indices.

Before each invocation, it flushes `array1_size` from the cache.

The repeated valid accesses are intended to train the branch predictor to expect the bounds check to pass.

The probe array is subsequently flushed using `CLFLUSH`, so candidate locations begin the measurement phase in an uncached state.

### The attack round

After training, `probe_round()` calls:

```c
victim(x);
```

Here, `x` is the target index pointing into the secret.

The intended behavior is that the processor predicts the bounds check as passing and speculatively executes the victim's body.

If speculative execution reaches the dependent memory accesses, the secret byte is used to select a location in `array2`.

This access can bring the corresponding cache line into the cache.

After the speculative execution is resolved and potentially squashed, the program probes all 256 candidate locations and measures their access latencies.

The candidates are accessed in a scrambled order:

```c
int idx = (i * 167 + 13) & 255;
```

Because 167 is relatively prime to 256, this permutation visits every candidate index exactly once.

The program increments the hit counter for each candidate whose measured latency is below the calibrated threshold.

### Control subtraction

Some probe locations may produce fast accesses for reasons unrelated to the secret, including background cache activity, hardware prefetching, and measurement noise.

To reduce this background bias, `leak_byte()` performs two experiments for each attempt:

- An attack round using the malicious, out-of-bounds index, recording results in `attack_hits`.
- A control round using a valid index, recording results in `control_hits`.

The score for each candidate is calculated as:

> Score(i) = AttackHits(i) - ControlHits(i)

The candidate with the highest score is selected as the recovered byte.

This subtraction helps reduce background bias but does not eliminate all measurement noise or systematic differences between attack and control rounds.

### Voting over many attempts

A single measurement is noisy and may produce an incorrect result.

To improve reliability, `leak_byte()` repeats the attack and control experiments `ATTEMPTS` times (2000 attempts per byte).

The accumulated hit counts provide a statistical basis for selecting the most likely secret byte.

The implementation always selects the highest-scoring candidate, even when the result is ambiguous. Therefore, an incorrect candidate can still be returned rather than automatically producing `?`.

### Recovering the string

`main()` iterates through the secret one byte at a time.

For each position, it calculates the corresponding out-of-bounds index and calls `leak_byte()` to attempt recovery.

The recovered byte is printed if it belongs to the printable ASCII range. Otherwise, a `?` character is printed.

This process continues until the entire secret string has been processed.

## 🔬 Limitations

- **Same-process secret:** the secret is stored in the same process as the victim function. Real-world Spectre attacks can cross trust boundaries, such as user-to-kernel or process-to-process boundaries. This demonstration illustrates the underlying mechanism rather than implementing a cross-boundary exploit.
- **Single gadget:** real attacks often search for suitable speculative execution gadgets in existing code. This demonstration uses a purpose-built gadget.
- **Noisy timing:** results depend on the processor, cache hierarchy, kernel, microcode mitigations, and virtualization environment. Testing was performed on WSL2, where timing measurements can be less precise than on bare metal.
- **Probabilistic output:** recovery relies on statistical measurements. Accuracy can vary between runs, and the implementation does not currently calculate confidence or retry ambiguous results.
- **Compiler dependence:** compiler optimizations and generated machine instructions can affect the behavior of the victim gadget. The intended speculative execution sequence is not guaranteed by the C source alone.
- **Hardware dependence:** branch prediction behavior, speculative execution policies, cache organization, and security mitigations differ across processor implementations.

## 📚 References
1. Kocher et al., [*Spectre Attacks: Exploiting Speculative Execution*](https://doi.org/10.1109/SP.2019.00002) (IEEE Symposium on Security and Privacy, 2019).
2. Google Project Zero, [*Reading privileged memory with a side-channel*](https://projectzero.google/2018/01/reading-privileged-memory-with-side.html) (2018).
3. Intel, [*Speculative Execution Side Channel Mitigations*](https://www.intel.com/content/www/us/en/developer/articles/technical/software-security-guidance/technical-documentation/speculative-execution-side-channel-mitigations.html).
4. Linux Kernel Documentation, [*Spectre Side Channels*](https://docs.kernel.org/admin-guide/hw-vuln/spectre.html).

### Testing Environment

The experiment was developed and tested on Windows using Ubuntu/Linux under WSL2.

**Hardware:**
- Processor: Intel Core i5-12450H (12th Gen, Alder Lake)
- CPU architecture: x86-64
- Logical CPUs exposed to WSL2: 12
- L3 cache: 12 MiB

**Software:**
- Environment: Windows Subsystem for Linux 2 (WSL2)
- Linux kernel: 5.15.167.4-microsoft-standard-WSL2
- Hypervisor: Microsoft

**Hardware capabilities:**
- RDTSCP
- CLFLUSH
- Constant-rate TSC

The Linux kernel reports Spectre Variant 1 and Variant 2 mitigations enabled. These primarily describe protections implemented for kernel attack surfaces and do not necessarily prevent the userspace demonstration implemented here.

Since the experiment runs inside WSL2, virtualization and scheduling overhead can affect timing measurements. Consequently, recovery accuracy and execution time may differ from bare-metal Linux.

## 📜 License

- Source code and HDL files are licensed under the MIT License.
- Documentation, diagrams, images, and PDFs are licensed under Creative Commons Attribution 4.0 (CC BY 4.0).
