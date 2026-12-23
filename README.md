# Reversing the Guest-to-Host Boundary in VMware Workstation

*A campaign reversing the guest-to-host boundary in VMware Workstation Pro: two bugs later patched in
VMSA-2026-0007, a large body of verified negatives, and how the model-driven workflow actually ran.*

---

I found one bug before it was public and never reported it. I looked straight at another, closed it as a
false positive, and only understood it after diffing the patch. Both were reported by other researchers and
landed in VMSA-2026-0007: a stack overflow in HGFS (CVE-2026-59347) that the senior model convinced me was
just DoS so I held onto it, and an integer overflow in vmxnet3 (CVE-2026-59346) from a guest-to-host campaign
in VMware Workstation Pro across most of 2026. This post covers how the setup worked on the first bug, why
I bought the low-severity call, how we missed the second, and what got ruled out across roughly thirty other
surfaces along the way.

The campaign grew out of software protection work on a program I was developing at the time: I was building
strong anti-VM protection in a licensing component and testing how reliable popular VM-detection flags
actually are.

First up was thermal MSR `0x19C` (`IA32_THERM_STATUS`). On bare metal, HWiNFO reports per-core degrees,
whereas inside a VM those fields are usually blank. Many treat this register as nearly mandatory and hard to
bypass—anyone putting it in a check is ~99% confident it won't be spoofed. We looked at how VMware emulates
thermal MSRs. Turns out `0x19C` simply isn't exposed to the guest; the monitor treats it as a stub and drops
the read. So we had to dig into the binary. Inside, there was a blob containing the MSR dispatcher. Rather
than writing a handler from scratch, we swapped out unused guest registers in that dispatcher for the
thermal ones the monitor already passes through (`0x19C` plus four or five neighboring thermal registers read
together when computing temperature). Once patched, HWiNFO inside the guest reported normal CPU temperatures.
The takeaway on that first signal: you can bypass it, though only by patching the monitor binary itself with
host-admin rights—around 19 bytes that you still have to track down first, with no custom driver and no code
signing. From inside the guest or with ordinary tools, there is no way around it. That code runs inside the
monitor, below the guest OS, in what I refer to below as "Ring 1."

The second signal is timing detection: instructions that trap to the hypervisor run an order of magnitude
slower inside a VM than on bare metal. Unlike `0x19C`, no monitor patch bypasses this. We checked the
monitor specifically on this question and verified that the VM-exit overhead is structural—you cannot patch
it away inside the monitor (maybe hypothetically with a custom-built hypervisor, and even that isn't
guaranteed; I haven't tested it). So I flagged timing as the most reliable, practically 100% VM-detection
signal.

Going into the monitor for `0x19C` was a "reading and patching the monitor" exercise, not a vulnerability,
and that detour is what kicked off the campaign.

Up front on tooling and AI, since they are part of how the work got done. I ran this like a small shop where
I was the only human. Local setup was standard: IDA Pro, x64dbg, WinDbg, and a few custom utilities. On the
model side, Claude Code and cloud Gemini.

Since there was nobody else on the team, I split the roles across models—senior, mid, and junior. To set
the boundaries clearly up front: I have a solid handle on the tooling, understand the core concepts and
system architecture, and know when it is time to pivot and how to avoid obvious traps. Carrying the deepest
binary details and an all-encompassing technical strategy across a target of this size on my own wasn't
realistic, both because of gaps in deep reversing and the sheer volume of information. So the senior model
led most of the technical direction while I worked alongside it with veto power whenever a line of attack
stopped making sense. My part was holding state across weeks (models constantly forget what we already
checked a month ago), keeping architectural constraints in view—for instance, why finding a bug in a
lower-privilege sandboxed process like `mksSandbox` wouldn't give a clean escape on its own without
admin—and validating claims at runtime rather than rubber-stamping outputs. Most of the static digging,
`sub_*` mapping, and low-level technical notes below were pulled and summarized by the models—I don't carry
all those addresses and internals in my head, and my focus was steering and verifying the pipeline.

What this post actually covers: the root cause of both bugs (one analyzed locally beforehand, the other missed
and understood only after September 3 by diffing the u1 patch), the search methodology, and roughly thirty
surfaces closed out as justified negatives. In mature codebases, negatives make up most of the real work,
and that is what I would rather be judged on first.

The boundary in scope is guest-to-host in VMware Workstation Pro: the userland device backend
`vmware-vmx.exe`, the graphics sandbox `mksSandbox.exe`, and the `vmm` monitor underneath.

---

## Scope and Approach

We spent just under a month on the monitor and closed almost all of it out as negative (how to inspect it
live gets its own section below). Next came roughly two months in the graphics pipeline: the SVGA device
inside `vmware-vmx.exe` and the `mksSandbox` renderer. We diffed build pairs looking for recently touched
code and enumerated render sinks. Reading code only gets you so far when you need to prove a boundary check
actually holds, so I patched the guest user-mode SVGA driver on my test VM to emit raw, uncompressed SVGA3D
commands straight into the command FIFO. That let me throw malformed and out-of-range values at host input
validation without going through the normal Direct3D runtime.

Most of those months were dead ends. There is no neat success story from that stretch, which is pretty
standard for mature, heavily audited code. Still, hitting that wall forced the pivot that made the rest of the
campaign work.

**Division of labor.** Worth slowing down here, because this is where my real role sat.

Early on I worked the traditional way: static analysis in IDA Pro with the decompiler, runtime inspection in
x64dbg and WinDbg, dropping into the debugger to read registers by hand whenever a function stopped making
sense. Over the campaign that evolved into a four-role pipeline:

- **Senior** — owns technical strategy and writes specs: what to inspect next and why. Sees only distilled
  reports.
- **Mid** — turns specs into concrete analysis, compiles reports for the senior, hands off grunt work.
- **Junior** — high-throughput triage: repetitive queries across the stripped binary.
- **Operator (me)** — runtime testing, verification, cross-session memory, veto power, and anything faster or
  safer to do by hand than through a prompt.

In practice the handoff looked like this: the senior assigns a task, I feed the mid decompiler output (F5) or
raw disassembly, and the mid reads through it. That moves an order of magnitude faster than manually decoding
assembly and keeping twenty thousand lines of control flow in your head. The whole trick is framing the task
clearly and keeping the process from drifting.

My second job as operator was keeping the senior model from wandering into nonsense or spinning in circles
(even the senior role gets tired of looping). I had to think through the logic, ask the right questions, and
pitch hypotheses that the senior was expected to challenge rather than rubber-stamp. The senior also owned
strategy—it could pivot, argue with me, and rewrite the plan. What I brought was target selection (deciding
what we worked on), runtime testing, architectural filtering (whether a surface was even worth chasing), and
shooting down obvious misses. I didn't re-vet every minor hypothesis myself; the pipeline filtered out most
of the noise.

The biggest headache with models of that generation (Opus 4.7 / 4.8 era) was context drift and looping. Past
a certain token count, the senior model would forget what it had already checked and quietly start
re-deriving work from a week prior. Short handoff notes between sessions only half-solved that, with an
annoying side effect: being short, they hid dropped details that resurfaced a month later. Breaking the loop
actually depended on human memory and strategy—spotting the early signs of a pass we had already done a month
ago and cutting it off before we burned another day.

Keeping the harness running took some effort too, though the real grind was process QA: keeping models from
wandering off-target and losing the thread. Newer models hold up noticeably better, yet the ceiling is still
there. Once a target outgrows the model's effective context—still inside the formal window, already past the
point where attention holds—return per token drops off and a human has to carry the thread. On the monitor
and other dense areas, I had to trace the thread back manually and point the models back to specific chunks
so they wouldn't lose track.

Models are great at grinding through binaries and giving you breadth, while a human still has to direct them
and check whether what they came back with actually holds up. Further down I will show two cases where a
confident model conclusion fell apart on the first manual check.

Next are the search techniques that came out of this pipeline (the low-level specifics below were likewise
summarized from our working notes).

### Symbol Reconstruction in a Stripped Binary

`vmware-vmx.exe` ships stripped, though noisy: the binary is packed with `bora` source paths, `ASSERT`
literals, and log strings. Every literal acts as an xref anchor—following it back once shows what function
you are looking at. Diffing string invariants between two builds gives you a map that is arguably better
than symbols: a map of where developers were recently nervous. Fresh assertions, new log lines, and rewritten
error strings cluster around recent edits, which is often where bugs live.

### Build-to-Build Diff Targeting

We diffed the vulnerable **26H1 (build 25388281)** against the patched **26H1u1 (25688693)** in Diaphora,
while running custom binary detectors alongside it to flag candidates. I no longer recall the exact internals
of those detectors, so I will not reconstruct them from memory. The core idea was straightforward: instead of
only matching functions, we flagged missing structural twins—functions where `md_index`, nodes, edges, or
cyclomatic complexity failed to pair across the diff after normalizing `source_file` and stripping the
`bora-\d+` build prefix. A quiet edit inside a function handling guest-controlled input is almost always worth
checking. The u1 fixes for both bugs below surfaced this way.

### Provenance Before Sink

This single rule saved more time and killed more false leads than anything else. When you spot an open sink
(`memcpy` or an allocation driven by a length field), instinct pulls you forward into calculating how far you
can overwrite. At the senior role's prompting, our pipeline made it a rule to trace upstream first: where did
that operand (offset or length) come from at the emitter? In mature code, most sinks that look wide open are
safe because the producer only emits valid values and enforces the invariant one step upstream. Roughly three
candidates per cycle died the moment an operand traced back to a producer-internal counter or a clamped ring
index. Without knowing the data source, an open sink on its own guarantees nothing.

### The Validator's Blind Spot

Surviving bugs tend to hide where a developer wrongly assumed an input was unreachable and left a weak check
or skipped it altogether. The tell is asymmetry: the same value gets tightly clamped on one path and loosely
checked on an adjacent path because in the author's mental model those paths have different origins. Both
bugs below fit this exact shape.

### Leverage Over Enumeration

Eventually we stopped marching through parsers one by one and started targeting component seams—hand-offs
between `vmm`, `vmx`, and `mks`. That is where one component's assumptions collide with another's data. Form
a hypothesis first, then run the cheapest test that can falsify it.

### Re-Examining Closed Hypotheses

Dropping a lead does not close a surface. Before writing an area off as negative, we made it a habit to
revisit shelved hypotheses from a different angle: same value with a different failure mode, same function
along a different axis. Until the adjacent axes have been checked, an early "looked at it, seemed clean"
guarantees nothing.

### Two Months Barking Up the Wrong Tree

Here is the costliest mistake of the campaign, and where any real postmortem should start. Diff targeting
worked, and without noticing we let it become our only search strategy. On a twenty-year-old hardened
codebase, that is a trap. Asking "what changed between two recent builds" pulls you straight into code the
vendor is actively locking down right now. On the graphics side, that meant size bounds they had just
tightened. Meanwhile, a huge body of stable, complex, rarely touched code—where real bugs have had years to
sit—stays completely off radar. For most of two months we chased the developer instead of chasing the defect.

The clue was sitting in our notes the whole time. Early on, signatures of the old backdoor/RPC command
interface had already surfaced and been brushed aside precisely because they are stable and never light up in
a build diff. We had to flip the method 180 degrees: walk away from recent churn and go into old, stable
code packed with parsing and strings that is still reachable from the guest—backdoor and RPC dispatch,
shared folders, drag-and-drop, VMCI. The HGFS finding came straight out of that pivot. Graphics gave us zero
bugs, yet it forced the course correction that uncovered a real vulnerability.

---

## Finding #1: Stack Buffer Overflow in HGFS `CREATE_SYMLINK` (CVE-2026-59347)

> **Prerequisites:** local administrator inside the guest; shared folders enabled
> (`isolation.tools.hgfs.disable = false`); at least one read-write shared folder. Request travels
> guest-to-host over backdoor channel `f`.

HGFS is VMware's Host-Guest File System for shared folders. The server lives in `vmware-vmx.exe` and
dispatches a table of op handlers. The relevant one is `CREATE_SYMLINK` (op 18/38): `sub_14081BAE0` handles
it, `sub_140922B00` unpacks the request, and the copy itself happens in helper `sub_14081BE60`.

It is a textbook misplaced-guard bug. The handler bulk-`memcpy`s the symlink target—whose length comes from
the guest—into a fixed stack buffer `v35[6144]`. A bounds check `cmp Size, 0x1800` does exist, sitting after
the copy, where it only controls where the null terminator gets written. It never gates the copy itself; the
check is guarding the wrong operation. `Size` is bounded by the payload size, though nothing forces it below
`0x1800`, and standard CPName conversion does not sanitize it. Since the backdoor channel buffer is roughly
512 KB, pushing `Size` well past 6144 is realistic, sending the copy past the end of the stack buffer before
anything checks it.

The u1 patch makes the bug shape unmistakable: incoming length is now rejected before the copy—`Size >
0x17FF → return 87`, followed by `_mm_lfence`. The fix sits on the emitter side of the copy, right where the
guard belonged from the start.

### On Severity, and Not Lowballing Your Own Work

In our notes this bug went down as DoS. The function is compiled with a `/GS` stack cookie and ends with a
stubbed `return 50`, and the senior model's read was that clean control-flow hijack looked doubtful. It
convinced me the bug was low severity—just denial of service with a dubious path to code execution—and I
accepted that call without pushing back.

The vendor rated it **CVSS 8.1, Important**, **CWE-121 (Stack-based Buffer Overflow)**, impact: guest admin
executes code on the host within the VMX process context for that VM.

Both numbers sit side by side for a reason—the core of the miss sits in the gap between them. A
guest-to-host stack overflow is code-execution class by nature. A `/GS` cookie and an ugly tail make
exploitation harder; they do not downgrade the bug class. The mid convinced the senior, the senior convinced
me, and as operator I never went back to verify the bug class myself. Setting the ceiling is the vendor's job,
so it is better to put that misjudgment in print as is.

For the detector suite, this is **Pattern A**: a bulk copy of guest-controlled length into a fixed buffer
where the bounds check happens post-copy or checks the wrong value.

---

## Finding #2: Integer Overflow in vmxnet3 TX Offload (CVE-2026-59346)

> **Prerequisites:** local administrator inside the guest and a **vmxnet3** virtual NIC.

This one sits in the TX-offload path of the `vmxnet3` paravirtual adapter: `sub_14051C3E0 → sub_14051C7C0`, a
NetPkt helper shared between `vmxnet3` and `e1000`. The bug is an integer overflow on a sum of
guest-controlled lengths: `a + b {>, >=} CONST` gets evaluated in a narrow or signed type, wraps past the
limit, and execution continues into an undersized allocation. The u1 fix is essentially a one-liner: promote
the sum to `(unsigned int)` before comparing against `0x2400`.

The vendor scored it **CVSS 9.3, Critical**—guest admin to host code execution—and per the advisory, it was
reported by **h4urek of secsys lab** and independently by **Y² and Stan S through Trend Micro's Zero Day
Initiative**. I name the reporters explicitly because the credit differs from Finding #1 (more in the
disclosure section below).

This bug turned into the most instructive part of the campaign: we walked straight past it, and I only
understood what happened after **VMSA-2026-0007** came out on September 3—by diffing the u1 patch. What we
had actually inspected was the spatial/DMA-translation axis, which really was clean, and we took that single
clean axis as closing the surface. When we diffed u1, the fix landed on the arithmetic axis we had skipped—a
length sum without unsigned promotion upstream of the exact allocation our review had been staring at. Being
able to dissect a patch and pinpoint where we missed proved useful—that is how we traced our mistake.

The same team failure mode triggered it. The mid convinced the senior that the axis was clean. The senior
didn't double-check, handed me a list of facts in favor with nothing against, and we decided to deprioritize
the surface and move on. We mistook a clean check along one axis for closing the entire surface.

Since then the rule is strict: one clean axis closes nothing. A surface stays open until every axis capable
of feeding the sink has been checked—spatial bounds, length arithmetic, type/size confusion, temporal lifetime
(use-after-free), and state. This is **Pattern B**: additive or multiplicative arithmetic on guest-controlled
lengths compared to a limit without unsigned promotion or overflow guards. It tends to live in shared
helpers, which means a single patch often fixes multiple devices—and makes those helpers worth hunting.

---

## Negative Space

If one surface we closed turned out to be a live Critical bug found by someone else, why trust the other ~30
negatives? `vmxnet3` is the sharpest test of the methodology, and I put it front and center instead of
pretending it didn't happen. The lesson from that miss is concrete: one clean axis never closes a surface,
and a surface stays open until spatial bounds, length arithmetic, type/size confusion, temporal lifetime, and
state are all covered. More complex blocks were closed across multiple axes (for instance, storage
controllers covered both spatial bounds and temporal lifetime), whereas `vmxnet3` was closed early along a
single axis—which is why that rule exists now. Nor am I asking for trust on faith: each negative below lists
the axes checked so the reader can judge for themselves (like the runtime test on `mksSandbox` below).

Over the campaign we closed roughly thirty surfaces with justified negatives:

- **Monitor / nested-VMX** — five bug classes plus an event-injection near-miss (below).
- **Device DMA and controllers** — xHCI USB, the SCSI family (BusLogic / LSI / PVSCSI), NVMe, SATA, EHCI,
  HD-audio. Build after build, diff hits turned out to be refactoring noise and struct offset shifts, with
  no changes to bounds checks.
- **e1000 and vmxnet3 packet paths** — spatial bounds held. (The `vmxnet3` arithmetic axis failed: that is
  Finding #2, and why I no longer treat one clean axis as a closed surface.)
- **SVGA core and video overlay path** — the overlay command path is enabled by default and fully reachable
  from the guest, yet every static axis came back bounded, and the one genuine integer overflow the diff
  surfaced had already been quietly patched by the vendor in a newer build.
- **In-process 3D dispatcher "vg"** — a statically sealed island with no external callers; a NOP plus
  breakpoint test hit zero times both idle and under heavy 3D load, confirming rendering moved completely out
  of `vmx` into `mksSandbox`.
- **Backdoor / RPC family** — drag-and-drop, VMCI, RPCI, and HGFS siblings of Finding #1.

To show how the checks worked, here are three illustrative negatives: the first two looked alive in static
analysis and fell apart; the last shows how we verified at runtime that a clamp actually holds.

**Event-injection asymmetry (nested-VMX).** On the injection path the models spotted mismatched write checks:
one path clamped the value tightly, the neighboring path barely touched it. On paper, that matched the
validator blind spot we were hunting for. Tracing backward killed it—on the weak path, the value is always
generated internally by the emitter and the guest has zero influence over it. The asymmetry is real, with no
bug behind it. Dropped at provenance before even reaching the sink.

**Stale mapping in PCI config.** A mapping outlived the state it described, looking on paper like a
use-after-remap. Tracing backward showed there is simply no window making it guest-reachable. Closed.

In both cases the sink itself looked unguarded, and both times an upstream check held it—passes like these
are why our pipeline started checking data origin before looking at the sink itself.

**How we verified closures at runtime.** Based on the models' static analysis, several command sinks in the
`mksSandbox` render path looked unguarded because size and count fields were supposedly clamped earlier on
the `vmx` side before crossing the boundary. Rather than taking "looks bounded in decompiled code" on faith,
I tested it on the test VM: using the patched SVGA driver, I sent an oversized, uncompressed
scissor-rectangle count straight at the `vmx`-side gate. The clamp caught and rejected the request before
the value ever reached `mksSandbox`—confirming in practice that the check holds.

---

## The Blob Inside the Binary: Reading the Monitor

A month on the monitor produced zero bugs, though it gave us a capability worth keeping. `vmware-vmx.exe` is
a stripped ~25 MB userland binary, yet tucked inside it as raw byte ranges—ignored completely by the normal PE
loader—sit roughly two dozen relocatable ELF64 objects. Together they form the VMware monitor: `vmm.vmm`
(engine core: VM-exit handlers, nested-VMX, binary translation), `hv-vt.vmm` (VT-x-backed page translation
emitter), `tc.vmm` (translation cache), and around twenty more. A small scanner walks the container, catches
the ELF magic, and carves each range out into its own file. Because each is a relocatable object rather than
a stripped final image, IDA's ELF loader opens it cleanly, parses sections, and applies relocations.

It gets better. In stripped `vmx` and `mksSandbox`, identifying functions meant leaning on leftover `bora`
source paths and `ASSERT` literals. The carved monitor objects retain full symbol tables: every function and
global keeps its original VMware name, and one blob even carried full DWARF. Oddly enough, the most
hardened and privileged piece of the product turned out to have sharper symbol visibility than anywhere else.
We built a per-build JSON index of all symbols and diffed it across releases.

The catch is that the ELF on disk is only a loadable image. To set the scope upfront: this applies to the
native monitor with Core Isolation off. Under Hyper-V/WHP things work differently, and none of what follows
carries over to that mode.

Here is how it loads. The `vmx` process passes those bytes to kernel driver `vmx86.sys` over an IOCTL. The
driver pins physical pages and gives each virtual CPU its own page-table root, after which the live monitor
code and data execute in a separate, kernel-managed deprivileged context. I called it "Ring 1"—my personal
shorthand for "only reachable via driver world-switch," without claiming a formal architectural term.

One obvious objection worth addressing up front: yes, this requires local admin—in the guest for
guest-to-host bugs, and on my own machine for poking at the monitor. In this line of work that is a normal
prerequisite, not a reason to write off a finding; both CVEs above start from a guest admin as well.

Now for reading the monitor live. Signature-scanning normal `vmx` process memory finds nothing because no
running monitor lives there. Since VMware's loader maps each module at a fresh virtual address on every boot,
visibility in memory had to be pieced together indirectly and cross-checked two ways. First, planting a
unique anchor marker in a dead corner of the module's data section on disk, dumping physical memory via kernel
page-table walks, locating the marker, and walking back up the tables to recover the live module base for
that session. Second, cross-checking with a `writer-disp32` oracle: reading the relocated displacement from an
instruction writing to a known field to get its true runtime address, and verifying it arithmetically against
the symbol table. That gives an independent two-channel check with zero guesswork.

This is simply an explanation of how we managed to inspect a privileged monitor layer that isn't exposed to
normal userland tooling: recover the live base in memory, verify it against an independent reference, and
only then rely on those addresses during analysis.

### Two Times the Tooling Lied and Manual Verification Caught It

Two short stories that show why checking decompiler output and call graphs pays off:

- **Decompiler literalism.** The decompiler rendered a shift as `x >> a1`. On x86, shift counts are masked to
  the low bits, so hardware actually computes `x >> (a1 & 63)`. That single mask flipped the verdict: literal
  pseudocode read like a live out-of-bounds access, while the real instruction stayed provably in bounds. The
  lead went from LIVE to CLOSED. You only catch that in assembly; pseudocode misses it completely.
- **Call-graph callsite offsets.** A tool attributed a call to the wrong function by resolving a callsite via
  range containment instead of the actual target, inventing a caller that does not exist. Checking the
  callsite disassembly cleared it up right away.

The project kept a running log of traps like these—including entries where we rolled back overstated
conclusions after re-checking. A structured pipeline works because machines make mistakes routinely, so a
human sits beside them to catch those errors before they reach production.

---

## The Mistake: Finding Is Not Disclosing

We characterized HGFS locally before public disclosure—the first timestamped notes on handler `sub_14081BAE0`
are from **2026-08-12**. By contrast, I inspected `vmxnet3` later (~**2026-08-20**), closed it as a negative,
and only understood it was a real bug after **2026-09-03**, when advisory **VMSA-2026-0007** came out and we
diffed the u1 patch (the CVE records followed on **2026-10-07**).

I am not claiming we beat anyone to them. CVE credit goes to whoever reports a bug to the vendor first, and
I sent nothing at all. The reporters credited in the advisory are right: **Tencent Xuanwu Lab (Yeonghyeon
Choi, Tianchu Chen)** for HGFS and **h4urek / Trend Micro ZDI** for `vmxnet3`. On HGFS, one timing nuance is
worth keeping clear: they reported to the vendor before I did, whereas I have no idea who found it first—it
may well have been our pipeline. There were only three weeks between those notes and the public patch, so by
mid-August the HGFS vulnerability was almost certainly moving through someone else's disclosure pipeline
already. On `vmxnet3`, there is no ambiguity: we walked past it, and others found and submitted it. Finding
a bug and sitting on it differs completely from finding and reporting it, so the credit in both cases reflects
what actually happened.

Two direct lessons I took away:

1. **An unsubmitted finding is worth almost nothing to anyone except you.** My mistake was specific: I decided
   to hold HGFS and submit it later in one big writeup—partly because the senior model convinced me it was
   low severity (just DoS) and I told myself it could wait. It couldn't. The technical work was real, and the
   output was zero CVEs and zero credit. Put bluntly, I screwed up by not sending it. No excuses—disclosure
   discipline has to be wired into the process before you start.
2. **Don't blindly trust a low-severity call.** I went along with the senior model's "DoS" call on a
   guest-to-host stack overflow because of a stack cookie and an ugly tail, while the vendor scored it 8.1
   and code execution. Report by bug class and leave severity scoring to the vendor.

If I compress it to one line: report as soon as you have a working repro, even if the team rates it DoS or
lower. Assessing final severity is the vendor's call.

I'm not actively on this right now. When I free up time, I'd like to pick the campaign back up, diff old
leads from my notes against newer patches, and report anything that turns out to be still unpatched.

---

## Takeaways: Reusable Detectors

The real output of a campaign like this is reusable detectors that outlive individual patches. These two bugs
are fixed; the patterns keep running on the next build and the next target:

- **Pattern A — misplaced guard on a bulk copy.** Large fixed buffer, copy sized from guest length, bounds
  check placed after the copy or checking the wrong value. (Reference: HGFS, CVE-2026-59347.)
- **Pattern B — integer overflow on length sums without unsigned promotion.** Additive or multiplicative math
  on guest lengths compared against a constant in a narrow or signed type. Often lives in shared helpers, so
  one instance frequently covers multiple reachable devices. (Reference: `vmxnet3`, CVE-2026-59346.)
- **Pattern C — heap overflow on scatter-gather (borrowed, not mine).** Guest descriptor list whose count or
  total length gets checked against a heap buffer capacity with a flawed comparison. We took it from public
  research—Synacktiv's PVSCSI escape at Pwn2Own Berlin 2025 (**CVE-2025-41238**, VMSA-2025-0013)—and applied
  it as a sibling filter across non-render DMA devices (AHCI, NVMe, SCSI, USB).

Alongside the patterns, simple habits from our workflow made the difference: trace data provenance upstream
before analyzing a sink, cover every axis rather than stopping after one clean pass (spatial, arithmetic,
type, temporal, state), and double-check disputed points at the instruction level—sooner or later your
decompiler, call graph, and model will all show you something the raw bytes contradict.

Working against a target where the vendor trims away a little more easy ground every week comes down to
keeping the process steady so you do not slide into blind enumeration. Everything here—HGFS and the body of
negatives—came out of a pipeline assembled on mid-2026 models. Stronger models and bigger budgets would speed
it up, while the underlying workflow stays the same.

---

## About the Author / Contact

Independent security researcher with practical experience in virtualization and systems-level vulnerability
research. I work with models as a team: the senior role sets technical direction while I hold the overall
context, choose targets, filter hypotheses, validate claims at runtime, and stand behind every statement here.
Any mistakes are mine.

*Contact: [denxddjob@proton.me](mailto:denxdd1993@gmail.com) · [github.com/gtrqa](https://github.com/gtrqa)*

---

## Disclaimer

This article describes independent security research conducted in my own free time, strictly for research
and educational purposes. All work was performed on my own local hardware, on a licensed copy of VMware
Workstation installed and operated by me, completely offline. At no point did it touch third-party systems,
networks, data, or accounts, and nothing was done without authorization.

Both vulnerabilities discussed (CVE-2026-59347 and CVE-2026-59346) were patched by the vendor in VMware
26H1u1 and have been public since VMSA-2026-0007; this article discusses only that already-patched and
publicly documented material. It intentionally contains no working exploit, no weaponized proof-of-concept,
and no details of any unpatched issues. Any binary modifications described—such as the one-off MSR emulation
change and guest driver test patch—were applied exclusively to my own local copy, were never distributed, and
served solely to study and harden my own environment.

The conclusions reflect my own independent analysis; any similarity to parallel work by others is coincidental
and independent. This document is provided "as is" for informational purposes only. It is not legal,
security, or other professional advice, and reflects my personal views rather than the position of any
employer, client, or third party. VMware, Broadcom, and all other product and company names are trademarks of
their respective owners; their use here is purely descriptive and implies no affiliation with or endorsement by
them. Compliance with all applicable laws and software license terms is your own responsibility.

---

### References

- Broadcom, **VMSA-2026-0007** — VMware Workstation and Fusion (patched in 26H1u1), published 2026-09-03.
  *support.broadcom.com* (primary source).
- **CVE-2026-59347** — stack-based buffer overflow in HGFS (CWE-121), CVSS 8.1, Important. Reported by Tencent
  Xuanwu Lab (Yeonghyeon Choi, Tianchu Chen).
- **CVE-2026-59346** — integer overflow in `vmxnet3`, CVSS 9.3, Critical. Reported by h4urek (secsys lab) and
  Y² / Stan S through Trend Micro ZDI.
- **CVE-2025-41238** / **VMSA-2025-0013** — heap overflow in PVSCSI, VMware Workstation escape, Synacktiv,
  Pwn2Own Berlin 2025 (external reference for Pattern C).
