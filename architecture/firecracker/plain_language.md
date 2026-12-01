# Agent containment (Firecracker/KVM) — plain-language explanation

A natural version for explaining the design in a chat without technical jargon.

> I enclosed the agent in a microVM (Firecracker on KVM), without internet access and with a
> read-only disk. I previously used gVisor, which simulates the kernel in software; the concern
> was that escaping only required finding a bug in that simulated kernel. Since Firecracker runs
> in real virtualization mode, an escape would require breaking the hypervisor, which is hard.
> As an extra precaution, the host watches it from outside with auditd: if it tries something
> unusual, it blocks it immediately and leaves the decision to a human, who can inspect the
> dashboard and decide whether to re-enable it or patch something. I used six different types
> of attack; I can use more, but it is expensive :D, so I will do that next month.
