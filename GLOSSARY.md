# jev-guard

jev-guard checks what local coding agents attempt on a developer's machine and limits the damage their mistakes can do.

## Language

### Protection levels

**Contained**:
The protection level in which the operating system stops an agent's commands from changing files outside the **Approved roots**, and direct edits outside them are blocked. It is claimed only for launches where this has been demonstrated.
_Avoid_: Protected mode, sandboxed, isolated

**Guarded**:
The protection level that relies only on checking each attempt before it runs. It makes no claim about what a running command can change.
_Avoid_: Limited prevention, fallback mode, degraded mode

### Files

**Approved root**:
A folder the developer has authorised an agent to change. Approval does not make its contents a **Disposable path**.
_Avoid_: Writable root, allowed path, workspace

**Disposable path**:
A path whose contents the developer has said may be destroyed without asking.
_Avoid_: Temporary path, cache, ignored file

**Uncommitted work**:
Content inside an **Approved root** that is not committed and counts as the developer's. Content the agent was seen writing and anything in a **Disposable path** are not **Uncommitted work**.
_Avoid_: Dirty files, human edits, pending changes

### Enforcement

**Runner**:
The part of jev-guard that starts an agent's command so that it can change files only inside the **Approved roots**.
_Avoid_: Wrapper, helper, launcher, sandbox
