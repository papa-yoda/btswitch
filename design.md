# BTSwitch — Product design

Move a Bluetooth peripheral between macOS and Linux computers with one action from either end. The first target is an Apple Magic Trackpad shared by multiple MacBooks and an Omarchy desktop. After setup, switching should require no cable, manual disconnect, re-pairing, or interaction with the other computer. Preserve native gestures and scrolling.

## Pull here or push there

The computer where I run the command determines the direction. Every registered computer can do both. There is no permanent primary computer.

- **Pull here** — I’ve sat down at the desktop. `btswitch pull trackpad` finds which registered computer is using the trackpad and brings it here. I don’t need to know where I left it. If it’s disconnected, try connecting locally.
- **Push there** — I’m still on the MacBook. `btswitch push trackpad desktop` sends my locally connected trackpad to the desktop before I leave. I don’t need to touch the desktop to accept it.

These examples describe the same MacBook → desktop handoff. Only the initiator changes. Reverse the roles to switch back. Commands are proposed, not implemented.

If the destination already has the device, report success without interrupting it. If a third computer has it, push must not take it from that computer. Pull from the intended destination instead.

## One handoff, two entry points

1. **Check readiness.** Confirm the destination is authorized, reachable, and ready to connect to this peripheral before releasing anything. Query only registered peers. A remembered pairing is not an active connection; an unreachable peer has unknown status.
2. **Release.** Ask the active source to disconnect, not forget, the device. If a known source cannot release it, stop and explain why. Reject competing handoffs for the same device rather than switching it twice.
3. **Connect and verify.** Have the destination connect and confirm a live Bluetooth connection. A successful disconnect or an accepted request is not success.
4. **Recover.** If connection fails after release and the destination confirms it is disconnected, try to reconnect the original source. Report where the device ended up. If the destination stops responding, report an unconfirmed result and offer a status check rather than blindly switching it back.

A sleeping destination leaves the current connection intact. Never queue a surprise transfer for when it wakes.

## First milestone: prove the handoff

Use one MacBook, the Omarchy desktop, and the actual Magic Trackpad. Establish initial pairing requirements, then try each case repeatedly without a cable or re-pairing between attempts:

- MacBook → desktop: pull from the desktop; separately, push from the MacBook.
- Desktop → MacBook: pull from the MacBook; separately, push from the desktop.

Check pointer input, scrolling, gestures, and whether the old computer reclaims the connection. Repeat a completed request, try a sleeping destination, and test recovery after a failed connection. Record any manual steps. If either host loses pairing, resolve that before investing in the interface. Architecture and transport remain open.

## Everyday use after validation

- **Quick switching:** Bind a shortcut to a complete command, including the device and, for push, the destination. No TUI required.
- **Groups:** Allow a named group such as `desk` in place of a device. Check readiness for all members before releasing any. Move the keyboard last so the user retains control as long as possible. Report partial results per device.
- **Terminal interface:** Provide a responsive, keyboard-navigable view of computer availability and live peripheral connections. Support pull, push, computer registration and removal, discovery across registered computers, device selection, configuration, progress, diagnostics, and recovery. Also support a configuration file.
- **Setup and upgrades:** Clone the Git repository on each participating computer. Guide users through dependencies, permissions, readiness checks, and explicit authorization of computers and peripherals. Preserve configuration across upgrades.
- **Scope:** Keep dependencies and resource use low. No cloud service or dedicated server. Support additional computers and peripheral types without changing the meaning of pull or push.
