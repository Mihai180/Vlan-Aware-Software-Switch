# Software VLAN-Aware Ethernet Switch with Custom STP

**Mihai-Ionuț Păunescu**

---

## Overview

This project implements a Layer 2 software switch with:

- VLAN-aware MAC learning (CAM table)
- Custom 802.1Q-like tagging protocol (POLI VLAN)
- A simplified distributed Spanning Tree Protocol (PSTP)
- Strict control-plane / data-plane separation

The switch operates on raw Ethernet frames and was tested in a Mininet environment using real packet forwarding and Wireshark inspection.

The goal was to design a loop-free, VLAN-isolated switching system using low-level packet manipulation and distributed root election.

---

## Architecture

The switch consists of three main components:

1. **Data Plane**
   - Frame parsing
   - VLAN processing
   - CAM learning
   - Forwarding logic

2. **Control Plane**
   - PSTP state machine
   - Periodic PPDU transmission
   - Root bridge election
   - Port state management

3. **VLAN Tagging Layer**
   - Custom POLI tag insertion/removal
   - VLAN isolation enforcement

Control traffic is strictly separated from data traffic.

---

# Data Plane

## VLAN-Aware CAM Table

The CAM table stores entries indexed by:

```
(MAC address, VLAN ID) → ingress port
```

This ensures:

- The same MAC can exist in different VLANs
- Proper isolation between broadcast domains
- Correct unicast forwarding behavior

---

## Frame Processing Pipeline

On frame reception:

1. Parse Ethernet header.
2. Identify whether the frame contains a POLI VLAN tag.
3. Determine VLAN:
   - Tagged → extract VLAN ID.
   - Untagged on access port → use configured VLAN.
   - Untagged on trunk port → VLAN 0.
4. Learn `(source_mac, vlan)` in CAM.
5. Forward according to CAM + VLAN + PSTP state.

---

## Forwarding Rules

- **Unicast**
  - If destination exists in CAM → forward to learned port.
  - Otherwise → flood within VLAN.
- **Broadcast**
  - Flood within VLAN.
- **Flooding respects:**
  - VLAN boundaries
  - PSTP port states

Ports in `BLOCKING` state never forward data traffic.

---

# VLAN Implementation (POLI 802.1Q-like)

A custom VLAN tagging format is used:

- **EtherType:** `0x8200`
- **TCI (16 bits):**
  - 4 MSB → `ext_id`
  - 12 LSB → VLAN ID

---

## Extended VLAN ID (ext_id)

`ext_id` is computed as:

- Sum of all hexadecimal nibbles of the host MAC address
- Overflow ignored
- Only lower 4 bits retained

This allows per-host differentiation on access ports.

---

## Tag Handling Strategy

### Access Ports

- Ingress (untagged) → insert POLI tag.
- Egress → remove POLI tag.

### Trunk Ports

- Frames are always transmitted tagged.
- VLAN isolation strictly enforced.

This guarantees:

- No tag leakage to end hosts.
- Proper inter-switch VLAN propagation.
- VLAN-aware MAC learning.

---

# PSTP – Custom Spanning Tree Protocol

PSTP prevents loops in topologies containing redundant links.

Each switch maintains:

- `bridge_id`
- `root_id`
- `root_cost`
- Per-port state (`FORWARDING` / `BLOCKING`)

---

## Initial State

- Each switch assumes itself as root.
- All ports start in `FORWARDING`.

---

## Control Frames

### HPDU
- Periodic keepalive frame.
- Broadcast Ethernet.
- EtherType `0x0800`.
- Payload: single byte (255).

### PPDU

Encapsulated using LLC:

- Destination MAC: `01:80:c2:00:00:00`
- DSAP/SSAP/Control: `0x42/0x42/0x03`
- Big-endian encoding

Contains:

- Root Bridge ID
- Sender Bridge ID
- Root Path Cost
- Port ID
- Timers

---

## Root Election Algorithm

For each received valid PPDU:

1. Compute candidate root cost = received_cost + 1.
2. Build comparison tuple:

   Current:
   ```
   (root_id, root_cost, bridge_id, port_id)
   ```

   Received:
   ```
   (received_root_id, candidate_cost, sender_bridge_id, sender_port_id)
   ```

3. Compare lexicographically:

   - Lower root_id preferred
   - Then lower path cost
   - Then lower bridge_id
   - Then lower port_id

If superior:

- Update `root_id`
- Update `root_cost`
- Mark receiving port as root port (`FORWARDING`)
- Block other trunk ports
- Keep access ports forwarding

---

## Convergence Guarantee

After convergence:

- Exactly one root bridge exists.
- Each non-root switch has:
  - One root port (FORWARDING)
  - Zero or more blocked trunk ports
  - All access ports active

This ensures loop-free forwarding while preserving connectivity.

---

# Control Plane Isolation

Control frames:

- Are never inserted into CAM.
- Are not flooded.
- Are not VLAN-processed.
- Are handled before data-plane logic.

This clean separation prevents protocol interference.

---

# Design Highlights

- VLAN-aware MAC learning.
- Strict trunk/access tag management.
- Tuple-based STP comparison logic.
- Periodic PPDU transmission in a dedicated thread.
- Big-endian protocol encoding.
- Explicit control-frame validation using:
  - Destination MAC
  - LLC header fields

---

# Technologies

- Python
- Raw Ethernet frame manipulation
- Linux sockets
- Mininet
- Wireshark
- Custom protocol design


## Example Frames

### POLI VLAN Tagged Frame

![POLI VLAN Frame](docs/poli-vlan-frame.jpg)

### PSTP PPDU Frame

![PSTP PPDU Frame](docs/pstp-ppdu-frame.jpg)
