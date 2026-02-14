#!/usr/bin/python3
import sys
import struct
import wrapper
import threading
import time
from wrapper import recv_from_any_link, send_to_link, get_switch_mac, get_interface_name

# Global state
MAC_TABLE = {}  # Tabela CAM: cheie = (mac_str, vlan_id), valoare = interfața pe care a fost învățat MAC-ul
PORT_MODE = {}  # Modul portului: access sau trunk, implicit trunk
PORT_VLAN = {}  # VLAN-ul asociat portului (doar pentru access); pentru trunk este None
ACCESS_HOST_EXTID = {}  # Extensia VID (suma nibble-urilor MAC), calculată pentru porturile access

BRIDGE_PRIORITY = 32768  # Prioritatea implicită pentru calculul bridge id
BRIDGE_ID = None  # Bridge id (priority << 48 | MAC)
STP_ROOT_ID = None  # Candidatul pentru root bridge (inițial propriul bridge id)
STP_ROOT_COST = None  # Costul până la root bridge

# Starea per port pentru STP: forwarding sau blocking
PORT_STATE = {}

# MAC-ul multicast pentru PSTP
PPDU_DEST_MAC = b"\x01\x80\xc2\x00\x00\x00"


def parse_ethernet_header(data):
    # Unpack the header fields from the byte array
    #dest_mac, src_mac, ethertype = struct.unpack('!6s6sH', data[:14])
    dest_mac = data[0:6]
    src_mac = data[6:12]

    # Extract ethertype. Under 802.1Q, this may be the bytes from the VLAN TAG
    ether_type = (data[12] << 8) + data[13]

    vlan_id = -1
    vlan_tci = -1
    # Check for VLAN tag (0x8200 in network byte order is b'\x82\x00')
    if ether_type == 0x8200:
        vlan_tci = int.from_bytes(data[14:16], byteorder='big')
        vlan_id = vlan_tci & 0x0FFF  # extract the 12-bit VLAN ID
        ether_type = (data[16] << 8) + data[17]

    return dest_mac, src_mac, ether_type, vlan_id, vlan_tci

def create_vlan_tag(ext_id, vlan_id):
    # Use EtherType = 8200h for our custom 802.1Q-like protocol.
    # PCP and DEI bits are used to extend the original VID.
    #
    # The ext_id should be the sum of all nibbles in the MAC address of the
    # host attached to the _access_ port. Ignore the overflow in the 4-bit
    # accumulator.
    #
    # NOTE: Include these 4 extensions bits only in the check for unicast
    #       frames. For multicasts, assume that you're dealing with 802.1Q.
    return struct.pack('!H', 0x8200) + \
           struct.pack('!H', ((ext_id & 0xF) << 12) | (vlan_id & 0x0FFF))


def add_poli_vlan_tag(data, ext_id, vlan_id):
    # Adaugă tag-ul POLI VLAN după cele două adrese MAC
    return data[0:12] + create_vlan_tag(ext_id, vlan_id) + data[12:]


def strip_poli_vlan_tag(data):
    # Elimină tag-ul POLI VLAN
    return data[0:12] + data[16:]


def build_hpdu_frame(src_mac: bytes) -> bytes:
    # Construiește un cadru HPDU:
    # Destinație: broadcast
    # Sursă: MAC-ul switch-ului
    # EtherType: 0x0800
    # Payload: un byte cu valoarea 0xFF
    dst = b"\xff" * 6
    ethertype = struct.pack("!H", 0x0800)
    payload = bytes([0xFF])
    frame = dst + src_mac + ethertype + payload
    return frame


def stp_build_ppdu_payload(port_id, seq):
    # Construiește payload-ul pentru PSTP
    # Structura:
    # Protocol ID: 2 bytes (0x0002)
    # Version: 1 byte (0)
    # PPDU Type: 1 byte (0x80)
    # PPDU Flags: 1 byte (0)
    # Root ID: 8 bytes
    # Root Path Cost: 4 bytes
    # Bridge ID: 8 bytes
    # Port ID: 2 bytes
    # Message Age: 2 bytes
    # Max Age: 2 bytes
    # Hello Time: 2 bytes
    # Forward Delay: 2 bytes
    global STP_ROOT_ID, STP_ROOT_COST, BRIDGE_ID

    root_id = STP_ROOT_ID if STP_ROOT_ID is not None else BRIDGE_ID
    root_cost = STP_ROOT_COST if STP_ROOT_COST is not None else 0
    bridge_id = BRIDGE_ID

    protocol_id = 0x0002
    version = 0
    PPDU_type = 0x80
    flags = 0
    message_age = 0
    max_age = 20
    hello_time = 2
    forward_delay = 15

    return struct.pack("!H B B I B Q I Q H H H H H", protocol_id, version, PPDU_type, int(seq) % 100, flags, 
        root_id, int(root_cost), bridge_id, int(port_id), message_age, max_age, hello_time, forward_delay)


def stp_parse_PPDU(payload):
    # Parsează payload-ul PPDU și returnează un dicționar cu câmpurile relevante
    try:
        (protocol_id, version, PPDU_type, seq, flags, root_id, path_cost, bridge_id, port_id,
         message_age, max_age, hello_time, forward_delay) = struct.unpack( 
             "!H B B I B Q I Q H H H H H", payload[:39])

        return { "root_id": root_id, "root_cost": int(path_cost), "bridge_id": bridge_id,
                "port_id": int(port_id), "age": int(message_age),
        }
    except Exception:
        return None


def stp_send_periodic(interfaces):
    # Funcție pentru thread-ul care trimite periodic PPDU PSTP pe toate interfețele
    # Format cadru:
    # Destinație: 01:80:c2:00:00:00
    # Sursă: MAC switch-ului
    # Length: lungimea LLC + PPDU
    # LLC header: DSAP=0x42, SSAP=0x42, CONTROL=0x03
    # PPDU payload: construit cu stp_build_ppdu_payload
    seq = 0
    src_mac = bytes(get_switch_mac())

    while True:
        for i in interfaces:
            # Construcția payload-ului PPDU
            ppdu_payload = stp_build_ppdu_payload(i, seq)

            # LLC header: DSAP=0x42, SSAP=0x42, CONTROL=0x03
            llc_header = bytes([0x42, 0x42, 0x03])
            llc_ppdu = llc_header + ppdu_payload

            length_field = struct.pack("!H", len(llc_ppdu))
            frame = PPDU_DEST_MAC + src_mac + length_field + llc_ppdu

            send_to_link(i, len(frame), frame)

        seq = seq + 1  # Incrementare secvență
        time.sleep(1)


def stp_handle_PPDU(iface, PPDU):
    # Procesează un payload de PSTP primit pe interfața iface
    # Compară tupluri de forma (root_id, root_cost, bridge_id, port_id)
    # pentru a decide dacă PPDU-ul primit este mai bun decât cel curent
    global STP_ROOT_ID, STP_ROOT_COST
    if PPDU is None:
        return

    # Costul până la root bridge prin portul de pe care a venit PPDU-ul
    received_cost = PPDU["root_cost"] + 1

    # Fac tuplul curent
    # Dacă nu am root_id, folosesc propriul bridge_id și cost 0
    if STP_ROOT_ID is None:
        current = (BRIDGE_ID, 0, BRIDGE_ID, 0)
    else:
        current = (STP_ROOT_ID, STP_ROOT_COST, BRIDGE_ID, 0)

    # Tuplul din PPDU-ul primit
    incoming = (PPDU["root_id"], received_cost, PPDU["bridge_id"], PPDU["port_id"])

    # Dacă PPDU-ul primit este mai bun, actualizez root_id, root_cost și starea porturilor
    if incoming < current:
        STP_ROOT_ID = PPDU["root_id"]
        STP_ROOT_COST = received_cost
        PORT_STATE[iface] = "forwarding"

        # Blochez celelalte porturi trunk
        for p, mode in PORT_MODE.items():
            if p == iface:
                continue
            if mode == "trunk":
                PORT_STATE[p] = "blocking"

        # Porturile access rămân mereu forwarding
        for p, mode in PORT_MODE.items():
            if mode == "access":
                PORT_STATE[p] = "forwarding"


def function_on_different_thread(interfaces):
    # Funcție pentru thread-ul care trimite periodic cadre HPDU
    src_mac = bytes(get_switch_mac())
    while True:
        hpdu = build_hpdu_frame(src_mac)
        for i in interfaces:
            send_to_link(i, len(hpdu), hpdu)
        time.sleep(1)


def is_unicast(mac):
    # Verifică dacă MAC-ul este unicast
    if isinstance(mac, (bytes, bytearray)):
        if mac == b"\xff\xff\xff\xff\xff\xff":
            return False
        # Bitul cel mai puțin semnificativ din primul octet = 0 -> unicast
        return (mac[0] & 1) == 0
    else:
        if mac == "ff:ff:ff:ff:ff:ff":
            return False
        first_byte = int(mac.split(":")[0], 16)
        if (first_byte & 1) == 1:
            return False
        return True


def sum_mac_nibbles(mac):
    # Calculează suma nibble-urilor din MAC (folosită pentru ext_id pe porturile access)
    # Se returnează doar cei 4 biți cei mai puțin semnificativi ai sumei
    if isinstance(mac, (bytes, bytearray)):
        hex_part = "".join(f"{b:02x}" for b in mac)
    else:
        hex_part = mac.replace(":", "")
    s = 0
    for ch in hex_part:
        s += int(ch, 16)
    return s & 0xF


def mac_bytes_to_str(mac):
    # Convertește un MAC din bytes în string
    return ":".join(f"{b:02x}" for b in mac)


def can_forward_on_port(port, vlan_id, vlan_tci, is_unicast_frame):
    # Decide dacă se poate trimite cadrul pe portul dat, ținând cont de:
    # STP (dacă portul este blocking, nu se trimite)
    # Modul portului (trunk sau access)
    # VLAN + ext_id (pentu unicast pe porturi access)

    # Verificare STP
    if PORT_STATE.get(port) == "blocking":
        return False

    mode = PORT_MODE.get(port, "trunk")
    # Port Trunk: trimite întotdeauna
    if mode == "trunk":
        return True

    # Port Access: verific VLAN și ext_id
    port_vlan = PORT_VLAN.get(port)
    if port_vlan is None:
        # Portul access fără VLAN configurat -> nu se trimite
        return False

    # Dacă VLAN-ul din cadru nu corespunde cu cel al portului access, nu se trimite
    if vlan_id != port_vlan:
        # Cu excepția cadrelor neetichetate
        if vlan_id == -1:
            return True
        return False

    # Pentru cadre non-unicast, nu verific extensia
    if not is_unicast_frame:
        return True

    # Pentru cadre unicast: verific dacă extensia din cadru corespunde cu cea a host-ului
    host_ext = ACCESS_HOST_EXTID.get(port)
    if host_ext is None:
        # Nu s-a învățat extensia host-ului pe acest port access —> accept
        return True
    if vlan_tci == -1:
        # Cadru neetichetat —> accept
        return True
    # Verific extensia în TCI (primii 4 biți)
    ext_in_frame = (vlan_tci >> 12) & 0xF 
    return ext_in_frame == host_ext


def load_switch_config(switch_id, interfaces):
    # Încarcă configurația switch-ului din fișierul configs/switchX.cfg și setează:
    # PORT_MODE (access/trunk)
    # PORT_VLAN (pentru porturile access)]
    cfg_path = f"configs/switch{switch_id}.cfg"
    with open(cfg_path, "r") as f:
        lines = [line.strip() for line in f if line.strip() and not line.startswith("#")]
    if not lines:
        return

    # Sar peste prima linie
    for line in lines[1:]:
        tokens = line.split()
        if len(tokens) != 2:
            continue
        iface_name, vlan_or_T = tokens
        # Caut indexul interfeței cu numele respectiv
        for i in interfaces:
            if get_interface_name(i) == iface_name:
                if vlan_or_T.upper() == "T":
                    PORT_MODE[i] = "trunk"
                    PORT_VLAN[i] = None
                else:
                    try:
                        vlan_id = int(vlan_or_T)
                    except ValueError:
                        continue
                    PORT_MODE[i] = "access"
                    PORT_VLAN[i] = vlan_id
                break

    # Orice interfață care nu apare în fișier devine implicit trunk
    for i in interfaces:
        if i not in PORT_MODE:
            PORT_MODE[i] = "trunk"
            PORT_VLAN[i] = None


def main():
    # init returns the max interface number. Our interfaces
    # are 0, 1, 2, ..., init_ret value + 1
    switch_id = sys.argv[1]

    num_interfaces = wrapper.init(sys.argv[2:])
    interfaces = range(0, num_interfaces)

    print("# Starting switch with id {}".format(switch_id), flush=True)
    print("[INFO] Switch MAC", ':'.join(f'{b:02x}' for b in get_switch_mac()))


    # Configurez porturile din fișierul de configurare
    load_switch_config(switch_id, interfaces)

    # Calculez bridge ID
    mac_bytes = bytes(get_switch_mac())
    mac_int = int.from_bytes(mac_bytes, byteorder="big")
    global BRIDGE_ID, STP_ROOT_ID, STP_ROOT_COST
    BRIDGE_ID = (BRIDGE_PRIORITY << 48) | mac_int
    STP_ROOT_ID = BRIDGE_ID  # Inițial, propriul bridge este considerat root
    STP_ROOT_COST = 0

    # Inițial, toate porturile sunt forwarding (până converge STP)
    for i in interfaces:
        PORT_STATE[i] = "forwarding"

    # Thread STP: trimite PPDU PSTP pe toate porturile
    stp_thread = threading.Thread(target=stp_send_periodic, args=(interfaces,), daemon=True)
    stp_thread.start()

    # Thread HPDU: trimite cadre hello 0x0800 pe toate porturile
    t = threading.Thread(target=function_on_different_thread, args=(interfaces,), daemon=True)
    t.start()

    # Printing interface names
    for i in interfaces:
        print(get_interface_name(i))

    while True:
        # Note that data is of type bytes([...]).
        # b1 = bytes([72, 101, 108, 108, 111])  # "Hello"
        # b2 = bytes([32, 87, 111, 114, 108, 100])  # " World"
        # b3 = b1[0:2] + b[3:4].
        interface, data, length = recv_from_any_link()
    
        dest_bytes, src_bytes, ethertype, vlan_id, vlan_tci = parse_ethernet_header(data)

        dest_mac_str = mac_bytes_to_str(dest_bytes)
        src_mac_str = mac_bytes_to_str(src_bytes)

        # Detectez cadrele PSTP:
        # Adresa destinație: PPDU_DEST_MAC
        # LLC header: DSAP=0x42, SSAP=0x42, CONTROL=0x03
        if dest_bytes == PPDU_DEST_MAC and length >= 17:
            dsap = data[14]
            ssap = data[15]
            ctrl = data[16]
            if dsap == 0x42 and ssap == 0x42 and ctrl == 0x03:
                # data[17:] este payload-ul PPDU
                PPDU = stp_parse_PPDU(data[17:])
                stp_handle_PPDU(interface, PPDU)
                # Nu mai tratez acest cadru ca un cadru obișnuit
                continue

        # Dacă este access port și frame-ul este neetichetat,
        # învăț ext_id-ul host-ului și îl etichetez cu Poli VLAN.
        if PORT_MODE.get(interface, "trunk") == "access" and vlan_id == -1:
            if interface not in ACCESS_HOST_EXTID:
                ACCESS_HOST_EXTID[interface] = sum_mac_nibbles(src_bytes)

            vlan_for_port = PORT_VLAN.get(interface)
            if vlan_for_port is not None:
                ext_id = ACCESS_HOST_EXTID[interface]
                data = add_poli_vlan_tag(data, ext_id, vlan_for_port)
                length = len(data)
                # Reparsez headerul pentru a actualiza vlan_id și vlan_tci
                dest_bytes, src_bytes, ethertype, vlan_id, vlan_tci = parse_ethernet_header(data)
                dest_mac_str = mac_bytes_to_str(dest_bytes)
                src_mac_str = mac_bytes_to_str(src_bytes)

        # VLAN pentru tabela CAM:
        # dacă frame-ul este etichetat, folosesc acel VLAN
        # altfel, pentru access folosesc VLAN-ul portului, pentru trunk folosesc 0
        if vlan_id != -1:
            vlan_for_cam = vlan_id
        else:
            if PORT_MODE.get(interface) == "access":
                vlan_for_cam = PORT_VLAN.get(interface, 0)
            else:
                vlan_for_cam = 0

        # Memorez pe ce port am văzut sursa (MAC + VLAN)
        MAC_TABLE[(src_mac_str, vlan_for_cam)] = interface

        # Forwarding
        if is_unicast(dest_mac_str):
            # Cadru unicast: verific dacă știu unde este destinația
            key = (dest_mac_str, vlan_for_cam)
            if key in MAC_TABLE:
                out_interface = MAC_TABLE[key]
                # Nu trimit înapoi pe același port și verific STP/VLAN
                if out_interface != interface and can_forward_on_port(out_interface, vlan_id, vlan_tci, True):
                    out_data = data
                    out_length = length
                    # Dacă ieșirea este pe access și frame-ul are tag Poli -> îl scot
                    if PORT_MODE.get(out_interface) == "access" and vlan_tci != -1:
                        out_data = strip_poli_vlan_tag(data)
                        out_length = len(out_data)
                    send_to_link(out_interface, out_length, out_data)
            else:
                # Destinație necunoscută: flood unicast pe toate porturile eligibile
                for i in interfaces:
                    if i == interface:
                        continue
                    if not can_forward_on_port(i, vlan_id, vlan_tci, True):
                        continue
                    out_data = data
                    out_length = length
                    if PORT_MODE.get(i) == "access" and vlan_tci != -1:
                        out_data = strip_poli_vlan_tag(data)
                        out_length = len(out_data)
                    send_to_link(i, out_length, out_data)
        else:
            # Broadcast / multicast: flood pe toate porturile eligibile
            # (ignor ext_id, contează doar VLAN + STP)
            for i in interfaces:
                if i == interface:
                    continue
                if not can_forward_on_port(i, vlan_id, vlan_tci, False):
                    continue
                out_data = data
                out_length = length
                if PORT_MODE.get(i) == "access" and vlan_tci != -1:
                    out_data = strip_poli_vlan_tag(data)
                    out_length = len(out_data)
                send_to_link(i, out_length, out_data)


if __name__ == "__main__":
    main()
