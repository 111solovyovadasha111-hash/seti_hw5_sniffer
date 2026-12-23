from dataclasses import dataclass, field
import ipaddress
import struct
from typing import List, Optional, Union


IPAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]

VLAN_TYPES = {0x8100, 0x88A8, 0x9100} # показывают, что внутри кадра есть vlan-тег


@dataclass
class PacketInfo:
    proto_label: str = "ETH(type=unknown)"
    src: str = "?"
    dst: str = "?"
    info: str = "" # tcp-флаги
    headers: List[str] = field(default_factory=list) # список для подробного режима -v

    ip_version: Optional[int] = None
    ip_protocol: Optional[int] = None # числовой код, соотв tcp/udp/icmp
    ip_src: Optional[IPAddress] = None
    ip_dst: Optional[IPAddress] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None


def _mac(raw):
    return ":".join(f"{octet:02x}" for octet in raw)


def _endpoint(address, port):
    """ формирует ip адрес+порт"""
    if address is None:
        return f"?:{port}"
    if isinstance(address, ipaddress.IPv6Address):
        return f"[{address}]:{port}"
    return f"{address}:{port}"


def _tcp_flags(flags, ns):
    """ перевод тсп флагов в короткую запись"""
    names = []
    if flags & 0x01: # FIN
        names.append("F")
    if flags & 0x02: # SYN
        names.append("S")
    if flags & 0x04: # RST
        names.append("R")
    if flags & 0x08: # PSH
        names.append("P")
    if flags & 0x10: # ACK
        names.append(".")
    if flags & 0x20: # URG
        names.append("U")
    if flags & 0x40: # ECE
        names.append("E")
    if flags & 0x80: # ECE
        names.append("W")
    if ns:
        names.append("N")

    return "[" + ("".join(names) if names else "none") + "]"


def _parse_tcp(frame, start, end, packet):
    """ разбор тсп заголовка """
    if end - start < 20:
        return False

    sport, dport = struct.unpack_from("!HH", frame, start)
    seq, ack = struct.unpack_from("!II", frame, start + 4)

    offset_and_ns = frame[start + 12]
    tcp_header_len = (offset_and_ns >> 4) * 4

    # проверка, что заголовок не обрезан
    if tcp_header_len < 20 or tcp_header_len > end - start:
        return False

    flags = frame[start + 13]
    window = struct.unpack_from("!H", frame, start + 14)[0]
    checksum = struct.unpack_from("!H", frame, start + 16)[0]
    flag_text = _tcp_flags(flags, offset_and_ns & 1)

    packet.proto_label = "TCP"
    packet.src_port = sport
    packet.dst_port = dport
    packet.src = _endpoint(packet.ip_src, sport)
    packet.dst = _endpoint(packet.ip_dst, dport)
    packet.info = flag_text

    packet.headers.append(f"TCP: sport={sport} dport={dport} seq={seq} ack={ack} "
        f"flags={flag_text} win={window} cksum=0x{checksum:04x}")
    return True


def _parse_udp(frame, start, end, packet):
    """ разбор тсп заголовка """
    if end - start < 8:
        return False

    sport, dport, udp_len, checksum = struct.unpack_from("!HHHH", frame, start)

    packet.proto_label = "UDP"
    packet.src_port = sport
    packet.dst_port = dport
    packet.src = _endpoint(packet.ip_src, sport)
    packet.dst = _endpoint(packet.ip_dst, dport)

    packet.headers.append(f"UDP: sport={sport} dport={dport} len={udp_len} "
        f"cksum=0x{checksum:04x}")
    return True


def _parse_ipv4(frame, offset, packet):
    """ разбор ipv4 заголовка """
    packet.ip_version = 4
    packet.proto_label = "IPv4(proto=?)"

    if len(frame) >= offset + 10:
        packet.ip_protocol = frame[offset + 9]
        packet.proto_label = f"IPv4(proto={packet.ip_protocol})"

    if len(frame) < offset + 20:
        return

    version_header_len = frame[offset]
    version = version_header_len >> 4
    header_len = (version_header_len & 0x0F) * 4

    if version != 4:
        return

    total_len = struct.unpack_from("!H", frame, offset + 2)[0]
    identifier = struct.unpack_from("!H", frame, offset + 4)[0]
    flags_fragment = struct.unpack_from("!H", frame, offset + 6)[0]
    ttl = frame[offset + 8]
    protocol = frame[offset + 9]
    checksum = struct.unpack_from("!H", frame, offset + 10)[0]

    packet.ip_protocol = protocol
    packet.proto_label = f"IPv4(proto={protocol})"

    src_ip = ipaddress.IPv4Address(frame[offset + 12:offset + 16])
    dst_ip = ipaddress.IPv4Address(frame[offset + 16:offset + 20])

    packet.ip_src = src_ip
    packet.ip_dst = dst_ip
    packet.src = str(src_ip)
    packet.dst = str(dst_ip)

    ip_flags = (flags_fragment >> 13) & 0x07
    flag_names = []
    if ip_flags & 0x04:
        flag_names.append("R")
    if ip_flags & 0x02: # запрет фрагментации
        flag_names.append("DF")
    if ip_flags & 0x01: # за фрагментом будут другие
        flag_names.append("MF")
    flags_text = ",".join(flag_names) if flag_names else "0"

    fragment_offset = flags_fragment & 0x1FFF

    extra = "" # строка с предупреждениями
    if header_len < 20:
        extra = f" invalid_ihl={header_len}"
    elif total_len < header_len:
        extra = " invalid_total_len"
    elif len(frame) < offset + header_len:
        extra = f" ihl={header_len}(truncated)"

    packet.headers.append(f"IPv4: src={src_ip} dst={dst_ip} ttl={ttl} proto={protocol} "
        f"len={total_len} id=0x{identifier:04x} flags={flags_text} "
        f"frag={fragment_offset} cksum=0x{checksum:04x}{extra}")

    # не читаем транспортный уровень, если заголовок поврежден
    if header_len < 20 or total_len < header_len or len(frame) < offset + header_len:
        return

    # не в первом фрагменте нет начала tcp/udp заголовка
    if fragment_offset != 0:
        return

    payload_start = offset + header_len
    ip_end = min(len(frame), offset + total_len)

    if protocol == 6:
        _parse_tcp(frame, payload_start, ip_end, packet)
    elif protocol == 17:
        _parse_udp(frame, payload_start, ip_end, packet)


def _parse_ipv6(frame, offset, packet):
    """ разбор ipv6 заголовка """
    packet.ip_version = 6
    packet.proto_label = "IPv6(nh=?)"

    if len(frame) >= offset + 7:
        next_header = frame[offset + 6] # тип следующего заголовка
        packet.ip_protocol = next_header
        packet.proto_label = f"IPv6(nh={next_header})"

    if len(frame) < offset + 40:
        return

    first_word = struct.unpack_from("!I", frame, offset)[0]
    version = first_word >> 28

    if version != 6:
        return

    flow_label = first_word & 0x000FFFFF
    payload_len = struct.unpack_from("!H", frame, offset + 4)[0]
    next_header = frame[offset + 6]
    hop_limit = frame[offset + 7]

    packet.ip_protocol = next_header
    packet.proto_label = f"IPv6(nh={next_header})"

    src_ip = ipaddress.IPv6Address(frame[offset + 8:offset + 24])
    dst_ip = ipaddress.IPv6Address(frame[offset + 24:offset + 40])

    packet.ip_src = src_ip
    packet.ip_dst = dst_ip
    packet.src = str(src_ip)
    packet.dst = str(dst_ip)

    packet.headers.append(f"IPv6: src={src_ip} dst={dst_ip} hop_limit={hop_limit} "
        f"next_header={next_header} payload_len={payload_len} "
        f"flow_label=0x{flow_label:05x}")

    payload_start = offset + 40
    payload_end = min(len(frame), payload_start + payload_len)

    if next_header == 6:
        _parse_tcp(frame, payload_start, payload_end, packet)
    elif next_header == 17:
        _parse_udp(frame, payload_start, payload_end, packet)


def _parse_packet(frame):
    """ разбор ethernet кадра """
    packet = PacketInfo()

    if len(frame) >= 12:
        dst_mac = _mac(frame[0:6])
        src_mac = _mac(frame[6:12])
        packet.src = src_mac
        packet.dst = dst_mac

    if len(frame) < 14:
        packet.proto_label = "ETH(type=truncated)"
        return packet

    outer_type = struct.unpack_from("!H", frame, 12)[0]
    ether_type = outer_type
    offset = 14

    packet.headers.append(f"Ethernet: src={packet.src} dst={packet.dst} "
        f"type=0x{outer_type:04x}")

    # если есть теги vlan - протокол внутри пакета
    vlan_count = 0
    while ether_type in VLAN_TYPES and vlan_count < 8:
        if len(frame) < offset + 4:
            packet.proto_label = f"ETH(type=0x{ether_type:04x})"
            return packet

        tci, inner_type = struct.unpack_from("!HH", frame, offset) # тип протокола внутри vlan
        pcp = (tci >> 13) & 0x07 # приоритет
        dei = (tci >> 12) & 0x01 # признак допустимости сброса
        vlan_id = tci & 0x0FFF

        packet.headers.append(f"VLAN: tpid=0x{ether_type:04x} tci=0x{tci:04x} "
            f"pcp={pcp} dei={dei} id={vlan_id}")

        offset += 4
        ether_type = inner_type
        vlan_count += 1

    if ether_type == 0x0800:
        _parse_ipv4(frame, offset, packet)
    elif ether_type == 0x86DD:
        _parse_ipv6(frame, offset, packet)
    else:
        packet.proto_label = f"ETH(type=0x{ether_type:04x})"

    return packet


def parse_packet(frame):
    try:
        return _parse_packet(frame)
    except (IndexError, struct.error, ValueError):
        return PacketInfo(proto_label="MALFORMED")