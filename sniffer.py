#!/usr/bin/env python3
import argparse
import datetime
import errno
import ipaddress
import selectors
import signal
import socket
import struct
import sys
import time

from filters import parse_expression
from packet import PacketInfo, parse_packet


ETH_P_ALL = 0x0003
LINKTYPE_ETHERNET = 1 # код Ethernet канального уровня
MAX_PACKET_SIZE = 262144


class PcapWriter:
    """ запись pcap файла """

    def __init__(self, filename, snaplen):
        self.file = open(filename, "wb")
        try:
            header = struct.pack("<IHHIIII", # little-endian
                0xA1B2C3D4, # магическое число для порядка байтов
                2, # версия pcap 2.4
                4,
                0, # смещение часового пояса
                0,
                snaplen, # макс длина пакета
                LINKTYPE_ETHERNET) # тип заголовков внутри
            self.file.write(header)
            self.file.flush()

        except Exception:
            self.file.close()
            raise

    def write_packet(self, sec, nsec, frame):
        usec = nsec // 1000
        length = len(frame)

        self.file.write(struct.pack("<IIII", sec, usec, length, length))
        self.file.write(frame)
        # при ctrl c в буфере ничего не останется
        self.file.flush()

    def close(self):
        if not self.file.closed:
            try:
                self.file.flush()
            finally:
                self.file.close()


def positive_int(value):
    try:
        number = int(value, 10)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("ожидалось целое число") from exc

    if number <= 0:
        raise argparse.ArgumentTypeError("число должно быть больше нуля")
    return number


def port_number(value: str) -> int:
    try:
        number = int(value, 10)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("ожидался номер порта") from exc

    if not 0 <= number <= 65535:
        raise argparse.ArgumentTypeError("порт должен быть от 0 до 65535")
    return number


def build_argument_parser():
    parser = argparse.ArgumentParser(
        prog="sniffer",
        description="Сниффер Ethernet-пакетов для Linux",
    )
    parser.add_argument(
        "-i", "--interface",
        dest="interfaces",
        action="append",
        required=True,
        metavar="IFACE",
        help="интерфейс; можно указать несколько раз",
    )
    parser.add_argument("-w", dest="pcap_file", metavar="FILE")
    parser.add_argument("-c", dest="count", type=positive_int, metavar="N")
    parser.add_argument("-v", dest="verbose", action="store_true")
    parser.add_argument("-x", dest="hex_dump", action="store_true")

    parser.add_argument("--proto", choices=("tcp", "udp"))
    parser.add_argument("--host", type=ipaddress.ip_address, metavar="IP")
    parser.add_argument("--port", type=port_number, metavar="PORT")

    parser.add_argument(
        "expression",
        nargs="*",
        metavar="EXPRESSION",
        help="фильтр: tcp/udp/ip/ip6, host/net/port, and/or/not и скобки",
    )
    return parser


def packet_matches(packet, args, expression):
    """ определяет, должен ли пакет пройти фильтрацию"""
    if expression is not None and not expression.matches(packet):
        return False

    if args.proto == "tcp" and packet.ip_protocol != 6:
        return False
    if args.proto == "udp" and packet.ip_protocol != 17:
        return False

    if args.host is not None:
        if packet.ip_src != args.host and packet.ip_dst != args.host:
            return False

    if args.port is not None:
        if args.port not in (packet.src_port, packet.dst_port):
            return False

    return True


def get_capture_timestamp(ancdata):
    """ пробуем извлечь временную метку, которую ядро приложило к пакету, а если её нет — время сразу после recvmsg """
    timestamp_types = {getattr(socket, "SO_TIMESTAMPNS", 35),
        getattr(socket, "SCM_TIMESTAMPNS", getattr(socket, "SO_TIMESTAMPNS", 35))}
    timespec_size = struct.calcsize("@ll")

    # перебираем сообщения пока не найдем метку ядра
    for level, cmsg_type, data in ancdata:
        if ( level == socket.SOL_SOCKET and cmsg_type in timestamp_types
            and len(data) >= timespec_size):

            sec, nsec = struct.unpack_from("@ll", data)
            if 0 <= nsec < 1_000_000_000:
                return int(sec), int(nsec)

    now = time.time_ns()
    return divmod(now, 1_000_000_000)


def format_time(sec, nsec):
    local_time = datetime.datetime.fromtimestamp(sec)
    return local_time.strftime("%H:%M:%S.") + f"{nsec // 1000:06d}"


def make_hex_dump(frame):
    """ формирует hex-дамп для Ethernet кадра"""
    lines = []

    for offset in range(0, len(frame), 16):
        chunk = frame[offset:offset + 16]
        hex_part = " ".join(f"{byte:02x}" for byte in chunk)
        ascii_part = "".join(chr(byte) if 0x20 <= byte <= 0x7E else "."
            for byte in chunk)
        lines.append(f"{offset:04x}  {hex_part:<47}  {ascii_part}")

    return lines


def output_packet(packet, interface, frame, timestamp, args):
    """ формирует и выводит пакет на экран """
    sec, nsec = timestamp

    line = (f"{format_time(sec, nsec)} {interface} {packet.proto_label} "
        f"{packet.src} > {packet.dst} {len(frame)}")
    if packet.info:
        line += f" {packet.info}"

    lines = [line]

    if args.verbose:
        lines.extend(f"    {header}" for header in packet.headers)

    if args.hex_dump:
        lines.extend(make_hex_dump(frame))

    sys.stdout.write("\n".join(lines) + "\n")
    sys.stdout.flush()


def run_capture(args, expression):
    if not hasattr(socket, "AF_PACKET"):
        raise OSError("AF_PACKET доступен только в Linux")

    selector = selectors.DefaultSelector()
    sockets = []
    writer = None
    accepted_packets = 0
    stopping = {"requested": False} # флаг остановки

    old_sigint_handler = signal.getsignal(signal.SIGINT)

    def request_stop(_signum, _frame):
        stopping["requested"] = True

    signal.signal(signal.SIGINT, request_stop) # при ctr+c ставится флаг остановки

    try:
        ancillary_size = socket.CMSG_SPACE(struct.calcsize("@ll")) # размер буфера для доп данных recvmsg

        for interface in args.interfaces:
            raw_sock = socket.socket(socket.AF_PACKET, # raw сокет на ethernet уровне
                socket.SOCK_RAW,
                socket.htons(ETH_P_ALL)) # запрашиваем все протоколы
            sockets.append(raw_sock)

            try:
                timestamp_option = getattr(socket, "SO_TIMESTAMPNS", 35)
                raw_sock.setsockopt(socket.SOL_SOCKET, # вкл на сокете SO_TIMESTAMPNS, чтобы ядро прикрепляло нс метки к пакетам
                    timestamp_option,
                    1)
            except OSError:
                pass

            raw_sock.bind((interface, 0))
            raw_sock.setblocking(False)
            selector.register(raw_sock, selectors.EVENT_READ, data=interface)

        if args.pcap_file:
            writer = PcapWriter(args.pcap_file, MAX_PACKET_SIZE)

        while not stopping["requested"]:
            try:
                ready = selector.select(timeout=0.5) # просыпаемся, когда хотя бы на одном их интерфейсе есть ответ
            except InterruptedError:
                continue

            for key, _mask in ready:
                raw_sock = key.fileobj
                interface = key.data

                # Читаем все уже готовые кадры с этого сокета.
                while not stopping["requested"]:
                    try:
                        frame, ancdata, _msg_flags, _address = raw_sock.recvmsg(MAX_PACKET_SIZE, ancillary_size)
                    except BlockingIOError:
                        break
                    except InterruptedError:
                        continue

                    timestamp = get_capture_timestamp(ancdata)

                    try:
                        packet = parse_packet(frame)
                    except (IndexError, struct.error, ValueError):
                        packet = PacketInfo(proto_label="MALFORMED")

                    if not packet_matches(packet, args, expression):
                        continue

                    if writer is not None:
                        writer.write_packet(
                            timestamp[0],
                            timestamp[1],
                            frame)

                    output_packet(packet, interface, frame, timestamp, args)
                    accepted_packets += 1

                    if args.count is not None and accepted_packets >= args.count: # достигли заданного лимита
                        stopping["requested"] = True
                        break

                if stopping["requested"]:
                    break

    finally:
        try:
            selector.close()
        finally:
            for raw_sock in sockets:
                try:
                    raw_sock.close()
                except OSError:
                    pass

            if writer is not None:
                try:
                    writer.close()
                except OSError as exc:
                    print(f"sniffer: ошибка закрытия pcap: {exc}", file=sys.stderr)

            signal.signal(signal.SIGINT, old_sigint_handler)


def main(argv=None):
    parser = build_argument_parser()
    args = parser.parse_args(argv)

    expression_text = " ".join(args.expression)
    try:
        expression = parse_expression(expression_text)
    except ValueError as exc:
        parser.error(f"ошибка в EXPRESSION: {exc}")

    try:
        run_capture(args, expression)
    except OSError as exc:
        print(f"sniffer: {exc}", file=sys.stderr)
        if exc.errno in (errno.EPERM, errno.EACCES):
            print("Для захвата нужны root-права или capability CAP_NET_RAW.",
                file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())