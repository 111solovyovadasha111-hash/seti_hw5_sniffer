import ipaddress
import re
from dataclasses import dataclass
from typing import Optional

from packet import PacketInfo

""" превращает строку вида
tcp and (src host 192.168.1.1 or dst port 443)
в дерево объектов и проверяет, удовл ли разобранный пакет этому условию"""

class Expr: # базовый класс для and not or
    def matches(self, packet):
        raise NotImplementedError


@dataclass
class Primitive(Expr):
    kind: str # tcp, host, net, port и тд
    value: object = None # значение для сравнения
    direction: Optional[str] = None # src, dst или None

    def matches(self, packet):
        if self.kind == "tcp":
            return packet.ip_version in (4, 6) and packet.ip_protocol == 6

        if self.kind == "udp":
            return packet.ip_version in (4, 6) and packet.ip_protocol == 17

        if self.kind == "ip":
            return packet.ip_version == 4

        if self.kind == "ip6":
            return packet.ip_version == 6

        if self.kind == "host":
            if self.direction == "src":
                return packet.ip_src == self.value
            if self.direction == "dst":
                return packet.ip_dst == self.value
            return packet.ip_src == self.value or packet.ip_dst == self.value

        if self.kind == "net": # проверка принадлежности подсети
            addresses = []
            if self.direction in (None, "src"):
                addresses.append(packet.ip_src)
            if self.direction in (None, "dst"):
                addresses.append(packet.ip_dst)

            for address in addresses:
                if address is not None:
                    try:
                        if address in self.value: # попадает ли ip в диапазон подсети
                            return True
                    except TypeError:
                        pass
            return False

        if self.kind == "port":
            ports = []
            if self.direction in (None, "src"):
                ports.append(packet.src_port)
            if self.direction in (None, "dst"):
                ports.append(packet.dst_port)
            return self.value in ports

        return False


@dataclass
class NotExpr(Expr):
    child: Expr

    def matches(self, packet):
        return not self.child.matches(packet)


@dataclass
class AndExpr(Expr):
    left: Expr
    right: Expr

    def matches(self, packet):
        return self.left.matches(packet) and self.right.matches(packet)


@dataclass
class OrExpr(Expr):
    left: Expr
    right: Expr

    def matches(self, packet):
        return self.left.matches(packet) or self.right.matches(packet)


class _Parser:
    def __init__(self, text):
        self.tokens = re.findall(r"\(|\)|[^\s()]+", text) # отдельные токены - слово, число, непробельный символ
        self.pos = 0

    def _peek(self):
        """ текущий токен """
        if self.pos >= len(self.tokens):
            return None
        return self.tokens[self.pos].lower()

    def _take(self, expected: str = "аргумент"):
        """ берем и сдвигаем токен """
        if self.pos >= len(self.tokens):
            raise ValueError(f"ожидался {expected}")
        token = self.tokens[self.pos]
        self.pos += 1
        return token

    def parse(self):
        if not self.tokens:
            return None

        result = self._parse_or()
        if self.pos != len(self.tokens):
            raise ValueError(f"неожиданный токен: {self.tokens[self.pos]!r}")
        return result

    def _parse_or(self):
        result = self._parse_and()

        while self._peek() == "or":
            self.pos += 1
            result = OrExpr(result, self._parse_and())

        return result

    def _parse_and(self):
        result = self._parse_not()

        while True:
            token = self._peek()

            if token == "and":
                self.pos += 1
                result = AndExpr(result, self._parse_not())
            elif token is None or token in ("or", ")"):
                break
            else:
                result = AndExpr(result, self._parse_not())

        return result

    def _parse_not(self):
        if self._peek() == "not":
            self.pos += 1
            return NotExpr(self._parse_not())
        return self._parse_primary()

    def _parse_primary(self):
        token = self._take("примитив или '('").lower()

        if token == "(":
            result = self._parse_or()
            if self._peek() != ")":
                raise ValueError("не найдена закрывающая ')' в выражении")
            self.pos += 1
            return result

        direction = None
        if token in ("src", "dst"):
            direction = token
            kind_token = self._take("'host', 'net' или 'port' после src/dst")
            kind = kind_token.lower()
            if kind not in ("host", "net", "port"):
                raise ValueError(f"после {token} ожидался host, net или port")
        else:
            kind = token

        if kind in ("tcp", "udp", "ip", "ip6"):
            if direction is not None:
                raise ValueError(f"нельзя использовать {direction} перед {kind}")
            return Primitive(kind)

        if kind == "host":
            value_text = self._take("IP-адрес после host")
            try:
                value = ipaddress.ip_address(value_text)
            except ValueError as exc:
                raise ValueError(f"некорректный IP-адрес: {value_text}") from exc
            return Primitive("host", value, direction)

        if kind == "net":
            value_text = self._take("сеть после net")
            try:
                value = ipaddress.ip_network(value_text, strict=False)
            except ValueError as exc:
                raise ValueError(f"некорректная сеть: {value_text}") from exc
            return Primitive("net", value, direction)

        if kind == "port":
            value_text = self._take("номер порта после port")
            try:
                value = int(value_text, 10)
            except ValueError as exc:
                raise ValueError(f"некорректный порт: {value_text}") from exc

            if not 0 <= value <= 65535:
                raise ValueError(f"порт должен быть от 0 до 65535: {value_text}")
            return Primitive("port", value, direction)

        raise ValueError(f"неизвестный примитив фильтра: {token!r}")


def parse_expression(text):
    return _Parser(text).parse()