import ctypes
from ctypes import wintypes
from pydivert import Packet
from enum import IntEnum

# WinDivert64.sys must exists
windivert = ctypes.WinDLL("WinDivert.dll")

HANDLE = wintypes.HANDLE

WinDivertOpen = windivert.WinDivertOpen
WinDivertOpen.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_int, ctypes.c_uint64]
WinDivertOpen.restype = HANDLE

WinDivertRecv = windivert.WinDivertRecv
WinDivertRecv.argtypes = [HANDLE, ctypes.c_void_p, ctypes.c_uint, ctypes.POINTER(ctypes.c_uint), ctypes.c_void_p]
WinDivertRecv.restype = wintypes.BOOL

WinDivertSend = windivert.WinDivertSend
WinDivertSend.argtypes = [HANDLE, ctypes.c_void_p, ctypes.c_uint, ctypes.POINTER(ctypes.c_uint), ctypes.c_void_p]
WinDivertSend.restype = wintypes.BOOL

WinDivertClose = windivert.WinDivertClose
WinDivertClose.argtypes = [HANDLE]
WinDivertClose.restype = wintypes.BOOL


class WINDIVERT_DATA_NETWORK(ctypes.Structure):
    _fields_ = [
        ("IfIdx", ctypes.c_uint32),
        ("SubIfIdx", ctypes.c_uint32),
    ]

# WINDIVERT_DATA_FLOW
class WINDIVERT_DATA_FLOW(ctypes.Structure):
    _fields_ = [
        ("Endpoint", ctypes.c_uint64),
        ("ParentEndpoint", ctypes.c_uint64),
        ("ProcessId", ctypes.c_uint32),
        ("LocalAddr", ctypes.c_uint32 * 4),
        ("RemoteAddr", ctypes.c_uint32 * 4),
        ("LocalPort", ctypes.c_uint16),
        ("RemotePort", ctypes.c_uint16),
        ("Protocol", ctypes.c_uint8),
    ]

# WINDIVERT_DATA_SOCKET
class WINDIVERT_DATA_SOCKET(ctypes.Structure):
    _fields_ = [
        ("Endpoint", ctypes.c_uint64),
        ("ParentEndpoint", ctypes.c_uint64),
        ("ProcessId", ctypes.c_uint32),
        ("LocalAddr", ctypes.c_uint32 * 4),
        ("RemoteAddr", ctypes.c_uint32 * 4),
        ("LocalPort", ctypes.c_uint16),
        ("RemotePort", ctypes.c_uint16),
        ("Protocol", ctypes.c_uint8),
    ]

# WINDIVERT_LAYER
class WINDIVERT_LAYER(ctypes.c_uint32):
    pass

# WINDIVERT_DATA_REFLECT
class WINDIVERT_DATA_REFLECT(ctypes.Structure):
    _fields_ = [
        ("Timestamp", ctypes.c_int64),
        ("ProcessId", ctypes.c_uint32),
        ("Layer", WINDIVERT_LAYER),
        ("Flags", ctypes.c_uint64),
        ("Priority", ctypes.c_int16),
    ]

# Union for WINDIVERT_ADDRESS
class WINDIVERT_DATA_UNION(ctypes.Union):
    _fields_ = [
        ("Network", WINDIVERT_DATA_NETWORK),
        ("Flow", WINDIVERT_DATA_FLOW),
        ("Socket", WINDIVERT_DATA_SOCKET),
        ("Reflect", WINDIVERT_DATA_REFLECT),
    ]

# WINDIVERT_ADDRESS
class WinDivertAddress(ctypes.Structure):
    def __repr__(self) -> str:
        values = ", ".join(f"{name}={value}"for name, value in self._asdict().items())
        return f"<{self.__class__.__name__}: {values}>"

    def _asdict(self) -> dict:
        return {field[0]: getattr(self, field[0]) for field in self._fields_}


    _fields_ = [
        ("Timestamp", ctypes.c_int64),
        ("Layer", ctypes.c_uint64, 8),
        ("Event", ctypes.c_uint64, 8),
        ("Sniffed", ctypes.c_uint64, 1),
        ("Outbound", ctypes.c_uint64, 1),
        ("Loopback", ctypes.c_uint64, 1),
        ("Impostor", ctypes.c_uint64, 1),
        ("IPv6", ctypes.c_uint64, 1),
        ("IPChecksum", ctypes.c_uint64, 1),
        ("TCPChecksum", ctypes.c_uint64, 1),
        ("UDPChecksum", ctypes.c_uint64, 1),
        ("Data", WINDIVERT_DATA_UNION),
    ]


class Direction(IntEnum):
    """
    See https://reqrypt.org/windivert-doc.html#divert_address
    """
    OUTBOUND = 0
    INBOUND = 1


handle = WinDivertOpen(b"true", 0, 0, 0)
if not handle:
    raise OSError("WinDivertOpen failed")


try:
    while True:
        packet_b = ctypes.create_string_buffer(0xFFFF)
        recv_len = ctypes.c_uint()
        send_len = ctypes.c_uint()
        addr = WinDivertAddress()
        # addr = windivert_dll.WinDivertAddress()

        recv_res = WinDivertRecv(handle, packet_b, len(packet_b), ctypes.byref(recv_len), ctypes.byref(addr))
        if recv_res:
            # raw_data = packet.raw[:recv_len.value]
            # info = PacketInfo(raw_data, addr)
            # print(info.as_dict())

            p = Packet(
                packet_b.raw[:recv_len.value],
                (addr.Data.Network.IfIdx, addr.Data.Network.SubIfIdx),
                Direction(not addr.Outbound)
            )
            protocol = "icmp" if p.icmp else "tcp" if p.tcp else "udp"
            traffic = "inbound" if p.is_inbound else "outbound"
            print(f"Allowed {traffic} | {p.src_addr}:{p.src_port} -> {p.dst_addr}:{p.dst_port} -- {protocol}")

            if not WinDivertSend(handle, packet_b, recv_len.value, ctypes.byref(send_len), ctypes.byref(addr)):
                err = ctypes.GetLastError()
                print("Send failed, error:", err)
                print(p)
        else:
            print("recv res: ", recv_res)

except KeyboardInterrupt:
    pass
finally:
    WinDivertClose(handle)
