from pydivert import WinDivert
from pydivert.consts import *
import logging

logging.basicConfig(filename="log.log", level=logging.DEBUG)

# with WinDivert("tcp and ip.DstAddr != 87.248.129.137 or ip.SrcAddr != 87.248.129.137", Layer.NETWORK, 0, Flag.DEFAULT) as w:
with WinDivert("loopback and ip.SrcAddr == 127.0.0.1 and ip.DstAddr == 127.0.0.1 and tcp.DstPort == 52074", Layer.NETWORK, 0, Flag.DEFAULT) as w:
    w.set_param(Param.QUEUE_LEN, Constants.PARAM_QUEUE_LENGTH_MAX)
    w.set_param(Param.QUEUE_SIZE, Constants.PARAM_QUEUE_SIZE_MAX)
    w.set_param(Param.QUEUE_TIME, Constants.PARAM_QUEUE_TIME_MAX)

    print("enter")
    
    for packet in w:
        protocol = "icmp" if packet.icmp else "tcp" if packet.tcp else "udp"
        traffic = "inbound" if packet.is_inbound else "outbound"
        try:
            print(w.send(packet))
            # print(packet)
        except Exception as e:
            logging.exception(e)
            # logging.debug(f"-- Error: ------- {traffic} | {packet.src_addr}:{packet.src_port} -> {packet.dst_addr}:{packet.dst_port} -- {protocol}")
            logging.debug(packet)
            
        logging.debug(f"Allowed {traffic} | {packet.src_addr}:{packet.src_port} -> {packet.dst_addr}:{packet.dst_port} -- {protocol}")
