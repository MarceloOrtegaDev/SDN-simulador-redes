from dataclasses import dataclass
from enum import Enum
import random
import time
from typing import List, Optional

class PacketCategory(Enum):
    """Categorías de paquetes de red"""
    HTTP = "web"
    STREAMING = "video"
    VOICE = "audio"
    MESSAGING = "text"
    MALICIOUS = "attack"
    PRINTING = "print"

@dataclass
class NetworkPacket:
    """Estructura de datos para paquetes de red"""
    source_ip: str
    destination_ip: str
    category: PacketCategory
    payload_size: int 
    time_created: float
    transport_protocol: str

class NetworkNode:
    def __init__(self, node_identifier: str, ip_address: str, node_type: str = "normal") -> None:
        """Configurar nodo de red con identificador e IP"""
        self.identifier: str = node_identifier
        self.ip_address: str = ip_address
        self.node_type: str = node_type
        self.packet_counter: int = 0
        self.counter_reset_time: float = time.time()

    def create_and_send_packet(self, target_ip: str, packet_category: PacketCategory, protocol: str) -> NetworkPacket:
        """Generar un nuevo paquete con parámetros específicos"""
        # Definir rangos de tamaño por categoría
        category_sizes = {
            PacketCategory.HTTP: (500, 1500),
            PacketCategory.STREAMING: (1000, 1500),
            PacketCategory.VOICE: (300, 800),
            PacketCategory.MESSAGING: (100, 500),
            PacketCategory.MALICIOUS: (64, 128),  # Paquetes pequeños
            PacketCategory.PRINTING: (800, 1500)
        }
        
        size_min, size_max = category_sizes.get(packet_category, (100, 1500))
        payload = random.randint(size_min, size_max)
        
        new_packet = NetworkPacket(
            source_ip=self.ip_address,
            destination_ip=target_ip,
            category=packet_category,
            payload_size=payload,
            time_created=time.time(),
            transport_protocol=protocol
        )
        return new_packet

class NetworkSwitch:
    def __init__(self, switch_id: str) -> None:
        """Inicializar switch con identificador y buffer"""
        self.identifier: str = switch_id
        self.links: List[str] = []
        self.is_overloaded: bool = False
        self.buffer: List[NetworkPacket] = []
        self.buffer_capacity: int = 100

    def forward_packet(self, packet: NetworkPacket) -> bool:
        """Procesar y reenviar paquete"""
        if self.is_overloaded or len(self.buffer) >= self.buffer_capacity:
            return False  # Descartar por sobrecarga
        
        self.buffer.append(packet)
        # Delay de procesamiento
        time.sleep(0.001)  # 1ms
        self.buffer.pop(0)
        
        return True