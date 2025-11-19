import time
from typing import Dict, Set, List, TYPE_CHECKING
from collections import defaultdict

if TYPE_CHECKING:
    from network import NetworkNode, NetworkSwitch, NetworkPacket

class SDNTrafficManager:
    def __init__(self) -> None:
        self.network_nodes: Dict[str, 'NetworkNode'] = {}
        self.switches: Dict[str, 'NetworkSwitch'] = {}
        self.blacklisted_nodes: Set[str] = set()
        self.packet_log: List['NetworkPacket'] = []
        self.anomaly_threshold: int = 80  # Límite paquetes/seg
        self.node_traffic_stats: Dict[str, List[float]] = defaultdict(list)

    def register_node(self, node: 'NetworkNode') -> None:
        """Registrar nodo en la topología"""
        self.network_nodes[node.identifier] = node

    def register_switch(self, switch: 'NetworkSwitch') -> None:
        """Registrar switch en la red"""
        self.switches[switch.identifier] = switch

    def analyze_anomalies(self) -> None:
        """Detectar comportamiento anómalo en el tráfico"""
        timestamp = time.time()
        for node_id, node in self.network_nodes.items():
            # Evaluar ventana de tiempo de 1 segundo
            time_elapsed = timestamp - node.counter_reset_time
            if time_elapsed >= 1.0:
                # Calcular ratio de paquetes
                packet_rate = node.packet_counter / time_elapsed
                
                # Registrar estadística
                self.node_traffic_stats[node_id].append(packet_rate)
                
                if packet_rate > self.anomaly_threshold:
                    print(f"⚠️  ANOMALÍA DETECTADA en {node.identifier} ({node.ip_address}): {packet_rate:.2f} pps")
                    self.blacklisted_nodes.add(node_id)
                
                # Reiniciar contadores
                node.packet_counter = 0
                node.counter_reset_time = timestamp

    def process_routing(self, packet: 'NetworkPacket') -> Dict[str, any]:
        """Determinar ruta y aplicar políticas de seguridad"""
        # Registrar en log
        self.packet_log.append(packet)
        
        # Identificar nodo origen
        origin_node_id = None
        for node_id, node in self.network_nodes.items():
            if node.ip_address == packet.source_ip:
                origin_node_id = node_id
                node.packet_counter += 1
                break
        
        # Validar si el nodo está en lista negra
        if origin_node_id in self.blacklisted_nodes:
            # print(f"🚫 Paquete rechazado de {packet.source_ip} (nodo bloqueado)")
            return {"allowed": False, "reason": "blacklisted_node"}
        
        # Ejecutar análisis de anomalías
        self.analyze_anomalies()
        
        # Aprobar enrutamiento
        return {"allowed": True, "route": "default_path"}