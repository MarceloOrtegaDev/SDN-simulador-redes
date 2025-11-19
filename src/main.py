from sdn_controller import SDNTrafficManager
from network import NetworkNode, NetworkSwitch, PacketCategory, NetworkPacket
from analyze import NetworkMetricsVisualizer
import threading
import time
import random

class SDNNetworkSimulation:

    def __init__(self) -> None:
        self.traffic_manager: SDNTrafficManager = SDNTrafficManager()
        self.visualizer: NetworkMetricsVisualizer = NetworkMetricsVisualizer(self.traffic_manager)
        self.initialize_topology()

    def initialize_topology(self) -> None:
        """Inicializar topología de red con 6 nodos y 2 switches - N4 como servidor HTTP, N5 como impresora"""
        # Instanciar nodos de red
        network_nodes = [
            NetworkNode("N1", "192.168.1.1", node_type="standard"),
            NetworkNode("N2", "192.168.1.2", node_type="standard"),
            NetworkNode("N3", "192.168.1.3", node_type="standard"),
            NetworkNode("N4", "192.168.1.4", node_type="http_server"),
            NetworkNode("N5", "192.168.1.5", node_type="print_server"),
            NetworkNode("N6", "192.168.1.6", node_type="standard")
        ]
        
        # Instanciar switches
        network_switches = [
            NetworkSwitch("SW1"),
            NetworkSwitch("SW2")
        ]
        
        # Registrar nodos en el gestor de tráfico
        for node in network_nodes:
            self.traffic_manager.register_node(node)
        
        # Registrar switches en el gestor
        for switch in network_switches:
            self.traffic_manager.register_switch(switch)
        
        print("🌐 Topología de red inicializada:")
        print(f"   - 6 nodos: N1-N6")
        print(f"   - N4: Servidor HTTP (192.168.1.4)")
        print(f"   - N5: Servidor de Impresión (192.168.1.5)")
        print(f"   - 2 switches: SW1, SW2\n")

    def simulate_legitimate_traffic(self) -> None:
        """Simular tráfico legítimo entre nodos"""
        simulation_start = time.time()
        
        while time.time() - simulation_start < 10:  # Duración de 10 segundos
            # Seleccionar nodo origen (excepto servidores)
            standard_nodes = ["N1", "N2", "N3", "N6"]
            source_id = random.choice(standard_nodes)
            source_node = self.traffic_manager.network_nodes[source_id]
            
            # Definir escenarios de tráfico legítimo
            traffic_patterns = [
                # Solicitud HTTP al servidor N4
                ("192.168.1.4", PacketCategory.HTTP, "HTTP"),
                # Solicitud de impresión a N5
                ("192.168.1.5", PacketCategory.PRINTING, "TCP"),
                # Streaming de video
                (f"192.168.1.{random.randint(1, 6)}", PacketCategory.STREAMING, "UDP"),
                # Comunicación de voz
                (f"192.168.1.{random.randint(1, 6)}", PacketCategory.VOICE, "UDP"),
                # Mensajería instantánea
                (f"192.168.1.{random.randint(1, 6)}", PacketCategory.MESSAGING, "TCP")
            ]
            
            target_ip, category, proto = random.choice(traffic_patterns)
            pkt = source_node.create_and_send_packet(target_ip, category, proto)
            
            # Procesar paquete en el gestor
            routing_result = self.traffic_manager.process_routing(pkt)
            
            if routing_result["allowed"]:
                # Simular reenvío por switch
                switch = random.choice(list(self.traffic_manager.switches.values()))
                switch.forward_packet(pkt)
            
            # Intervalo entre paquetes (tráfico legítimo)
            time.sleep(random.uniform(0.1, 0.5))
            
    def simulate_malicious_traffic(self) -> None:
        """Simular tráfico malicioso (ataques DDoS)"""
        time.sleep(3)  # Delay inicial de 3 segundos
        
        attack_start = time.time()
        
        while time.time() - attack_start < 7:  # Ataques durante 7 segundos
            # Seleccionar nodo atacante aleatorio
            malicious_node_id = random.choice(["N1", "N2", "N3", "N6"])
            malicious_node = self.traffic_manager.network_nodes[malicious_node_id]
            
            # Seleccionar objetivo (servidores)
            target_address = random.choice(["192.168.1.4", "192.168.1.5"])
            
            print(f"\n💥 Ataque DDoS iniciado desde {malicious_node_id} hacia {target_address}")
            
            # Generar ráfaga de paquetes maliciosos
            burst_duration = random.uniform(2, 3)  # Duración de ráfaga: 2-3 segundos
            burst_start = time.time()
            
            while time.time() - burst_start < burst_duration and time.time() - attack_start < 7:
                malicious_pkt = malicious_node.create_and_send_packet(
                    target_address,
                    PacketCategory.MALICIOUS,
                    random.choice(["TCP", "UDP", "ICMP"])
                )
                self.traffic_manager.process_routing(malicious_pkt)
                
                # Flooding rápido
                time.sleep(0.005)  # 5ms = ~200 paquetes/seg
            
            # Pausa entre ráfagas
            if time.time() - attack_start < 7:
                time.sleep(random.uniform(1, 2))
    
    def execute_simulation(self, time_limit: int = 10) -> None:
        """Ejecutar simulación completa con hilos concurrentes"""
        print("="*60)
        print("🚀 SIMULACIÓN SDN INICIADA")
        print("="*60)
        
        # Crear hilos concurrentes para tráfico legítimo y malicioso
        legitimate_thread = threading.Thread(target=self.simulate_legitimate_traffic)
        malicious_thread = threading.Thread(target=self.simulate_malicious_traffic)
        
        # Ejecutar hilos
        legitimate_thread.start()
        malicious_thread.start()
        
        print(f"\n⏱️  Ejecutando simulación durante {time_limit} segundos...\n")
        
        # Esperar finalización de hilos
        legitimate_thread.join()
        malicious_thread.join()
        
        print("\n" + "="*60)
        print("✅ SIMULACIÓN FINALIZADA")
        print("="*60)
        
        # Calcular y mostrar métricas
        processed_packets = len(self.traffic_manager.packet_log)
        blacklisted_count = len(self.traffic_manager.blacklisted_nodes)
        
        print(f"\n📊 MÉTRICAS DE SIMULACIÓN:")
        print(f"   - Paquetes procesados totales: {processed_packets}")
        print(f"   - Nodos en lista negra: {blacklisted_count}")
        if self.traffic_manager.blacklisted_nodes:
            print(f"   - Nodos bloqueados: {', '.join(self.traffic_manager.blacklisted_nodes)}")
        
        # Clasificación de tráfico por categoría
        category_distribution = {}
        for pkt in self.traffic_manager.packet_log:
            cat = pkt.category.value
            category_distribution[cat] = category_distribution.get(cat, 0) + 1
        
        print(f"\n   Distribución por categoría:")
        for cat, qty in sorted(category_distribution.items()):
            percent = (qty / processed_packets) * 100
            print(f"      - {cat.upper()}: {qty} paquetes ({percent:.1f}%)")
        
        # Generar visualizaciones
        print("\n📈 Generando visualizaciones...")
        self.visualizer.display_complete_report()

if __name__ == "__main__":
    simulation = SDNNetworkSimulation()
    simulation.execute_simulation(time_limit=10)