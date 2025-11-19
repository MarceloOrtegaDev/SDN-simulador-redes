import matplotlib.pyplot as plt
import numpy as np
from scipy.fft import rfft, rfftfreq
from typing import TYPE_CHECKING
from matplotlib.figure import Figure

if TYPE_CHECKING:
    from sdn_controller import SDNTrafficManager

class NetworkMetricsVisualizer:
    def __init__(self, traffic_manager: 'SDNTrafficManager') -> None:
        self.traffic_manager = traffic_manager
    
    def generate_temporal_chart(self) -> Figure:
        """Visualizar distribución temporal del tráfico legítimo vs malicioso"""
        if not self.traffic_manager.packet_log:
            print("No hay datos disponibles para visualización")
            return
        
        # Clasificar paquetes
        legitimate_packets = []
        malicious_packets = []
        
        for pkt in self.traffic_manager.packet_log:
            relative_time = pkt.time_created - self.traffic_manager.packet_log[0].time_created
            if pkt.category.value == "attack":
                malicious_packets.append(relative_time)
            else:
                legitimate_packets.append(relative_time)
        
        # Crear gráfico de densidad con estilo diferente
        fig, ax = plt.subplots(figsize=(14, 7))
        
        all_times = legitimate_packets + malicious_packets
        time_range = max(all_times) if all_times else 1
        
        # Crear bins para conteo
        bins = np.linspace(0, time_range, 60)
        legit_hist, _ = np.histogram(legitimate_packets, bins=bins)
        malicious_hist, _ = np.histogram(malicious_packets, bins=bins)
        
        # Gráfico de área con relleno
        bin_centers = (bins[:-1] + bins[1:]) / 2
        ax.fill_between(bin_centers, 0, legit_hist, alpha=0.6, color='#2ecc71', label='Tráfico Legítimo', linewidth=2)
        ax.fill_between(bin_centers, 0, malicious_hist, alpha=0.8, color='#e74c3c', label='Tráfico Malicioso', linewidth=2)
        
        ax.set_xlabel('Tiempo Transcurrido (s)', fontsize=12, fontweight='bold')
        ax.set_ylabel('Cantidad de Paquetes', fontsize=12, fontweight='bold')
        ax.set_title('Distribución Temporal del Tráfico de Red', fontsize=14, fontweight='bold', pad=20)
        ax.legend(loc='upper right', framealpha=0.9, fontsize=11)
        ax.grid(True, alpha=0.25, linestyle='--', linewidth=0.8)
        ax.set_facecolor('#f8f9fa')
        fig.tight_layout()
        
        return plt
    
    def visualize_node_statistics(self) -> Figure:
        """Generar gráfico de barras con estadísticas por nodo"""
        # Calcular paquetes por nodo
        node_statistics = {}
        for node_id, node in self.traffic_manager.network_nodes.items():
            packet_count = sum(1 for p in self.traffic_manager.packet_log if p.source_ip == node.ip_address)
            node_statistics[node_id] = packet_count
        
        # Clasificar nodos
        blacklisted = []
        blacklisted_stats = []
        clean = []
        clean_stats = []
        
        for node_id, count in node_statistics.items():
            if node_id in self.traffic_manager.blacklisted_nodes:
                blacklisted.append(node_id)
                blacklisted_stats.append(count)
            else:
                clean.append(node_id)
                clean_stats.append(count)
        
        # Crear gráfico de barras horizontales con estilos personalizados
        fig, ax = plt.subplots(figsize=(12, 8))
        
        all_nodes = clean + blacklisted
        all_statistics = clean_stats + blacklisted_stats
        positions = np.arange(len(all_nodes))
        
        # Definir colores con gradiente
        colors_list = ['#3498db'] * len(clean) + ['#c0392b'] * len(blacklisted)
        edge_colors = ['#2980b9'] * len(clean) + ['#922b21'] * len(blacklisted)
        
        # Barras horizontales con bordes
        bars = ax.barh(positions, all_statistics, color=colors_list, edgecolor=edge_colors, 
                       linewidth=2.5, alpha=0.85, height=0.7)
        
        ax.set_yticks(positions)
        ax.set_yticklabels(all_nodes, fontsize=11, fontweight='bold')
        ax.set_xlabel('Cantidad de Paquetes Transmitidos', fontsize=12, fontweight='bold')
        ax.set_ylabel('Identificador de Nodo', fontsize=12, fontweight='bold')
        ax.set_title('Análisis de Actividad por Nodo de Red', fontsize=14, fontweight='bold', pad=20)
        ax.grid(True, alpha=0.25, axis='x', linestyle=':', linewidth=1)
        
        # Línea vertical para umbral
        ax.axvline(x=self.traffic_manager.anomaly_threshold, color='#f39c12', 
                  linestyle='-.', linewidth=2.5, label=f'Umbral: {self.traffic_manager.anomaly_threshold} pps')
        
        # Añadir valores en las barras
        for i, (bar, val) in enumerate(zip(bars, all_statistics)):
            ax.text(val + max(all_statistics) * 0.02, i, f'{val}', 
                   va='center', fontsize=9, fontweight='bold')
        
        ax.legend(loc='lower right', framealpha=0.95, fontsize=10)
        ax.set_facecolor('#ecf0f1')
        fig.tight_layout()
        
        return plt
    
    def perform_frequency_analysis(self) -> Figure:
        """Simular análisis de Fourier para tráfico normal y de ataque"""
        # Crear señales sintéticas
        duration = 10  # segundos
        sampling_rate = 1000  # Hz
        t = np.linspace(0, duration, duration * sampling_rate)
        
        # Señal de tráfico normal: mezcla de frecuencias bajas (patrones regulares)
        normal_signal = (
            np.sin(2 * np.pi * 1 * t) +      # 1 Hz - navegación web
            0.5 * np.sin(2 * np.pi * 3 * t) + # 3 Hz - streaming
            0.3 * np.sin(2 * np.pi * 5 * t) + # 5 Hz - otras aplicaciones
            0.2 * np.random.randn(len(t))     # Ruido aleatorio
        )
        
        # Señal de ataque: alta frecuencia (flooding rápido)
        attack_signal = (
            5 * np.sin(2 * np.pi * 50 * t) +    # 50 Hz - ráfagas rápidas
            3 * np.sin(2 * np.pi * 100 * t) +   # 100 Hz - paquetes muy rápidos
            2 * np.sin(2 * np.pi * 150 * t) +   # 150 Hz - flooding intenso
            0.5 * np.random.randn(len(t))       # Ruido
        )
        
        # Aplicar FFT usando scipy (más eficiente y con funciones avanzadas)
        # rfft es más eficiente para señales reales (descarta parte simétrica)
        normal_fft = rfft(normal_signal)
        attack_fft = rfft(attack_signal)
        
        # Frecuencias correspondientes usando scipy
        freqs = rfftfreq(len(t), 1/sampling_rate)
        
        # Magnitudes (ya solo tenemos frecuencias positivas con rfft)
        normal_magnitude = np.abs(normal_fft)
        attack_magnitude = np.abs(attack_fft)
        
        # Aplicar filtro de ventana Hamming para reducir ruido espectral
        window = np.hamming(len(normal_signal))
        normal_windowed = normal_signal * window
        attack_windowed = attack_signal * window
        
        # FFT con ventana aplicada
        normal_fft_windowed = rfft(normal_windowed)
        attack_fft_windowed = rfft(attack_windowed)
        
        # Crear layout de subplots personalizado
        fig = plt.figure(figsize=(16, 11))
        gs = fig.add_gridspec(3, 2, hspace=0.35, wspace=0.3)
        ax1 = fig.add_subplot(gs[0, :])
        ax2 = fig.add_subplot(gs[1, 0])
        ax3 = fig.add_subplot(gs[1, 1])
        ax4 = fig.add_subplot(gs[2, :])
        
        # Gráfico 1: Comparación de señales en el tiempo (superior completo)
        ax1.plot(t[:2000], normal_signal[:2000], color='#16a085', linewidth=1.2, alpha=0.7, label='Tráfico Legítimo')
        ax1.plot(t[:2000], attack_signal[:2000], color='#d35400', linewidth=1.2, alpha=0.7, label='Tráfico Malicioso')
        ax1.set_title('Comparación de Señales - Dominio Temporal', fontsize=13, fontweight='bold', pad=15)
        ax1.set_xlabel('Tiempo (segundos)', fontsize=11, fontweight='bold')
        ax1.set_ylabel('Amplitud de Señal', fontsize=11, fontweight='bold')
        ax1.legend(loc='upper right', framealpha=0.9, fontsize=10)
        ax1.grid(True, alpha=0.25, linestyle='--')
        ax1.set_facecolor('#fdfefe')
        
        # Gráfico 2: Espectro de frecuencia - Tráfico normal con relleno
        ax2.fill_between(freqs[:200], 0, np.abs(normal_fft_windowed[:200]), 
                        color='#1abc9c', alpha=0.6, label='Con Hamming')
        ax2.plot(freqs[:200], normal_magnitude[:200], color='#117a65', 
                linewidth=1.5, linestyle=':', alpha=0.8, label='Sin ventana')
        ax2.set_title('Espectro - Tráfico Legítimo', fontsize=12, fontweight='bold')
        ax2.set_xlabel('Frecuencia (Hz)', fontsize=10, fontweight='bold')
        ax2.set_ylabel('Magnitud', fontsize=10, fontweight='bold')
        ax2.legend(loc='upper right', fontsize=9)
        ax2.grid(True, alpha=0.2, linestyle=':')
        ax2.set_facecolor('#eafaf1')
        
        # Gráfico 3: Espectro de frecuencia - Tráfico malicioso con relleno
        ax3.fill_between(freqs[:200], 0, np.abs(attack_fft_windowed[:200]), 
                        color='#e67e22', alpha=0.7, label='Con Hamming')
        ax3.plot(freqs[:200], attack_magnitude[:200], color='#a04000', 
                linewidth=1.5, linestyle=':', alpha=0.8, label='Sin ventana')
        ax3.set_title('Espectro - Tráfico Malicioso', fontsize=12, fontweight='bold')
        ax3.set_xlabel('Frecuencia (Hz)', fontsize=10, fontweight='bold')
        ax3.set_ylabel('Magnitud', fontsize=10, fontweight='bold')
        ax3.legend(loc='upper right', fontsize=9)
        ax3.grid(True, alpha=0.2, linestyle=':')
        ax3.set_facecolor('#fef5e7')
        
        # Gráfico 4: Comparación directa de espectros (inferior completo)
        ax4.semilogy(freqs[:250], np.abs(normal_fft_windowed[:250]), 
                    color='#1abc9c', linewidth=2, label='Legítimo', alpha=0.85)
        ax4.semilogy(freqs[:250], np.abs(attack_fft_windowed[:250]), 
                    color='#e67e22', linewidth=2, label='Malicioso', alpha=0.85)
        ax4.set_title('Comparación de Espectros de Frecuencia (Escala Logarítmica)', 
                     fontsize=13, fontweight='bold', pad=15)
        ax4.set_xlabel('Frecuencia (Hz)', fontsize=11, fontweight='bold')
        ax4.set_ylabel('Magnitud (log)', fontsize=11, fontweight='bold')
        ax4.legend(loc='upper right', framealpha=0.9, fontsize=10)
        ax4.grid(True, alpha=0.25, which='both', linestyle='--')
        ax4.set_facecolor('#f8f9f9')
        
        # Añadir nota explicativa mejorada
        fig.text(0.5, 0.01, 
                'Análisis FFT (scipy): El tráfico legítimo muestra frecuencias bajas (1-5 Hz) con patrones regulares,\n'
                'mientras que el tráfico malicioso presenta alta frecuencia (50-150 Hz) característico de ataques DDoS.\n'
                'La ventana Hamming optimiza la resolución espectral minimizando distorsiones.',
                ha='center', fontsize=9, style='italic', fontweight='bold',
                bbox=dict(boxstyle='round,pad=0.8', facecolor='#f4d03f', edgecolor='#d4ac0d', 
                         alpha=0.4, linewidth=2))
        
        return plt
    
    def display_complete_report(self) -> None:
        """Generar y mostrar reporte completo de métricas"""
        import os
        from pathlib import Path
        
        print("\n📊 Generando visualizaciones de métricas...\n")
        
        # Crear carpeta reportes si no existe (relativa al directorio raíz del proyecto)
        reportes_dir = Path(__file__).parent.parent / 'graficos-informativos'
        reportes_dir.mkdir(exist_ok=True)
        
        # Crear todas las visualizaciones
        self.generate_temporal_chart()
        plt.savefig(reportes_dir / 'temporal_distribution.png', dpi=150, bbox_inches='tight')
        print("✅ Visualización 1: Distribución temporal guardada como 'temporal_distribution.png'")
        
        self.visualize_node_statistics()
        plt.savefig(reportes_dir / 'node_statistics.png', dpi=150, bbox_inches='tight')
        print("✅ Visualización 2: Estadísticas de nodos guardada como 'node_statistics.png'")
        
        self.perform_frequency_analysis()
        plt.savefig(reportes_dir / 'frequency_spectrum.png', dpi=150, bbox_inches='tight')
        print("✅ Visualización 3: Espectro de frecuencias guardado como 'frequency_spectrum.png'")
        
        # Mostrar visualizaciones
        plt.show()
        
        print("\n✨ Reporte de métricas completado\n")