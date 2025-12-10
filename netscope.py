#!/usr/bin/env python3
"""
NetScope - 网络监控与分析工具
仅供合法的网络管理和学习使用
Author: NetScope v1.0
"""

import os
import sys
import json
import time
import socket
import struct
import threading
import logging
import ipaddress
from datetime import datetime
from typing import Dict, List, Optional, Any, Tuple
from dataclasses import dataclass, asdict
from enum import Enum
import queue
import select
from collections import defaultdict, Counter
import platform
import subprocess
import re

# 第三方库
try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP, ARP, Ether, DNS, DNSQR, conf
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
    print("警告: 未找到scapy库，部分功能将受限")

# 配置日志
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('logs/netscope.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

class TrafficType(Enum):
    """流量类型枚举"""
    HTTP = "HTTP"
    HTTPS = "HTTPS"
    DNS = "DNS"
    SSH = "SSH"
    FTP = "FTP"
    TELNET = "TELNET"
    SMTP = "SMTP"
    POP3 = "POP3"
    IMAP = "IMAP"
    ICMP = "ICMP"
    ARP = "ARP"
    DHCP = "DHCP"
    UNKNOWN = "Unknown"

@dataclass
class NetworkDevice:
    """网络设备信息"""
    ip_address: str
    mac_address: str = "Unknown"
    hostname: str = "Unknown"
    vendor: str = "Unknown"
    first_seen: str = ""
    last_seen: str = ""
    packet_count: int = 0
    traffic_up: int = 0  # 上传字节
    traffic_down: int = 0  # 下载字节
    ports: List[int] = None
    protocols: List[str] = None
    
    def __post_init__(self):
        if self.ports is None:
            self.ports = []
        if self.protocols is None:
            self.protocols = []
        if not self.first_seen:
            self.first_seen = datetime.now().isoformat()
        self.last_seen = datetime.now().isoformat()

@dataclass
class NetworkPacket:
    """网络数据包信息"""
    timestamp: str
    source_ip: str
    destination_ip: str
    source_port: Optional[int]
    destination_port: Optional[int]
    protocol: str
    packet_size: int
    flags: List[str] = None
    ttl: int = 0
    info: str = ""
    raw_data: bytes = b""
    
    def __post_init__(self):
        if self.flags is None:
            self.flags = []

@dataclass
class NetworkConnection:
    """网络连接信息"""
    source_ip: str
    source_port: int
    dest_ip: str
    dest_port: int
    protocol: str
    start_time: str
    last_seen: str
    state: str = "ESTABLISHED"
    packets_sent: int = 0
    packets_received: int = 0
    bytes_sent: int = 0
    bytes_received: int = 0

class NetworkMonitor:
    """网络监控器主类"""
    
    def __init__(self, config_file: str = "config/settings.json"):
        self.config = self._load_config(config_file)
        self.is_monitoring = False
        self.is_sniffing = False
        
        # 数据存储
        self.devices = {}  # IP -> NetworkDevice
        self.packets = []  # 最近的数据包
        self.connections = {}  # 连接标识 -> NetworkConnection
        self.packet_queue = queue.Queue(maxsize=10000)
        
        # 统计信息
        self.stats = {
            "total_packets": 0,
            "total_traffic": 0,  # 字节
            "protocol_distribution": defaultdict(int),
            "top_talkers": [],  # 通信最多的设备
            "alerts": []  # 安全警报
        }
        
        # 线程控制
        self.sniff_thread = None
        self.process_thread = None
        self.stop_event = threading.Event()
        
        # 初始化
        self._init_network_info()
        logger.info("NetScope 初始化完成")
    
    def _load_config(self, config_file: str) -> Dict:
        """加载配置文件"""
        default_config = {
            "capture": {
                "interface": "auto",  # 自动选择
                "filter": "",  # BPF过滤器
                "promiscuous": False,
                "timeout": 30,  # 抓包超时（秒）
                "max_packets": 10000
            },
            "monitoring": {
                "discover_devices": True,
                "track_connections": True,
                "analyze_protocols": True,
                "alert_threshold": 1000  # 每秒包数告警阈值
            },
            "display": {
                "refresh_interval": 1.0,  # 显示刷新间隔
                "max_display_packets": 100,
                "color_scheme": "default"
            },
            "security": {
                "enable_alerts": True,
                "scan_detection": True,
                "suspicious_ports": [23, 1433, 1434, 3306, 3389, 5900, 8080],
                "blocked_ips": []
            }
        }
        
        try:
            if os.path.exists(config_file):
                with open(config_file, 'r') as f:
                    user_config = json.load(f)
                    # 合并配置
                    for key in default_config:
                        if key in user_config:
                            default_config[key].update(user_config[key])
        except Exception as e:
            logger.error(f"加载配置文件失败: {e}")
        
        return default_config
    
    def _init_network_info(self):
        """初始化网络信息"""
        self.local_ip = self._get_local_ip()
        self.gateway_ip = self._get_gateway_ip()
        self.network_info = self._get_network_info()
        
        # 添加本地设备
        local_device = NetworkDevice(
            ip_address=self.local_ip,
            mac_address=self._get_mac_address(self.local_ip),
            hostname=socket.gethostname(),
            vendor=self._get_mac_vendor(self._get_mac_address(self.local_ip))
        )
        self.devices[self.local_ip] = local_device
        
        logger.info(f"本地IP: {self.local_ip}")
        logger.info(f"网关IP: {self.gateway_ip}")
        logger.info(f"网络信息: {self.network_info}")
    
    def _get_local_ip(self) -> str:
        """获取本地IP地址"""
        try:
            # 尝试通过连接外部服务器获取IP
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]
            s.close()
            return local_ip
        except:
            try:
                # 备选方法
                hostname = socket.gethostname()
                local_ip = socket.gethostbyname(hostname)
                return local_ip
            except:
                return "127.0.0.1"
    
    def _get_gateway_ip(self) -> str:
        """获取网关IP地址"""
        try:
            if platform.system() == "Windows":
                # Windows
                result = subprocess.run(
                    ["ipconfig"], 
                    capture_output=True, 
                    text=True, 
                    encoding='gbk'
                )
                lines = result.stdout.split('\n')
                for i, line in enumerate(lines):
                    if "默认网关" in line or "Default Gateway" in line:
                        # 取下一行的IP地址
                        for j in range(i+1, min(i+5, len(lines))):
                            ip_match = re.search(r'(\d+\.\d+\.\d+\.\d+)', lines[j])
                            if ip_match:
                                return ip_match.group(1)
            else:
                # Linux/Mac
                result = subprocess.run(
                    ["ip", "route"], 
                    capture_output=True, 
                    text=True
                )
                lines = result.stdout.split('\n')
                for line in lines:
                    if "default via" in line:
                        parts = line.split()
                        if len(parts) >= 3:
                            return parts[2]
        except Exception as e:
            logger.error(f"获取网关IP失败: {e}")
        
        return "Unknown"
    
    def _get_mac_address(self, ip: str) -> str:
        """获取指定IP的MAC地址"""
        try:
            if platform.system() == "Windows":
                result = subprocess.run(
                    ["arp", "-a"], 
                    capture_output=True, 
                    text=True, 
                    encoding='gbk'
                )
                lines = result.stdout.split('\n')
                for line in lines:
                    if ip in line:
                        parts = line.split()
                        for part in parts:
                            if re.match(r'([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})', part):
                                return part
            else:
                result = subprocess.run(
                    ["arp", "-n"], 
                    capture_output=True, 
                    text=True
                )
                lines = result.stdout.split('\n')
                for line in lines:
                    if ip in line:
                        parts = line.split()
                        if len(parts) >= 3:
                            return parts[2]
        except Exception as e:
            logger.error(f"获取MAC地址失败 {ip}: {e}")
        
        return "Unknown"
    
    def _get_mac_vendor(self, mac: str) -> str:
        """根据MAC地址获取厂商信息"""
        if mac == "Unknown":
            return "Unknown"
        
        # 简化的MAC厂商查找（实际应用中可以使用完整的OUI数据库）
        oui_prefix = mac[:8].upper().replace(':', '').replace('-', '')
        
        oui_db = {
            "000C29": "VMware",
            "001C14": "Cisco",
            "005056": "VMware",
            "080027": "PCS Systemtechnik",
            "080069": "Intel",
            "00A0C9": "Intel",
            "00E0FC": "Realtek",
            "F0DEF1": "TP-Link",
            "C46E1F": "TP-Link",
            "B0E754": "TP-Link",
            "D85D4C": "TP-Link",
            "001D0F": "Cisco",
            "001B2C": "Huawei",
            "F81A67": "TP-Link",
            "F4EC38": "TP-Link",
            "002590": "Xiaomi",
            "D850E6": "ASUSTek",
            "001A11": "Samsung",
            "0013E8": "Samsung",
            "FCF528": "Apple",
            "A4D578": "Apple",
            "A4B197": "Apple",
            "885395": "Apple",
            "D8BB2C": "Apple",
            "001E52": "Apple",
            "0016CB": "Apple",
            "000D93": "Apple",
            "000A27": "Apple",
            "000A95": "Apple",
            "0016CA": "Apple"
        }
        
        for prefix, vendor in oui_db.items():
            if oui_prefix.startswith(prefix):
                return vendor
        
        return "Unknown"
    
    def _get_network_info(self) -> Dict:
        """获取网络信息"""
        try:
            info = {
                "hostname": socket.gethostname(),
                "platform": platform.platform(),
                "interfaces": []
            }
            
            # 获取网络接口信息
            if platform.system() == "Windows":
                result = subprocess.run(
                    ["ipconfig", "/all"], 
                    capture_output=True, 
                    text=True, 
                    encoding='gbk'
                )
                info["raw_output"] = result.stdout
            else:
                result = subprocess.run(
                    ["ifconfig", "-a"], 
                    capture_output=True, 
                    text=True
                )
                info["raw_output"] = result.stdout
            
            return info
        except Exception as e:
            logger.error(f"获取网络信息失败: {e}")
            return {"error": str(e)}
    
    def start_monitoring(self):
        """开始网络监控"""
        if self.is_monitoring:
            logger.warning("监控已在运行中")
            return
        
        self.is_monitoring = True
        self.stop_event.clear()
        
        # 启动处理线程
        self.process_thread = threading.Thread(target=self._process_packets, daemon=True)
        self.process_thread.start()
        
        # 启动抓包线程
        if SCAPY_AVAILABLE:
            self.sniff_thread = threading.Thread(target=self._start_sniffing, daemon=True)
            self.sniff_thread.start()
            logger.info("开始网络监控（使用scapy）")
        else:
            # 使用原始socket作为备选方案
            self.sniff_thread = threading.Thread(target=self._start_raw_socket, daemon=True)
            self.sniff_thread.start()
            logger.info("开始网络监控（使用原始socket）")
    
    def stop_monitoring(self):
        """停止网络监控"""
        self.is_monitoring = False
        self.is_sniffing = False
        self.stop_event.set()
        
        if self.sniff_thread and self.sniff_thread.is_alive():
            self.sniff_thread.join(timeout=5)
        
        if self.process_thread and self.process_thread.is_alive():
            self.process_thread.join(timeout=5)
        
        logger.info("网络监控已停止")
    
    def _start_sniffing(self):
        """使用scapy进行抓包"""
        if not SCAPY_AVAILABLE:
            logger.error("scapy不可用")
            return
        
        self.is_sniffing = True
        
        try:
            # 设置抓包过滤器
            bpf_filter = self.config["capture"]["filter"]
            interface = self.config["capture"]["interface"]
            if interface == "auto":
                interface = None  # scapy自动选择
            
            # 开始抓包
            sniff(
                prn=self._process_packet_scapy,
                filter=bpf_filter,
                iface=interface,
                store=False,
                stop_filter=lambda x: not self.is_sniffing,
                promisc=self.config["capture"]["promiscuous"],
                timeout=self.config["capture"]["timeout"]
            )
        except Exception as e:
            logger.error(f"抓包错误: {e}")
            self.is_sniffing = False
    
    def _start_raw_socket(self):
        """使用原始socket进行抓包（简单实现）"""
        self.is_sniffing = True
        
        try:
            # 创建原始socket
            raw_socket = socket.socket(
                socket.AF_INET, 
                socket.SOCK_RAW, 
                socket.IPPROTO_IP
            )
            
            # 绑定到所有接口
            raw_socket.bind((self.local_ip, 0))
            
            # 设置混杂模式
            raw_socket.ioctl(socket.SIO_RCVALL, 1)
            
            logger.info(f"原始socket监听在 {self.local_ip}")
            
            while self.is_sniffing and not self.stop_event.is_set():
                try:
                    # 设置超时
                    raw_socket.settimeout(1.0)
                    
                    # 接收数据包
                    packet_data, addr = raw_socket.recvfrom(65535)
                    
                    # 处理数据包
                    self._process_raw_packet(packet_data, addr)
                    
                except socket.timeout:
                    continue
                except Exception as e:
                    logger.error(f"接收数据包错误: {e}")
                    time.sleep(0.1)
            
            # 清理
            raw_socket.ioctl(socket.SIO_RCVALL, 0)
            raw_socket.close()
            
        except Exception as e:
            logger.error(f"原始socket错误: {e}")
        finally:
            self.is_sniffing = False
    
    def _process_packet_scapy(self, packet):
        """处理scapy捕获的数据包"""
        try:
            packet_info = {}
            
            # 提取基本信息
            packet_info["timestamp"] = datetime.now().isoformat()
            packet_info["packet_size"] = len(packet)
            
            # 处理IP层
            if packet.haslayer(IP):
                ip_layer = packet[IP]
                packet_info["source_ip"] = ip_layer.src
                packet_info["destination_ip"] = ip_layer.dst
                packet_info["ttl"] = ip_layer.ttl
                packet_info["protocol"] = ip_layer.proto
                
                # 识别协议类型
                if packet.haslayer(TCP):
                    tcp_layer = packet[TCP]
                    packet_info["source_port"] = tcp_layer.sport
                    packet_info["destination_port"] = tcp_layer.dport
                    packet_info["protocol_name"] = self._get_protocol_name(tcp_layer.dport)
                    
                    # 提取TCP标志
                    flags = []
                    if tcp_layer.flags & 0x02: flags.append("SYN")
                    if tcp_layer.flags & 0x10: flags.append("ACK")
                    if tcp_layer.flags & 0x01: flags.append("FIN")
                    if tcp_layer.flags & 0x04: flags.append("RST")
                    if tcp_layer.flags & 0x08: flags.append("PSH")
                    if tcp_layer.flags & 0x20: flags.append("URG")
                    packet_info["flags"] = flags
                    
                elif packet.haslayer(UDP):
                    udp_layer = packet[UDP]
                    packet_info["source_port"] = udp_layer.sport
                    packet_info["destination_port"] = udp_layer.dport
                    packet_info["protocol_name"] = self._get_protocol_name(udp_layer.dport)
                    packet_info["flags"] = []
                    
                elif packet.haslayer(ICMP):
                    packet_info["source_port"] = None
                    packet_info["destination_port"] = None
                    packet_info["protocol_name"] = "ICMP"
                    packet_info["flags"] = []
                    
                # DNS处理
                if packet.haslayer(DNS):
                    dns_layer = packet[DNS]
                    packet_info["protocol_name"] = "DNS"
                    if dns_layer.qr == 0:  # 查询
                        packet_info["info"] = f"DNS Query: {dns_layer.qd.qname.decode() if dns_layer.qd else 'Unknown'}"
                    else:  # 响应
                        packet_info["info"] = f"DNS Response"
                
                # HTTP信息提取（简化版）
                if packet.haslayer(TCP) and packet[TCP].dport in [80, 8080] or packet[TCP].sport in [80, 8080]:
                    try:
                        raw_load = bytes(packet[TCP].payload)
                        if raw_load:
                            load_str = raw_load.decode('utf-8', errors='ignore')
                            if load_str.startswith(('GET', 'POST', 'PUT', 'DELETE', 'HEAD')):
                                first_line = load_str.split('\n')[0]
                                packet_info["info"] = f"HTTP: {first_line[:100]}"
                    except:
                        pass
                
                # 添加设备信息
                self._update_device_info(
                    packet_info["source_ip"],
                    packet_info["destination_ip"],
                    packet_info["packet_size"],
                    packet_info.get("protocol_name", "Unknown")
                )
                
                # 创建NetworkPacket对象
                net_packet = NetworkPacket(
                    timestamp=packet_info["timestamp"],
                    source_ip=packet_info["source_ip"],
                    destination_ip=packet_info["destination_ip"],
                    source_port=packet_info.get("source_port"),
                    destination_port=packet_info.get("destination_port"),
                    protocol=packet_info.get("protocol_name", "Unknown"),
                    packet_size=packet_info["packet_size"],
                    flags=packet_info.get("flags", []),
                    ttl=packet_info.get("ttl", 0),
                    info=packet_info.get("info", "")
                )
                
                # 添加到队列
                try:
                    self.packet_queue.put_nowait(net_packet)
                except queue.Full:
                    # 队列满时移除旧数据包
                    try:
                        self.packet_queue.get_nowait()
                        self.packet_queue.put_nowait(net_packet)
                    except:
                        pass
                        
        except Exception as e:
            logger.error(f"处理数据包错误: {e}")
    
    def _process_raw_packet(self, packet_data, addr):
        """处理原始socket数据包（简化版）"""
        try:
            # 解析IP头
            if len(packet_data) < 20:
                return
            
            # IP头格式
            ip_header = packet_data[:20]
            iph = struct.unpack('!BBHHHBBH4s4s', ip_header)
            
            version_ihl = iph[0]
            ihl = version_ihl & 0xF
            iph_length = ihl * 4
            
            protocol = iph[6]
            s_addr = socket.inet_ntoa(iph[8])
            d_addr = socket.inet_ntoa(iph[9])
            
            packet_info = {
                "timestamp": datetime.now().isoformat(),
                "source_ip": s_addr,
                "destination_ip": d_addr,
                "protocol": protocol,
                "packet_size": len(packet_data)
            }
            
            # TCP
            if protocol == 6 and len(packet_data) >= iph_length + 20:
                tcp_header = packet_data[iph_length:iph_length+20]
                tcph = struct.unpack('!HHLLBBHHH', tcp_header)
                source_port = tcph[0]
                dest_port = tcph[1]
                
                packet_info["source_port"] = source_port
                packet_info["destination_port"] = dest_port
                packet_info["protocol_name"] = self._get_protocol_name(dest_port)
                
            # UDP
            elif protocol == 17 and len(packet_data) >= iph_length + 8:
                udp_header = packet_data[iph_length:iph_length+8]
                udph = struct.unpack('!HHHH', udp_header)
                source_port = udph[0]
                dest_port = udph[1]
                
                packet_info["source_port"] = source_port
                packet_info["destination_port"] = dest_port
                packet_info["protocol_name"] = self._get_protocol_name(dest_port)
            
            # ICMP
            elif protocol == 1:
                packet_info["protocol_name"] = "ICMP"
            
            # 创建NetworkPacket对象
            net_packet = NetworkPacket(
                timestamp=packet_info["timestamp"],
                source_ip=packet_info["source_ip"],
                destination_ip=packet_info["destination_ip"],
                source_port=packet_info.get("source_port"),
                destination_port=packet_info.get("destination_port"),
                protocol=packet_info.get("protocol_name", "Unknown"),
                packet_size=packet_info["packet_size"],
                flags=[],
                ttl=0,
                info=""
            )
            
            # 添加到队列
            try:
                self.packet_queue.put_nowait(net_packet)
            except queue.Full:
                pass
                
        except Exception as e:
            logger.error(f"处理原始数据包错误: {e}")
    
    def _get_protocol_name(self, port: int) -> str:
        """根据端口号获取协议名称"""
        common_ports = {
            20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "TELNET",
            25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP",
            80: "HTTP", 110: "POP3", 123: "NTP", 143: "IMAP",
            443: "HTTPS", 465: "SMTPS", 587: "SMTP", 993: "IMAPS",
            995: "POP3S", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
            5900: "VNC", 8080: "HTTP-ALT", 8443: "HTTPS-ALT"
        }
        
        return common_ports.get(port, "Unknown")
    
    def _update_device_info(self, src_ip: str, dst_ip: str, size: int, protocol: str):
        """更新设备信息"""
        # 更新源设备
        if src_ip not in self.devices:
            self.devices[src_ip] = NetworkDevice(
                ip_address=src_ip,
                mac_address=self._get_mac_address(src_ip),
                vendor=self._get_mac_vendor(self._get_mac_address(src_ip))
            )
        
        src_device = self.devices[src_ip]
        src_device.traffic_up += size
        src_device.packet_count += 1
        if protocol not in src_device.protocols:
            src_device.protocols.append(protocol)
        src_device.last_seen = datetime.now().isoformat()
        
        # 更新目标设备
        if dst_ip not in self.devices:
            self.devices[dst_ip] = NetworkDevice(
                ip_address=dst_ip,
                mac_address=self._get_mac_address(dst_ip),
                vendor=self._get_mac_vendor(self._get_mac_address(dst_ip))
            )
        
        dst_device = self.devices[dst_ip]
        dst_device.traffic_down += size
        dst_device.packet_count += 1
        if protocol not in dst_device.protocols:
            dst_device.protocols.append(protocol)
        dst_device.last_seen = datetime.now().isoformat()
    
    def _process_packets(self):
        """处理数据包队列"""
        packet_buffer = []
        last_stats_update = time.time()
        
        while not self.stop_event.is_set():
            try:
                # 从队列获取数据包
                packet = self.packet_queue.get(timeout=0.5)
                packet_buffer.append(packet)
                
                # 更新统计
                self.stats["total_packets"] += 1
                self.stats["total_traffic"] += packet.packet_size
                self.stats["protocol_distribution"][packet.protocol] += 1
                
                # 安全检测
                if self.config["security"]["enable_alerts"]:
                    self._check_security(packet)
                
                # 定期清理旧数据包
                if len(packet_buffer) > 1000:
                    packet_buffer = packet_buffer[-500:]
                
                # 保存到历史记录
                if len(self.packets) > self.config["display"]["max_display_packets"]:
                    self.packets = self.packets[-self.config["display"]["max_display_packets"]:]
                self.packets.append(packet)
                
                # 更新连接跟踪
                if self.config["monitoring"]["track_connections"]:
                    self._update_connections(packet)
                
            except queue.Empty:
                continue
            except Exception as e:
                logger.error(f"处理数据包队列错误: {e}")
            
            # 定期更新统计
            if time.time() - last_stats_update > 1.0:
                self._update_statistics(packet_buffer)
                packet_buffer = []
                last_stats_update = time.time()
    
    def _check_security(self, packet: NetworkPacket):
        """安全检查"""
        alerts = []
        
        # 1. 检查可疑端口
        suspicious_ports = self.config["security"]["suspicious_ports"]
        if packet.destination_port in suspicious_ports:
            alerts.append(f"可疑端口访问: {packet.source_ip} -> {packet.destination_ip}:{packet.destination_port}")
        
        # 2. 检查被阻止的IP
        blocked_ips = self.config["security"]["blocked_ips"]
        if packet.source_ip in blocked_ips or packet.destination_ip in blocked_ips:
            alerts.append(f"与阻止的IP通信: {packet.source_ip} -> {packet.destination_ip}")
        
        # 3. 检查端口扫描（简单检测）
        if packet.protocol == "TCP" and "SYN" in packet.flags and "ACK" not in packet.flags:
            # 这里可以添加更复杂的端口扫描检测逻辑
            pass
        
        # 添加警报
        for alert in alerts:
            if alert not in self.stats["alerts"]:
                self.stats["alerts"].append(alert)
                logger.warning(f"安全警报: {alert}")
    
    def _update_connections(self, packet: NetworkPacket):
        """更新连接跟踪"""
        if not packet.source_port or not packet.destination_port:
            return
        
        # 创建连接标识
        conn_id = f"{packet.source_ip}:{packet.source_port}-{packet.destination_ip}:{packet.destination_port}-{packet.protocol}"
        reverse_conn_id = f"{packet.destination_ip}:{packet.destination_port}-{packet.source_ip}:{packet.source_port}-{packet.protocol}"
        
        # 检查是否是现有连接
        if conn_id in self.connections:
            conn = self.connections[conn_id]
            conn.packets_sent += 1
            conn.bytes_sent += packet.packet_size
            conn.last_seen = datetime.now().isoformat()
        elif reverse_conn_id in self.connections:
            conn = self.connections[reverse_conn_id]
            conn.packets_received += 1
            conn.bytes_received += packet.packet_size
            conn.last_seen = datetime.now().isoformat()
        else:
            # 新连接
            if packet.protocol == "TCP" and "SYN" in packet.flags and "ACK" not in packet.flags:
                state = "SYN_SENT"
            else:
                state = "ESTABLISHED"
            
            new_conn = NetworkConnection(
                source_ip=packet.source_ip,
                source_port=packet.source_port,
                dest_ip=packet.destination_ip,
                dest_port=packet.destination_port,
                protocol=packet.protocol,
                start_time=packet.timestamp,
                last_seen=packet.timestamp,
                state=state,
                packets_sent=1,
                bytes_sent=packet.packet_size
            )
            self.connections[conn_id] = new_conn
    
    def _update_statistics(self, recent_packets: List[NetworkPacket]):
        """更新统计信息"""
        if not recent_packets:
            return
        
        # 计算流量速率
        total_size = sum(p.packet_size for p in recent_packets)
        time_window = 1.0  # 假设是1秒内的数据
        
        # 更新top talkers
        device_traffic = {}
        for packet in recent_packets:
            device_traffic[packet.source_ip] = device_traffic.get(packet.source_ip, 0) + packet.packet_size
            device_traffic[packet.destination_ip] = device_traffic.get(packet.destination_ip, 0) + packet.packet_size
        
        # 排序前10
        self.stats["top_talkers"] = sorted(
            device_traffic.items(), 
            key=lambda x: x[1], 
            reverse=True
        )[:10]
    
    def get_network_summary(self) -> Dict:
        """获取网络摘要信息"""
        return {
            "local_info": {
                "ip": self.local_ip,
                "gateway": self.gateway_ip,
                "hostname": self.network_info.get("hostname", "Unknown")
            },
            "monitoring_status": {
                "is_monitoring": self.is_monitoring,
                "is_sniffing": self.is_sniffing,
                "total_packets": self.stats["total_packets"],
                "total_traffic_mb": self.stats["total_traffic"] / (1024 * 1024)
            },
            "device_count": len(self.devices),
            "active_connections": len(self.connections),
            "alerts_count": len(self.stats["alerts"])
        }
    
    def get_recent_packets(self, limit: int = 50) -> List[Dict]:
        """获取最近的数据包"""
        return [asdict(p) for p in self.packets[-limit:]]
    
    def get_devices(self) -> List[Dict]:
        """获取所有设备"""
        return [asdict(d) for d in self.devices.values()]
    
    def get_connections(self) -> List[Dict]:
        """获取所有连接"""
        return [asdict(c) for c in self.connections.values()]
    
    def get_statistics(self) -> Dict:
        """获取统计信息"""
        return {
            "total_packets": self.stats["total_packets"],
            "total_traffic_mb": self.stats["total_traffic"] / (1024 * 1024),
            "protocol_distribution": dict(self.stats["protocol_distribution"]),
            "top_talkers": self.stats["top_talkers"],
            "alerts": self.stats["alerts"][-10:],  # 最近10条警报
            "packet_rate": self.stats.get("packet_rate", 0),
            "traffic_rate": self.stats.get("traffic_rate", 0)
        }
    
    def save_capture(self, filename: str = None):
        """保存捕获数据"""
        if filename is None:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"captures/capture_{timestamp}.json"
        
        os.makedirs("captures", exist_ok=True)
        
        data = {
            "metadata": {
                "saved_at": datetime.now().isoformat(),
                "total_packets": self.stats["total_packets"],
                "monitoring_duration": "Unknown"  # 可以添加持续时间追踪
            },
            "devices": [asdict(d) for d in self.devices.values()],
            "packets": [asdict(p) for p in self.packets[-1000:]],  # 保存最后1000个包
            "statistics": self.get_statistics()
        }
        
        try:
            with open(filename, 'w') as f:
                json.dump(data, f, indent=2, default=str)
            logger.info(f"捕获数据已保存到: {filename}")
            return True
        except Exception as e:
            logger.error(f"保存捕获数据失败: {e}")
            return False
    
    def load_capture(self, filename: str):
        """加载捕获数据"""
        try:
            with open(filename, 'r') as f:
                data = json.load(f)
            
            # 这里可以添加数据加载逻辑
            logger.info(f"从 {filename} 加载了捕获数据")
            return data
        except Exception as e:
            logger.error(f"加载捕获数据失败: {e}")
            return None

class NetScopeCLI:
    """命令行界面"""
    
    def __init__(self):
        self.monitor = NetworkMonitor()
        self.running = True
        self.current_view = "dashboard"
        
    def run(self):
        """运行CLI界面"""
        print("""
╔═══════════════════════════════════════════╗
║        NetScope - 网络监控工具 v1.0       ║
║        仅供合法的网络管理使用              ║
╚═══════════════════════════════════════════╝
        """)
        
        # 检查权限
        if os.name != 'nt' and os.geteuid() != 0:
            print("警告: 建议使用管理员/root权限运行以获得完整功能")
            time.sleep(1)
        
        # 检查scapy
        if not SCAPY_AVAILABLE:
            print("警告: 未找到scapy库，部分功能将受限")
            print("安装: pip install scapy")
            time.sleep(1)
        
        # 主循环
        while self.running:
            try:
                self._display_menu()
                command = input("\n> ").strip().lower()
                
                if command == '1':
                    self._start_monitoring()
                elif command == '2':
                    self._stop_monitoring()
                elif command == '3':
                    self._show_dashboard()
                elif command == '4':
                    self._show_devices()
                elif command == '5':
                    self._show_packets()
                elif command == '6':
                    self._show_connections()
                elif command == '7':
                    self._show_statistics()
                elif command == '8':
                    self._save_capture()
                elif command == '9':
                    self._settings_menu()
                elif command == '0' or command == 'exit':
                    self._exit_program()
                elif command == 'clear':
                    os.system('cls' if os.name == 'nt' else 'clear')
                else:
                    print("无效命令，请重试")
                    
            except KeyboardInterrupt:
                self._exit_program()
            except Exception as e:
                print(f"错误: {e}")
    
    def _display_menu(self):
        """显示菜单"""
        status = "运行中" if self.monitor.is_monitoring else "已停止"
        print(f"\n{'='*50}")
        print(f"状态: {status} | 数据包: {self.monitor.stats['total_packets']}")
        print('='*50)
        print("1. 开始监控")
        print("2. 停止监控")
        print("3. 显示仪表板")
        print("4. 显示网络设备")
        print("5. 显示数据包")
        print("6. 显示网络连接")
        print("7. 显示统计信息")
        print("8. 保存捕获数据")
        print("9. 设置")
        print("0. 退出")
        print("clear - 清屏")
        print('='*50)
    
    def _start_monitoring(self):
        """开始监控"""
        if self.monitor.is_monitoring:
            print("监控已在运行中")
            return
        
        print("开始网络监控...")
        self.monitor.start_monitoring()
        time.sleep(1)
        
        if self.monitor.is_monitoring:
            print("监控已启动")
        else:
            print("启动监控失败")
    
    def _stop_monitoring(self):
        """停止监控"""
        if not self.monitor.is_monitoring:
            print("监控未运行")
            return
        
        print("停止网络监控...")
        self.monitor.stop_monitoring()
        print("监控已停止")
    
    def _show_dashboard(self):
        """显示仪表板"""
        summary = self.monitor.get_network_summary()
        
        print("\n" + "="*60)
        print("网络监控仪表板")
        print("="*60)
        print(f"本地信息:")
        print(f"  IP地址: {summary['local_info']['ip']}")
        print(f"  网关: {summary['local_info']['gateway']}")
        print(f"  主机名: {summary['local_info']['hostname']}")
        print()
        print(f"监控状态:")
        print(f"  运行状态: {'✓ 运行中' if summary['monitoring_status']['is_monitoring'] else '✗ 已停止'}")
        print(f"  抓包状态: {'✓ 活跃' if summary['monitoring_status']['is_sniffing'] else '✗ 停止'}")
        print(f"  总数据包: {summary['monitoring_status']['total_packets']}")
        print(f"  总流量: {summary['monitoring_status']['total_traffic_mb']:.2f} MB")
        print()
        print(f"网络概况:")
        print(f"  发现设备: {summary['device_count']}")
        print(f"  活跃连接: {summary['active_connections']}")
        print(f"  安全警报: {summary['alerts_count']}")
        print("="*60)
        
        input("\n按Enter键继续...")
    
    def _show_devices(self):
        """显示网络设备"""
        devices = self.monitor.get_devices()
        
        print("\n" + "="*100)
        print("网络设备列表")
        print("="*100)
        print(f"{'IP地址':<20} {'MAC地址':<20} {'主机名':<20} {'厂商':<20} {'数据包':<8} {'流量(MB)':<10}")
        print("-"*100)
        
        for device in devices:
            total_traffic = (device['traffic_up'] + device['traffic_down']) / (1024 * 1024)
            print(f"{device['ip_address']:<20} {device['mac_address'][:20]:<20} "
                  f"{device['hostname'][:20]:<20} {device['vendor'][:20]:<20} "
                  f"{device['packet_count']:<8} {total_traffic:<10.2f}")
        
        print("="*100)
        
        if devices:
            # 显示详细信息选项
            choice = input("\n输入IP查看详细信息 (或按Enter返回): ").strip()
            if choice:
                for device in devices:
                    if device['ip_address'] == choice:
                        self._show_device_detail(device)
                        break
                else:
                    print("未找到该IP地址")
    
    def _show_device_detail(self, device: Dict):
        """显示设备详情"""
        print(f"\n设备详情: {device['ip_address']}")
        print("-"*50)
        print(f"MAC地址: {device['mac_address']}")
        print(f"主机名: {device['hostname']}")
        print(f"厂商: {device['vendor']}")
        print(f"首次出现: {device['first_seen']}")
        print(f"最后出现: {device['last_seen']}")
        print(f"数据包数: {device['packet_count']}")
        print(f"上传流量: {device['traffic_up'] / 1024:.2f} KB")
        print(f"下载流量: {device['traffic_down'] / 1024:.2f} KB")
        print(f"使用协议: {', '.join(device['protocols'][:10])}")
        print("-"*50)
        input("\n按Enter键继续...")
    
    def _show_packets(self, limit: int = 20):
        """显示数据包"""
        packets = self.monitor.get_recent_packets(limit)
        
        print("\n" + "="*120)
        print("最近的数据包")
        print("="*120)
        print(f"{'时间':<12} {'源IP:端口':<25} {'目标IP:端口':<25} {'协议':<10} {'大小':<8} {'信息':<30}")
        print("-"*120)
        
        for packet in packets[-limit:]:
            time_str = packet['timestamp'][11:19]  # 只显示时间
            src = f"{packet['source_ip']}:{packet['source_port'] or '-'}"
            dst = f"{packet['destination_ip']}:{packet['destination_port'] or '-'}"
            flags = ''.join(packet['flags'][:2]) if packet['flags'] else ''
            info = packet['info'][:30] if packet['info'] else flags
            
            print(f"{time_str:<12} {src:<25} {dst:<25} "
                  f"{packet['protocol']:<10} {packet['packet_size']:<8} {info:<30}")
        
        print("="*120)
        
        if packets:
            choice = input("\n1. 查看更多数据包\n2. 返回\n选择: ").strip()
            if choice == '1':
                self._show_packets(50)
    
    def _show_connections(self):
        """显示网络连接"""
        connections = self.monitor.get_connections()
        
        print("\n" + "="*100)
        print("网络连接")
        print("="*100)
        print(f"{'源地址':<30} {'目标地址':<30} {'协议':<8} {'状态':<12} {'数据包':<8}")
        print("-"*100)
        
        for conn in connections[-20:]:  # 显示最近20个连接
            src = f"{conn['source_ip']}:{conn['source_port']}"
            dst = f"{conn['dest_ip']}:{conn['dest_port']}"
            total_packets = conn['packets_sent'] + conn['packets_received']
            
            print(f"{src:<30} {dst:<30} {conn['protocol']:<8} "
                  f"{conn['state']:<12} {total_packets:<8}")
        
        print("="*100)
        input("\n按Enter键继续...")
    
    def _show_statistics(self):
        """显示统计信息"""
        stats = self.monitor.get_statistics()
        
        print("\n" + "="*60)
        print("统计信息")
        print("="*60)
        print(f"总数据包: {stats['total_packets']}")
        print(f"总流量: {stats['total_traffic_mb']:.2f} MB")
        print()
        
        print("协议分布:")
        for protocol, count in stats['protocol_distribution'].items():
            percentage = (count / stats['total_packets'] * 100) if stats['total_packets'] > 0 else 0
            bar_length = int(percentage / 2)
            bar = '█' * bar_length + ' ' * (50 - bar_length)
            print(f"  {protocol:<10} {count:<8} {percentage:>6.1f}% {bar}")
        
        print()
        print("通信最多的设备:")
        for i, (ip, traffic) in enumerate(stats['top_talkers'][:5], 1):
            traffic_mb = traffic / (1024 * 1024)
            print(f"  {i}. {ip:<20} {traffic_mb:.2f} MB")
        
        print()
        print("安全警报:")
        for alert in stats['alerts'][-5:]:
            print(f"  ⚠ {alert}")
        
        print("="*60)
        input("\n按Enter键继续...")
    
    def _save_capture(self):
        """保存捕获数据"""
        if not self.monitor.packets:
            print("没有可保存的数据")
            return
        
        filename = input("输入保存文件名 (或按Enter使用默认): ").strip()
        if not filename:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"capture_{timestamp}.json"
        
        if not filename.endswith('.json'):
            filename += '.json'
        
        success = self.monitor.save_capture(filename)
        if success:
            print(f"数据已保存到: {filename}")
        else:
            print("保存失败")
        
        input("\n按Enter键继续...")
    
    def _settings_menu(self):
        """设置菜单"""
        while True:
            print("\n" + "="*50)
            print("设置")
            print("="*50)
            print("1. 查看当前设置")
            print("2. 修改抓包设置")
            print("3. 修改监控设置")
            print("4. 修改安全设置")
            print("5. 返回")
            print("="*50)
            
            choice = input("选择: ").strip()
            
            if choice == '1':
                self._show_settings()
            elif choice == '2':
                self._edit_capture_settings()
            elif choice == '3':
                self._edit_monitoring_settings()
            elif choice == '4':
                self._edit_security_settings()
            elif choice == '5':
                break
            else:
                print("无效选择")
    
    def _show_settings(self):
        """显示当前设置"""
        config = self.monitor.config
        
        print("\n当前设置:")
        print("-"*50)
        print("抓包设置:")
        print(f"  接口: {config['capture']['interface']}")
        print(f"  过滤器: {config['capture']['filter']}")
        print(f"  混杂模式: {config['capture']['promiscuous']}")
        print(f"  超时: {config['capture']['timeout']}秒")
        print(f"  最大包数: {config['capture']['max_packets']}")
        print()
        print("监控设置:")
        print(f"  发现设备: {config['monitoring']['discover_devices']}")
        print(f"  跟踪连接: {config['monitoring']['track_connections']}")
        print(f"  分析协议: {config['monitoring']['analyze_protocols']}")
        print(f"  警报阈值: {config['monitoring']['alert_threshold']} 包/秒")
        print()
        print("安全设置:")
        print(f"  启用警报: {config['security']['enable_alerts']}")
        print(f"  扫描检测: {config['security']['scan_detection']}")
        print(f"  可疑端口: {config['security']['suspicious_ports']}")
        print(f"  阻止的IP: {config['security']['blocked_ips']}")
        print("-"*50)
        
        input("\n按Enter键继续...")
    
    def _edit_capture_settings(self):
        """修改抓包设置"""
        print("\n修改抓包设置 (按Enter跳过):")
        
        config = self.monitor.config['capture']
        
        interface = input(f"网络接口 [{config['interface']}]: ").strip()
        if interface:
            config['interface'] = interface
        
        bpf_filter = input(f"BPF过滤器 [{config['filter']}]: ").strip()
        if bpf_filter:
            config['filter'] = bpf_filter
        
        promisc = input(f"混杂模式 (y/n) [{config['promiscuous']}]: ").strip().lower()
        if promisc in ['y', 'yes']:
            config['promiscuous'] = True
        elif promisc in ['n', 'no']:
            config['promiscuous'] = False
        
        try:
            timeout = input(f"超时(秒) [{config['timeout']}]: ").strip()
            if timeout:
                config['timeout'] = int(timeout)
        except:
            pass
        
        print("设置已更新")
    
    def _exit_program(self):
        """退出程序"""
        print("\n正在退出...")
        self.running = False
        
        if self.monitor.is_monitoring:
            self.monitor.stop_monitoring()
        
        # 保存配置
        try:
            os.makedirs("config", exist_ok=True)
            with open("config/settings.json", 'w') as f:
                json.dump(self.monitor.config, f, indent=2)
        except:
            pass
        
        print("再见!")
        sys.exit(0)

def main():
    """主函数"""
    # 创建必要的目录
    os.makedirs("logs", exist_ok=True)
    os.makedirs("captures", exist_ok=True)
    os.makedirs("config", exist_ok=True)
    
    # 运行CLI
    cli = NetScopeCLI()
    cli.run()

if __name__ == "__main__":
    main()