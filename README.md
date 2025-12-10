## ✨ 功能特性

### 🔍 网络监控
- 实时数据包捕获
- 协议分析 (HTTP/HTTPS/DNS/SSH等)
- 流量统计和图表
- 连接跟踪

### 🎯 设备发现
- 自动发现网络设备
- MAC厂商识别
- 设备流量统计
- 在线状态监控

### 🛡️ 安全功能
- 可疑活动检测
- 端口扫描告警
- 自定义安全规则
- 实时警报系统

### 📊 分析工具
- 数据包深度分析
- 流量模式识别
- 历史数据保存
- 多种格式导出

## 📁 项目结构
netscope/

├── netscope.py              # 主程序

├── install.py              # 安装脚本

├── start.py               # 启动脚本

├── update.py              # 更新脚本

├── uninstall.py           # 卸载脚本

├── requirements.txt       # 依赖列表

├── README.md             # 本文件

├── LICENSE               # 许可证

├── .gitignore           # Git忽略配置

├── config/              # 配置文件

│   ├── settings.json

│   ├── filters.json

│   ├── whitelist.json

│   └── blacklist.json

├── docs/               # 文档

│   ├── QUICKSTART.md

│   ├── ADVANCED.md

│   ├── SECURITY.md

│   ├── API.md

│   └── TROUBLESHOOTING.md

├── captures/           # 捕获数据

├── logs/              # 日志文件

├── static/            # 静态资源

└── tests/             # 测试文件

## 🎮 使用示例

### 基本监控
```bash

# 启动程序
python netscope.py
```


菜单选项

1.开始监控

2.停止监控

3.显示仪表板

4.显示网络设备

5.显示数据包

6.显示网络连接

7.显示统计信息

8.保存捕获数据

9.设置

10.退出


### 过滤特定流量
```json

// config/settings.json

{{

"capture": {{

"filter": "tcp port 80 or tcp port 443"

}}

}}
```

## ⚙️ 配置

### 主配置文件
`config/settings.json` - 所有主要设置
```json

{{

"capture": {{

"interface": "auto",

"filter": "",

"promiscuous": false,

"timeout": 30,

"max_packets": 10000

}},

"monitoring": {{

"discover_devices": true,

"track_connections": true,

"analyze_protocols": true,

"alert_threshold": 1000

}},

"display": {{

"refresh_interval": 1.0,

"max_display_packets": 100,

"color_scheme": "default"

}},

"security": {{

"enable_alerts": true,

"scan_detection": true,

"suspicious_ports": [23, 1433, 1434, 3306, 3389, 5900, 8080],

"blocked_ips": []

}}

}}
```

## 🔧 高级功能

### BPF过滤器
使用Berkeley Packet Filter语法：
```bash

# 过滤特定主机
host 192.168.1.100

# 过滤端口范围
portrange 1-1024

# 组合条件
tcp and port 80

udp and not port 53
```

### 自定义警报
```json

{{

"security": {{

"suspicious_ports": [23, 3389, 5900],

"blocked_ips": ["10.0.0.100", "192.168.1.200"]

}}

}}
```

## 📖 文档

详细文档请查看 `docs/` 目录：

- [快速开始](docs/QUICKSTART.md) - 立即上手
- [高级功能](docs/ADVANCED.md) - 深入了解
- [安全指南](docs/SECURITY.md) - 合法使用
- [API文档](docs/API.md) - 开发接口
- [故障排除](docs/TROUBLESHOOTING.md) - 解决问题

## ⚠️ 重要声明

**本工具仅供合法的网络管理和学习使用。不当使用可能导致法律问题。**

### ✅ 允许的用途
- 个人网络的学习和研究
- 授权的企业网络管理
- 网络安全教育和培训
- 合法的渗透测试（需书面授权）

### ❌ 禁止的用途
- 未经授权的网络监控
- 侵犯他人隐私
- 网络攻击和入侵
- 任何违法活动

**使用本工具即表示您同意仅将其用于合法目的。**

## 🐛 故障排除

常见问题请查看 [故障排除指南](docs/TROUBLESHOOTING.md)。

基本检查：
```bash

# 检查Python版本
python --version

# 检查依赖
pip list | grep -E "scapy|psutil"

# 检查权限
whoami
```