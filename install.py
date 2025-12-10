#!/usr/bin/env python3
"""
NetScope 安装脚本
功能全面的安装程序，包含依赖检查、环境配置、权限验证等功能
"""

import os
import sys
import platform
import subprocess
import shutil
import json
import argparse
import time
import stat
import hashlib
from pathlib import Path
from typing import List, Dict, Tuple, Optional
import urllib.request
import zipfile
import tempfile
import tarfile

# 配置
PROJECT_NAME = "NetScope"
PROJECT_VERSION = "1.0.0"
AUTHOR = "NetScope Team"
LICENSE = "Educational Use Only"
REPO_URL = "https://github.com/Cfeat/netscope"

# 依赖定义
DEPENDENCIES = {
    "core": [
        {"name": "scapy", "version": "2.5.0", "pip_name": "scapy>=2.5.0"},
        {"name": "colorama", "version": "0.4.6", "pip_name": "colorama>=0.4.6"},
        {"name": "rich", "version": "13.0.0", "pip_name": "rich>=13.0.0"},
        {"name": "psutil", "version": "5.9.0", "pip_name": "psutil>=5.9.0"},
        {"name": "netifaces", "version": "0.11.0", "pip_name": "netifaces>=0.11.0"},
    ],
    "optional": [
        {"name": "prompt-toolkit", "version": "3.0.0", "pip_name": "prompt-toolkit>=3.0.0", "description": "增强的命令行体验"},
        {"name": "pyfiglet", "version": "0.8", "pip_name": "pyfiglet>=0.8", "description": "ASCII艺术字体"},
        {"name": "progress", "version": "1.6", "pip_name": "progress>=1.6", "description": "进度条显示"},
    ],
    "dev": [
        {"name": "pytest", "version": "7.0.0", "pip_name": "pytest>=7.0.0"},
        {"name": "black", "version": "22.0", "pip_name": "black>=22.0"},
        {"name": "flake8", "version": "5.0.0", "pip_name": "flake8>=5.0.0"},
    ]
}

class Colors:
    """控制台颜色定义"""
    HEADER = '\033[95m'
    OKBLUE = '\033[94m'
    OKCYAN = '\033[96m'
    OKGREEN = '\033[92m'
    WARNING = '\033[93m'
    FAIL = '\033[91m'
    ENDC = '\033[0m'
    BOLD = '\033[1m'
    UNDERLINE = '\033[4m'

def print_header(text: str):
    """打印标题"""
    print(f"\n{Colors.HEADER}{Colors.BOLD}{'='*60}{Colors.ENDC}")
    print(f"{Colors.HEADER}{Colors.BOLD}{text.center(60)}{Colors.ENDC}")
    print(f"{Colors.HEADER}{Colors.BOLD}{'='*60}{Colors.ENDC}\n")

def print_success(text: str):
    """打印成功信息"""
    print(f"{Colors.OKGREEN}✓ {text}{Colors.ENDC}")

def print_warning(text: str):
    """打印警告信息"""
    print(f"{Colors.WARNING}⚠ {text}{Colors.ENDC}")

def print_error(text: str):
    """打印错误信息"""
    print(f"{Colors.FAIL}✗ {text}{Colors.ENDC}")

def print_info(text: str):
    """打印信息"""
    print(f"{Colors.OKCYAN}→ {text}{Colors.ENDC}")

def print_step(text: str):
    """打印步骤信息"""
    print(f"\n{Colors.OKBLUE}{Colors.BOLD}▶ {text}{Colors.ENDC}")

def get_user_confirmation(prompt: str, default: bool = True) -> bool:
    """获取用户确认"""
    options = "[Y/n]" if default else "[y/N]"
    while True:
        response = input(f"{prompt} {options}: ").strip().lower()
        if not response:
            return default
        if response in ['y', 'yes']:
            return True
        if response in ['n', 'no']:
            return False
        print_warning("请输入 y 或 n")

def run_command(cmd: List[str], check: bool = True, capture_output: bool = False) -> Tuple[bool, str]:
    """运行命令并返回结果"""
    try:
        result = subprocess.run(
            cmd,
            check=check,
            capture_output=capture_output,
            text=True
        )
        if capture_output:
            return True, result.stdout
        return True, ""
    except subprocess.CalledProcessError as e:
        if capture_output:
            return False, e.stderr
        return False, str(e)
    except FileNotFoundError:
        return False, f"命令不存在: {' '.join(cmd)}"

class SystemChecker:
    """系统检查器"""
    
    def __init__(self):
        self.system = platform.system()
        self.release = platform.release()
        self.version = platform.version()
        self.machine = platform.machine()
        self.python_version = platform.python_version()
        self.issues = []
        self.warnings = []
    
    def check_all(self) -> bool:
        """执行所有检查"""
        print_step("系统环境检查")
        
        checks = [
            self.check_python_version,
            self.check_platform,
            self.check_permissions,
            self.check_network,
            self.check_disk_space,
            self.check_memory,
        ]
        
        all_ok = True
        for check in checks:
            if not check():
                all_ok = False
        
        self.report_issues()
        return all_ok
    
    def check_python_version(self) -> bool:
        """检查Python版本"""
        required = (3, 7)
        current = tuple(map(int, self.python_version.split('.')[:2]))
        
        if current >= required:
            print_success(f"Python版本: {self.python_version} (>=3.7)")
            return True
        else:
            self.issues.append(f"需要Python 3.7+，当前版本: {self.python_version}")
            return False
    
    def check_platform(self) -> bool:
        """检查操作系统平台"""
        supported = ['Windows', 'Linux', 'Darwin']
        
        if self.system in supported:
            print_success(f"操作系统: {self.system} {self.release}")
            return True
        else:
            self.warnings.append(f"未经测试的操作系统: {self.system}")
            print_warning(f"操作系统: {self.system} (未经测试)")
            return True  # 警告但不阻止安装
    
    def check_permissions(self) -> bool:
        """检查权限"""
        if self.system == "Windows":
            # Windows需要管理员权限
            import ctypes
            is_admin = ctypes.windll.shell32.IsUserAnAdmin() != 0
            if is_admin:
                print_success("管理员权限: 是")
            else:
                self.warnings.append("建议以管理员身份运行")
                print_warning("管理员权限: 否 (建议以管理员身份运行)")
            return True
        else:
            # Unix-like系统需要root权限
            is_root = os.geteuid() == 0
            if is_root:
                print_success("Root权限: 是")
            else:
                self.warnings.append("建议使用sudo运行以获得完整功能")
                print_warning("Root权限: 否 (部分功能可能受限)")
            return True
    
    def check_network(self) -> bool:
        """检查网络连接"""
        try:
            urllib.request.urlopen("https://pypi.org", timeout=5)
            print_success("网络连接: 正常")
            return True
        except:
            self.warnings.append("网络连接可能有问题")
            print_warning("网络连接: 可能有问题")
            return True  # 警告但不阻止安装
    
    def check_disk_space(self) -> bool:
        """检查磁盘空间"""
        try:
            if self.system == "Windows":
                import ctypes
                free_bytes = ctypes.c_ulonglong(0)
                ctypes.windll.kernel32.GetDiskFreeSpaceExW(
                    ctypes.c_wchar_p(os.getcwd()), 
                    None, 
                    None, 
                    ctypes.pointer(free_bytes)
                )
                free_gb = free_bytes.value / (1024**3)
            else:
                statvfs = os.statvfs(os.getcwd())
                free_gb = (statvfs.f_bavail * statvfs.f_frsize) / (1024**3)
            
            if free_gb > 1:  # 至少1GB空闲空间
                print_success(f"磁盘空间: {free_gb:.1f} GB 可用")
                return True
            else:
                self.warnings.append(f"磁盘空间紧张: {free_gb:.1f} GB")
                print_warning(f"磁盘空间: {free_gb:.1f} GB (建议至少有1GB空闲)")
                return True
        except:
            return True  # 跳过磁盘检查错误
    
    def check_memory(self) -> bool:
        """检查内存"""
        try:
            import psutil
            mem = psutil.virtual_memory()
            mem_gb = mem.available / (1024**3)
            
            if mem_gb > 0.5:  # 至少500MB可用内存
                print_success(f"可用内存: {mem_gb:.1f} GB")
                return True
            else:
                self.warnings.append(f"内存紧张: {mem_gb:.1f} GB")
                print_warning(f"可用内存: {mem_gb:.1f} GB (建议至少有500MB)")
                return True
        except:
            return True  # 跳过内存检查错误
    
    def report_issues(self):
        """报告问题和警告"""
        if self.issues:
            print_header("发现以下问题")
            for issue in self.issues:
                print_error(issue)
            print()
        
        if self.warnings:
            print_header("警告")
            for warning in self.warnings:
                print_warning(warning)
            print()

class DependencyManager:
    """依赖管理器"""
    
    def __init__(self, install_optional: bool = False, install_dev: bool = False):
        self.install_optional = install_optional
        self.install_dev = install_dev
        self.pip_path = self._find_pip()
    
    def _find_pip(self) -> str:
        """查找pip路径"""
        # 尝试不同的pip命令
        pip_commands = ['pip3', 'pip', f'{sys.executable} -m pip']
        
        for cmd in pip_commands:
            if ' ' in cmd:
                cmd_parts = cmd.split()
            else:
                cmd_parts = [cmd]
            
            success, _ = run_command(cmd_parts + ['--version'], check=False)
            if success:
                return cmd
        
        return 'pip'  # 默认
    
    def get_all_dependencies(self) -> List[Dict]:
        """获取所有需要安装的依赖"""
        deps = DEPENDENCIES["core"].copy()
        
        if self.install_optional:
            deps.extend(DEPENDENCIES["optional"])
        
        if self.install_dev:
            deps.extend(DEPENDENCIES["dev"])
        
        return deps
    
    def check_installed_dependencies(self) -> Tuple[List[Dict], List[Dict]]:
        """检查已安装的依赖"""
        print_step("检查已安装的依赖")
        
        deps_to_install = []
        installed_deps = []
        all_deps = self.get_all_dependencies()
        
        for dep in all_deps:
            pip_name = dep['pip_name']
            # 获取包名（去掉版本约束）
            pkg_name = pip_name.split('>=')[0].split('==')[0].strip()
            
            # 检查是否已安装
            success, output = run_command(
                [self.pip_path, 'show', pkg_name], 
                check=False, 
                capture_output=True
            )
            
            if success and output:
                # 提取版本
                version_match = None
                for line in output.split('\n'):
                    if line.startswith('Version:'):
                        version_match = line.split(':')[1].strip()
                        break
                
                if version_match:
                    installed_deps.append({
                        'name': dep['name'],
                        'installed_version': version_match,
                        'required_version': dep.get('version', ''),
                        'pip_name': dep['pip_name']
                    })
                    print_success(f"{dep['name']}: {version_match} (已安装)")
                else:
                    deps_to_install.append(dep)
                    print_info(f"{dep['name']}: 需要安装")
            else:
                deps_to_install.append(dep)
                print_info(f"{dep['name']}: 需要安装")
        
        return deps_to_install, installed_deps
    
    def install_dependencies(self, dependencies: List[Dict]) -> bool:
        """安装依赖"""
        if not dependencies:
            print_success("所有依赖已安装")
            return True
        
        print_step(f"安装 {len(dependencies)} 个依赖")
        
        # 创建临时requirements文件
        temp_req_file = tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False)
        try:
            for dep in dependencies:
                temp_req_file.write(f"{dep['pip_name']}\n")
            temp_req_file.close()
            
            # 安装
            print_info("正在安装依赖，可能需要几分钟...")
            
            cmd = [self.pip_path, 'install', '-r', temp_req_file.name]
            if self.install_optional or self.install_dev:
                cmd.append('--upgrade')
            
            # 显示进度
            import sys
            from threading import Thread
            from time import sleep
            
            loading = True
            def show_loading():
                chars = ['⣾', '⣽', '⣻', '⢿', '⡿', '⣟', '⣯', '⣷']
                i = 0
                while loading:
                    sys.stdout.write(f'\r{chars[i % len(chars)]} 正在安装依赖...')
                    sys.stdout.flush()
                    sleep(0.1)
                    i += 1
                sys.stdout.write('\r' + ' ' * 30 + '\r')
            
            thread = Thread(target=show_loading)
            thread.start()
            
            success, output = run_command(cmd, check=False, capture_output=True)
            
            loading = False
            thread.join()
            
            if success:
                print_success("依赖安装完成")
                return True
            else:
                print_error(f"依赖安装失败: {output[:200]}...")
                return False
                
        finally:
            try:
                os.unlink(temp_req_file.name)
            except:
                pass
    
    def upgrade_pip(self) -> bool:
        """升级pip"""
        print_step("升级pip")
        success, output = run_command([self.pip_path, 'install', '--upgrade', 'pip'], check=False)
        if success:
            print_success("pip升级完成")
        else:
            print_warning(f"pip升级失败: {output}")
        return success

class ConfigurationManager:
    """配置管理器"""
    
    def __init__(self, project_root: str):
        self.project_root = Path(project_root)
        self.configs = {}
    
    def create_directory_structure(self) -> bool:
        """创建目录结构"""
        print_step("创建目录结构")
        
        directories = [
            "logs",
            "captures",
            "config",
            "static",
            "static/css",
            "static/js",
            "static/images",
            "docs",
            "tests"
        ]
        
        try:
            for directory in directories:
                dir_path = self.project_root / directory
                dir_path.mkdir(parents=True, exist_ok=True)
                print_success(f"创建目录: {directory}/")
            
            return True
        except Exception as e:
            print_error(f"创建目录失败: {e}")
            return False
    
    def create_default_config(self) -> bool:
        """创建默认配置文件"""
        print_step("创建配置文件")
        
        configs = {
            "config/settings.json": {
                "capture": {
                    "interface": "auto",
                    "filter": "",
                    "promiscuous": False,
                    "timeout": 30,
                    "max_packets": 10000
                },
                "monitoring": {
                    "discover_devices": True,
                    "track_connections": True,
                    "analyze_protocols": True,
                    "alert_threshold": 1000
                },
                "display": {
                    "refresh_interval": 1.0,
                    "max_display_packets": 100,
                    "color_scheme": "default"
                },
                "security": {
                    "enable_alerts": True,
                    "scan_detection": True,
                    "suspicious_ports": [23, 1433, 1434, 3306, 3389, 5900, 8080],
                    "blocked_ips": []
                }
            },
            "config/whitelist.json": [
                "192.168.1.1",
                "192.168.1.100"
            ],
            "config/blacklist.json": [],
            "config/filters.json": {
                "http": "tcp port 80",
                "https": "tcp port 443",
                "dns": "udp port 53",
                "ssh": "tcp port 22"
            }
        }
        
        try:
            for filename, content in configs.items():
                filepath = self.project_root / filename
                filepath.parent.mkdir(parents=True, exist_ok=True)
                
                with open(filepath, 'w', encoding='utf-8') as f:
                    if isinstance(content, dict) or isinstance(content, list):
                        json.dump(content, f, indent=2, ensure_ascii=False)
                    else:
                        f.write(content)
                
                print_success(f"创建文件: {filename}")
            
            return True
        except Exception as e:
            print_error(f"创建配置文件失败: {e}")
            return False
    
    def create_example_scripts(self) -> bool:
        """创建示例脚本"""
        print_step("创建示例脚本")
        
        scripts = {
            "start.py": '''#!/usr/bin/env python3
"""
NetScope 启动脚本
"""

import os
import sys
import subprocess

def main():
    """主函数"""
    print("启动 NetScope...")
    
    # 检查Python版本
    if sys.version_info < (3, 7):
        print("错误: 需要Python 3.7或更高版本")
        return 1
    
    # 检查依赖
    try:
        import scapy
        import psutil
    except ImportError as e:
        print(f"错误: 缺少依赖: {e}")
        print("请运行: pip install -r requirements.txt")
        return 1
    
    # 检查权限
    if os.name != 'nt' and os.geteuid() != 0:
        print("警告: 建议使用sudo运行以获得完整功能")
    
    # 启动主程序
    try:
        from netscope import main
        main()
    except ImportError as e:
        print(f"错误: 无法导入主程序: {e}")
        return 1
    except KeyboardInterrupt:
        print("\n程序被用户中断")
        return 0
    
    return 0

if __name__ == "__main__":
    sys.exit(main())
''',
            "update.py": '''#!/usr/bin/env python3
"""
NetScope 更新脚本
"""

import os
import sys
import subprocess
import urllib.request
import tempfile
import zipfile

def check_for_updates():
    """检查更新"""
    print("检查更新...")
    # 这里可以添加实际的更新检查逻辑
    return False

def update_from_git():
    """从Git更新"""
    print("从Git更新...")
    # 这里可以添加Git更新逻辑
    return False

def update_dependencies():
    """更新依赖"""
    print("更新依赖...")
    
    try:
        subprocess.run([sys.executable, "-m", "pip", "install", "--upgrade", "-r", "requirements.txt"], 
                      check=True)
        print("依赖更新完成")
        return True
    except subprocess.CalledProcessError as e:
        print(f"更新依赖失败: {e}")
        return False

def main():
    """主函数"""
    print("NetScope 更新工具")
    
    if check_for_updates():
        print("发现新版本")
        if input("是否更新? (y/n): ").lower() == 'y':
            if update_from_git():
                update_dependencies()
                print("更新完成，请重新启动程序")
            else:
                print("更新失败")
    else:
        print("当前已是最新版本")
    
    return 0

if __name__ == "__main__":
    sys.exit(main())
''',
            "uninstall.py": '''#!/usr/bin/env python3
"""
NetScope 卸载脚本
"""

import os
import sys
import shutil
import subprocess

def get_installation_info():
    """获取安装信息"""
    info = {
        "project_dir": os.path.dirname(os.path.abspath(__file__)),
        "files": [
            "netscope.py",
            "requirements.txt",
            "README.md",
            "install.py",
            "start.py",
            "update.py",
            "uninstall.py"
        ],
        "directories": [
            "logs",
            "captures",
            "config",
            "static",
            "docs",
            "tests"
        ]
    }
    return info

def remove_dependencies():
    """移除依赖"""
    print("移除依赖...")
    
    try:
        with open("requirements.txt", "r") as f:
            deps = [line.strip() for line in f if line.strip()]
        
        for dep in deps:
            pkg = dep.split('>=')[0].split('==')[0].strip()
            subprocess.run([sys.executable, "-m", "pip", "uninstall", "-y", pkg], 
                          capture_output=True)
        
        print("依赖移除完成")
        return True
    except Exception as e:
        print(f"移除依赖失败: {e}")
        return False

def main():
    """主函数"""
    print("NetScope 卸载工具")
    print("=" * 50)
    print("警告: 这将移除 NetScope 及其所有数据")
    print("=" * 50)
    
    confirm = input("确定要卸载吗? (输入 'uninstall' 确认): ")
    if confirm != "uninstall":
        print("取消卸载")
        return 0
    
    info = get_installation_info()
    
    # 删除目录
    for directory in info["directories"]:
        dir_path = os.path.join(info["project_dir"], directory)
        if os.path.exists(dir_path):
            try:
                shutil.rmtree(dir_path)
                print(f"删除目录: {directory}")
            except Exception as e:
                print(f"删除目录失败 {directory}: {e}")
    
    # 删除文件
    for filename in info["files"]:
        file_path = os.path.join(info["project_dir"], filename)
        if os.path.exists(file_path):
            try:
                os.remove(file_path)
                print(f"删除文件: {filename}")
            except Exception as e:
                print(f"删除文件失败 {filename}: {e}")
    
    # 可选: 移除依赖
    if input("是否移除依赖包? (y/n): ").lower() == 'y':
        remove_dependencies()
    
    print("卸载完成")
    return 0

if __name__ == "__main__":
    sys.exit(main())
'''
        }
        
        try:
            for filename, content in scripts.items():
                filepath = self.project_root / filename
                
                with open(filepath, 'w', encoding='utf-8') as f:
                    f.write(content)
                
                # 设置执行权限（Unix-like系统）
                if os.name != 'nt':
                    filepath.chmod(filepath.stat().st_mode | stat.S_IEXEC)
                
                print_success(f"创建脚本: {filename}")
            
            return True
        except Exception as e:
            print_error(f"创建脚本失败: {e}")
            return False
    
    def create_documentation(self) -> bool:
        """创建文档"""
        print_step("创建文档")
        
        docs = {
            "docs/QUICKSTART.md": f"""# NetScope 快速开始指南

## 立即开始

### 1. 启动程序
bash

Linux/Mac
sudo python3 start.py

Windows (管理员权限)
start.py

复制
### 2. 基本操作
启动后，你会看到命令行菜单：
1.
开始监控

2.
停止监控

3.
显示仪表板

4.
显示网络设备

5.
显示数据包

6.
显示网络连接

7.
显示统计信息

8.
保存捕获数据

9.
设置

10.
退出

复制
### 3. 开始监控
输入 `1` 开始监控网络流量。

## 常用命令示例

### 查看网络设备
bash

输入: 4

显示: 所有网络设备列表

复制
### 查看实时数据包
bash

输入: 5

显示: 实时网络数据包

复制
### 保存捕获数据
bash

输入: 8

提示: 输入保存文件名

复制
## 配置文件说明

### 主配置文件
位置: `config/settings.json`

主要配置项:
- `capture`: 抓包设置
- `monitoring`: 监控设置
- `display`: 显示设置
- `security`: 安全设置

### 过滤器配置
位置: `config/filters.json`

预定义过滤器:
- `http`: HTTP流量
- `https`: HTTPS流量
- `dns`: DNS查询
- `ssh`: SSH连接

## 故障排除

### 常见问题

1. **权限错误**
解决方案: 使用sudo运行 (Linux/Mac) 或以管理员身份运行 (Windows)

复制
2. **缺少依赖**
解决方案: 运行 pip install -r requirements.txt

复制
3. **网络接口不可用**
解决方案: 检查config/settings.json中的interface设置

复制
## 获取帮助

- 查看详细文档: `docs/`
- 查看命令行帮助: 运行程序后按 `h`
- 检查日志文件: `logs/netscope.log`

## 下一步
阅读详细文档了解高级功能:
- 自定义过滤器
- 安全规则配置
- 数据包分析技巧
- 性能优化建议
""",
         "docs/SECURITY.md": f"""# 安全使用指南

## ⚠️ 重要声明

NetScope 仅供合法的网络管理和学习使用。不当使用可能导致法律问题。

## 合法用途

✅ **允许的用途:**
- 监控自己的家庭网络
- 企业网络管理（需授权）
- 网络安全学习
- 合法的渗透测试（需书面授权）

❌ **禁止的用途:**
- 未经授权的网络监控
- 侵犯他人隐私
- 网络攻击
- 任何非法活动

## 安全建议

### 1. 权限管理
- 仅在必要时使用管理员权限
- 为不同用户设置不同权限级别
- 定期审计操作日志

### 2. 数据保护
- 加密存储敏感数据
- 定期清理捕获文件
- 限制对日志文件的访问

### 3. 网络隔离
- 在隔离的测试环境中学习
- 使用虚拟机进行实验
- 避免在生产环境直接测试

## 法律合规

### 1. 隐私法律
遵守适用的隐私法律，如:
- GDPR (欧盟)
- CCPA (加利福尼亚)
- PIPL (中国)
- 本地数据保护法规

### 2. 计算机使用法律
- 仅监控你拥有或有权监控的网络
- 获取必要的书面授权
- 保留所有授权记录

### 3. 数据保留
- 仅保留必要的数据
- 定期清理旧数据
- 安全删除敏感信息

## 道德准则

### 1. 透明度
- 告知相关人员网络被监控
- 提供监控目的说明
- 允许选择退出（如适用）

### 2. 最小化收集
- 仅收集必要的数据
- 避免收集个人身份信息
- 匿名化存储的数据

### 3. 负责任披露
发现安全漏洞时:
1. 不要利用漏洞
2. 及时向相关人员报告
3. 协助修复漏洞

## 紧急情况

如果发生安全事件:

1. **立即停止**监控
2. **保存**所有日志
3. **报告**给相关人员
4. **配合**调查

## 联系方式

如有安全问题，请联系:
- 项目维护者
- 网络安全团队
- 法律顾问
""",
         "docs/ADVANCED.md": f"""# 高级功能指南

## 自定义过滤器

### BPF过滤器语法
Berkeley Packet Filter (BPF) 语法示例:
bash

过滤特定主机
host 192.168.1.100

过滤特定端口
port 80

port 443

组合条件
host 192.168.1.100 and port 80

host 192.168.1.100 and not port 443

协议过滤
tcp

udp

icmp

网络范围过滤
net 192.168.1.0/24

复制
### 预定义过滤器
在 `config/filters.json` 中添加自定义过滤器:
json

{{

"web_traffic": "tcp port 80 or tcp port 443 or tcp port 8080",

"email_traffic": "tcp port 25 or tcp port 110 or tcp port 143 or tcp port 465 or tcp port 587 or tcp port 993 or tcp port 995",

"remote_access": "tcp port 22 or tcp port 3389 or tcp port 5900",

"database": "tcp port 1433 or tcp port 1521 or tcp port 3306 or tcp port 5432"

}}

复制
## 性能优化

### 1. 内存管理
python

在 config/settings.json 中调整
{{

"capture": {{

"max_packets": 10000,  # 最大缓存包数

"timeout": 30          # 抓包超时

}},

"display": {{

"max_display_packets": 100,  # 显示的最大包数

"refresh_interval": 1.0      # 刷新间隔(秒)

}}

}}

复制
### 2. 网络接口选择
bash

查看可用接口
python -c "from scapy.all import get_if_list; print(get_if_list())"

在配置中指定接口
{{

"capture": {{

"interface": "eth0"  # 或 "wlan0", "en0" 等

}}

}}

复制
## 数据分析技巧

### 1. 流量模式识别
python

检测端口扫描
if packet_count > 100 and packet.protocol == "TCP" and "SYN" in packet.flags:

alert("可能的端口扫描")

复制
### 2. 异常检测
python

检测异常流量
if traffic_rate > threshold:

alert(f"高流量警报: {{traffic_rate}} 包/秒")

复制
## 扩展开发

### 1. 添加新的协议分析
python

def analyze_custom_protocol(packet):

'''自定义协议分析'''

if packet.haslayer(CustomProtocol):

# 解析自定义协议

pass

复制
### 2. 集成外部工具
python

调用nmap进行端口扫描
import subprocess

def port_scan(ip):

result = subprocess.run(

["nmap", "-sS", "-T4", ip],

capture_output=True,

text=True

)

return result.stdout

复制
## 自动化脚本

### 1. 定时监控
python

!/usr/bin/env python3
import schedule

import time

from netscope import NetworkMonitor

def daily_report():

monitor = NetworkMonitor()

monitor.start_monitoring()

time.sleep(300)  # 监控5分钟

monitor.save_capture(f"daily_report_{{time.time()}}.json")

monitor.stop_monitoring()

每天8点运行
schedule.every().day.at("08:00").do(daily_report)

while True:

schedule.run_pending()

time.sleep(60)

复制
### 2. 批量处理
python

!/usr/bin/env python3
import glob

import json

from pathlib import Path

def analyze_captures():

captures = glob.glob("captures/*.json")

for capture_file in captures:

with open(capture_file, 'r') as f:

data = json.load(f)

复制
# 分析数据
analyze_data(data)
复制
## 故障诊断

### 1. 调试模式
bash

启用详细日志
export NET_SCOPE_DEBUG=1

python netscope.py

或修改配置
{{

"logging": {{

"level": "DEBUG",

"file": "logs/debug.log"

}}

}}

复制
### 2. 网络诊断工具
bash

检查网络接口
ifconfig

ip addr show

检查路由
route -n

ip route show

测试连接
ping 8.8.8.8

traceroute google.com

复制
## 最佳实践

### 1. 数据管理
- 定期归档旧数据
- 压缩捕获文件
- 实现数据轮换策略
- 备份重要配置

### 2. 监控策略
- 设置合理的警报阈值
- 实现分级警报系统
- 定期审查监控规则
- 测试监控系统

### 3. 安全审计
- 记录所有操作
- 定期审计日志
- 实现访问控制
- 加密敏感数据
"""
        }
        
        try:
            for filename, content in docs.items():
                filepath = self.project_root / filename
                filepath.parent.mkdir(parents=True, exist_ok=True)
                
                with open(filepath, 'w', encoding='utf-8') as f:
                    f.write(content)
                
                print_success(f"创建文档: {filename}")
            
            return True
        except Exception as e:
            print_error(f"创建文档失败: {e}")
            return False
    
    def create_requirements_file(self) -> bool:
        """创建requirements.txt文件"""
        print_step("创建requirements.txt")
        
        try:
            requirements = []
            
            # 添加核心依赖
            for dep in DEPENDENCIES["core"]:
                requirements.append(dep["pip_name"])
            
            filepath = self.project_root / "requirements.txt"
            with open(filepath, 'w', encoding='utf-8') as f:
                for req in requirements:
                    f.write(f"{req}\n")
            
            print_success("创建文件: requirements.txt")
            return True
        except Exception as e:
            print_error(f"创建requirements.txt失败: {e}")
            return False
    
    def create_gitignore(self) -> bool:
        """创建.gitignore文件"""
        print_step("创建.gitignore")
        
        gitignore_content = """# NetScope .gitignore

# 依赖目录
__pycache__/
*.py[cod]
*$py.class
*.so
.Python
build/
develop-eggs/
dist/
downloads/
eggs/
.eggs/
lib/
lib64/
parts/
sdist/
var/
wheels/
share/python-wheels/
*.egg-info/
.installed.cfg
*.egg
MANIFEST

# 虚拟环境
venv/
env/
ENV/
env.bak/
venv.bak/

# IDE文件
.vscode/
.idea/
*.swp
*.swo
*~

# 系统文件
.DS_Store
.DS_Store?
._*
.Spotlight-V100
.Trashes
ehthumbs.db
Thumbs.db

# 日志文件
*.log
*.log.*

# 捕获数据
captures/*
!captures/.gitkeep

# 配置文件
config/settings.local.json
config/*.local.*

# 测试输出
.pytest_cache/
.coverage
htmlcov/
.tox/
.nox/

# 临时文件
*.tmp
*.temp
temp/
tmp/

# 数据库文件
*.db
*.sqlite3

# 文档生成
docs/_build/

# 打包输出
*.zip
*.tar.gz
*.rar

# 操作系统文件
[Hh]umbs.db
*.stackdump
"""

        try:
            filepath = self.project_root / ".gitignore"
            with open(filepath, 'w', encoding='utf-8') as f:
                f.write(gitignore_content)
            
            print_success("创建文件: .gitignore")
            return True
        except Exception as e:
            print_error(f"创建.gitignore失败: {e}")
            return False

class Installer:
    """安装器主类"""
    
    def __init__(self, args):
        self.args = args
        self.project_root = Path.cwd()
        self.checker = SystemChecker()
        self.config_manager = ConfigurationManager(self.project_root)
        
    def show_banner(self):
        """显示程序横幅"""
        print_header(f"{PROJECT_NAME} v{PROJECT_VERSION}")
        print(f"{Colors.OKCYAN}项目: {PROJECT_NAME}")
        print(f"版本: {PROJECT_VERSION}")
        print(f"作者: {AUTHOR}")
        print(f"许可证: {LICENSE}")
        print(f"仓库: {REPO_URL}{Colors.ENDC}")
        print()
        
        # 显示法律声明
        print(f"{Colors.WARNING}{Colors.BOLD}重要声明:{Colors.ENDC}")
        print("本工具仅供合法的网络管理和学习使用。")
        print("不当使用可能导致法律问题。")
        print("使用本工具即表示您同意仅将其用于合法目的。")
        print()
    
    def parse_arguments(self):
        """解析命令行参数"""
        parser = argparse.ArgumentParser(
            description=f"{PROJECT_NAME} 安装程序",
            formatter_class=argparse.RawDescriptionHelpFormatter,
            epilog="""
使用示例:
  python install.py                     # 标准安装
  python install.py --optional          # 安装可选依赖
  python install.py --dev               # 安装开发依赖
  python install.py --force             # 强制重新安装
  python install.py --upgrade           # 升级已安装的包
  python install.py --no-deps           # 不安装依赖
  python install.py --help              # 显示此帮助
            """
        )
        
        parser.add_argument(
            '--optional',
            action='store_true',
            help='安装可选依赖'
        )
        
        parser.add_argument(
            '--dev',
            action='store_true',
            help='安装开发依赖'
        )
        
        parser.add_argument(
            '--force',
            action='store_true',
            help='强制重新安装所有依赖'
        )
        
        parser.add_argument(
            '--upgrade',
            action='store_true',
            help='升级已安装的包'
        )
        
        parser.add_argument(
            '--no-deps',
            action='store_true',
            help='跳过依赖安装'
        )
        
        parser.add_argument(
            '--clean',
            action='store_true',
            help='清理安装目录'
        )
        
        parser.add_argument(
            '--uninstall',
            action='store_true',
            help='卸载程序'
        )
        
        return parser.parse_args()
    
    def clean_installation(self) -> bool:
        """清理安装"""
        print_step("清理安装目录")
        
        dirs_to_remove = [
            "__pycache__",
            "build",
            "dist",
            "*.egg-info",
            ".pytest_cache"
        ]
        
        files_to_remove = [
            "*.pyc",
            "*.pyo",
            "*.pyd"
        ]
        
        try:
            for pattern in dirs_to_remove + files_to_remove:
                for path in self.project_root.rglob(pattern):
                    if path.is_dir():
                        shutil.rmtree(path, ignore_errors=True)
                        print_info(f"删除目录: {path.relative_to(self.project_root)}")
                    else:
                        path.unlink(missing_ok=True)
                        print_info(f"删除文件: {path.relative_to(self.project_root)}")
            
            print_success("清理完成")
            return True
        except Exception as e:
            print_error(f"清理失败: {e}")
            return False
    
    def check_previous_installation(self) -> bool:
        """检查是否已安装"""
        required_files = [
            "netscope.py",
            "requirements.txt",
            "config/settings.json"
        ]
        
        existing_files = []
        for file in required_files:
            if (self.project_root / file).exists():
                existing_files.append(file)
        
        if existing_files:
            print_warning("检测到已存在的安装文件:")
            for file in existing_files:
                print(f"  - {file}")
            
            if not self.args.force:
                print("\n如果继续安装，这些文件可能会被覆盖。")
                if not get_user_confirmation("是否继续?", default=False):
                    return False
        
        return True
    
    def install(self) -> bool:
        """执行安装"""
        # 显示横幅
        self.show_banner()
        
        # 检查参数
        if self.args.uninstall:
            return self.uninstall()
        
        if self.args.clean:
            return self.clean_installation()
        
        # 检查已存在的安装
        if not self.check_previous_installation():
            return False
        
        # 系统检查
        if not self.checker.check_all():
            if not get_user_confirmation("系统检查发现问题，是否继续?", default=False):
                return False
        
        # 清理（如果指定）
        if self.args.force:
            self.clean_installation()
        
        # 创建目录结构
        if not self.config_manager.create_directory_structure():
            return False
        
        # 安装依赖
        if not self.args.no_deps:
            dep_manager = DependencyManager(
                install_optional=self.args.optional or self.args.dev,
                install_dev=self.args.dev
            )
            
            # 升级pip
            if self.args.upgrade or self.args.force:
                dep_manager.upgrade_pip()
            
            # 检查并安装依赖
            deps_to_install, installed_deps = dep_manager.check_installed_dependencies()
            
            if self.args.force:
                deps_to_install.extend(installed_deps)
            
            if deps_to_install:
                if not dep_manager.install_dependencies(deps_to_install):
                    if not get_user_confirmation("依赖安装失败，是否继续?", default=False):
                        return False
            else:
                print_success("所有依赖已是最新")
        
        # 创建配置文件
        if not self.config_manager.create_default_config():
            return False
        
        # 创建文档
        if not self.config_manager.create_documentation():
            return False
        
        # 创建脚本文件
        if not self.config_manager.create_example_scripts():
            return False
        
        # 创建requirements.txt
        if not self.config_manager.create_requirements_file():
            return False
        
        # 创建.gitignore
        if not self.config_manager.create_gitignore():
            return False
        
        # 安装完成
        self.show_success_message()
        return True
    
    def uninstall(self) -> bool:
        """卸载程序"""
        print_header("卸载 NetScope")
        
        if not get_user_confirmation("确定要卸载吗?", default=False):
            return False
        
        # 运行卸载脚本
        uninstall_script = self.project_root / "uninstall.py"
        if uninstall_script.exists():
            print_info("运行卸载脚本...")
            os.system(f'python "{uninstall_script}"')
        else:
            print_info("手动卸载...")
            # 这里可以添加手动卸载逻辑
        
        return True
    
    def show_success_message(self):
        """显示安装成功信息"""
        print_header("安装完成!")
        
        print(f"{Colors.OKGREEN}{Colors.BOLD}🎉 恭喜! {PROJECT_NAME} 已成功安装。{Colors.ENDC}")
        print()
        
        # 使用说明
        print(f"{Colors.OKCYAN}{Colors.BOLD}使用说明:{Colors.ENDC}")
        print("1. 启动程序:")
        if os.name == 'nt':
            print(f"   {Colors.BOLD}netscope.py{Colors.ENDC} 或 {Colors.BOLD}python netscope.py{Colors.ENDC}")
        else:
            print(f"   {Colors.BOLD}sudo python3 netscope.py{Colors.ENDC}")
        
        print("\n2. 快速开始:")
        print("   - 启动后输入 '1' 开始监控")
        print("   - 输入 '3' 查看仪表板")
        print("   - 输入 '4' 查看网络设备")
        print("   - 输入 '0' 退出程序")
        
        print(f"\n{Colors.OKCYAN}{Colors.BOLD}目录结构:{Colors.ENDC}")
        print("  netscope.py         - 主程序")
        print("  start.py           - 启动脚本")
        print("  config/            - 配置文件")
        print("  captures/          - 捕获数据")
        print("  logs/              - 日志文件")
        print("  docs/              - 文档")
        print("  requirements.txt   - 依赖列表")
        
        print(f"\n{Colors.OKCYAN}{Colors.BOLD}配置文件:{Colors.ENDC}")
        print("  主配置: config/settings.json")
        print("  过滤器: config/filters.json")
        print("  白名单: config/whitelist.json")
        print("  黑名单: config/blacklist.json")
        
        print(f"\n{Colors.OKCYAN}{Colors.BOLD}文档:{Colors.ENDC}")
        print("  快速开始: docs/QUICKSTART.md")
        print("  安全指南: docs/SECURITY.md")
        
        print(f"\n{Colors.WARNING}{Colors.BOLD}重要提醒:{Colors.ENDC}")
        print("⚠ 本工具仅供合法的网络管理和学习使用")
        print("⚠ 遵守当地法律法规")
        print("⚠ 仅在授权范围内使用")
        
        print(f"\n{Colors.OKGREEN}感谢使用 {PROJECT_NAME}!{Colors.ENDC}")
        print()

def main():
    """主函数"""
    try:
        installer = Installer(None)
        args = installer.parse_arguments()
        installer.args = args
        
        success = installer.install()
        return 0 if success else 1
        
    except KeyboardInterrupt:
        print("\n\n安装被用户中断")
        return 130
    except Exception as e:
        print_error(f"安装过程中发生错误: {e}")
        import traceback
        traceback.print_exc()
        return 1

if __name__ == "__main__":
    sys.exit(main())