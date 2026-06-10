#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
端口扫描器 - Python安全工具项目
功能：扫描指定主机的开放端口
作者：luo_ri_luo
"""

import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor

class PortScanner:
    """端口扫描器类"""
    
    def __init__(self, target, start_port=1, end_port=1024, threads=50):
        """
        初始化扫描器
        
        参数:
            target (str): 目标主机IP或域名
            start_port (int): 起始端口，默认1
            end_port (int): 结束端口，默认1024
            threads (int): 线程数量，默认50
        """
        self.target = target  # 目标主机
        self.start_port = start_port  # 起始端口
        self.end_port = end_port  # 结束端口
        self.threads = threads  # 线程数
        self.open_ports = []  # 存储开放的端口列表
    
    def scan_port(self, port):
        """
        扫描单个端口
        
        参数:
            port (int): 要扫描的端口号
            
        返回:
            int: 开放的端口号，如果端口关闭则返回None
        """
        try:
            # 创建一个Socket对象
            # socket.AF_INET: 使用IPv4协议
            # socket.SOCK_STREAM: 使用TCP协议
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            
            # 设置超时时间为1秒，避免长时间等待
            sock.settimeout(1)
            
            # 尝试连接目标主机的指定端口
            # connect_ex返回0表示连接成功，非0表示连接失败
            result = sock.connect_ex((self.target, port))
            
            # 如果连接成功（返回0），说明端口开放
            if result == 0:
                print(f"[+] 端口 {port} 开放")
                return port
            
            # 关闭Socket连接
            sock.close()
            
        except socket.gaierror:
            # 主机名解析失败（域名错误）
            print(f"[-] 无法解析主机名: {self.target}")
            sys.exit(1)
        except socket.error:
            # 其他Socket错误
            pass
        except Exception as e:
            # 捕获其他异常
            print(f"[-] 扫描端口 {port} 时出错: {e}")
        
        return None
    
    def scan(self):
        """执行端口扫描"""
        print(f"\n[*] 开始扫描 {self.target} 的端口 {self.start_port}-{self.end_port}")
        print(f"[*] 使用 {self.threads} 个线程并发扫描")
        print(f"[*] 请耐心等待...\n")
        
        start_time = time.time()  # 记录开始时间
        
        # 使用线程池进行并发扫描
        # ThreadPoolExecutor可以创建一个线程池，提高扫描速度
        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            # 创建端口列表
            ports = range(self.start_port, self.end_port + 1)
            
            # 提交扫描任务到线程池
            # map函数会将scan_port方法应用到所有端口上
            results = executor.map(self.scan_port, ports)
            
            # 收集开放的端口
            self.open_ports = [port for port in results if port is not None]
        
        end_time = time.time()  # 记录结束时间
        scan_time = end_time - start_time  # 计算扫描耗时
        
        # 打印扫描结果
        print(f"\n[*] 扫描完成！耗时: {scan_time:.2f} 秒")
        print(f"[*] 共发现 {len(self.open_ports)} 个开放端口:")
        
        if self.open_ports:
            for port in sorted(self.open_ports):
                print(f"    - 端口 {port}")
        else:
            print("    未发现开放端口")
        
        return self.open_ports

def main():
    """主函数"""
    print("="*60)
    print("       Python端口扫描器 - 网络安全学习项目")
    print("="*60)
    
    # 获取用户输入
    target = input("\n请输入目标IP或域名: ").strip()
    
    if not target:
        print("[-] 错误：目标不能为空！")
        return
    
    # 获取端口范围
    try:
        start_port = input("请输入起始端口（默认1）: ").strip()
        start_port = int(start_port) if start_port else 1
        
        end_port = input("请输入结束端口（默认1024）: ").strip()
        end_port = int(end_port) if end_port else 1024
        
        if start_port < 1 or end_port > 65535:
            print("[-] 错误：端口范围必须在1-65535之间！")
            return
        
        if start_port > end_port:
            print("[-] 错误：起始端口不能大于结束端口！")
            return
            
    except ValueError:
        print("[-] 错误：请输入有效的端口号！")
        return
    
    # 获取线程数
    try:
        threads = input("请输入线程数（默认50）: ").strip()
        threads = int(threads) if threads else 50
        
        if threads < 1:
            print("[-] 错误：线程数必须大于0！")
            return
            
    except ValueError:
        print("[-] 错误：请输入有效的线程数！")
        return
    
    # 创建扫描器实例并执行扫描
    scanner = PortScanner(target, start_port, end_port, threads)
    scanner.scan()
    
    print("\n" + "="*60)

if __name__ == "__main__":
    main()