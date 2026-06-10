#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
日志分析工具 - Python安全工具项目
功能：分析Web服务器日志，提取访问统计和可疑行为
作者：luo-ri-luo
"""

import re
import sys
from collections import Counter, defaultdict
from datetime import datetime

class LogAnalyzer:
    """日志分析器类"""
    
    def __init__(self, log_file_path):
        """
        初始化日志分析器
        
        参数:
            log_file_path (str): 日志文件路径
        """
        self.log_file_path = log_file_path
        self.log_entries = []  # 存储所有日志条目
        self.stats = {
            'total_requests': 0,      # 总请求数
            'unique_ips': set(),       # 独立IP数
            'status_codes': Counter(), # 状态码统计
            'methods': Counter(),      # HTTP方法统计
            'paths': Counter(),        # 访问路径统计
            'ips': Counter(),          # IP访问次数统计
            'errors': [],              # 错误请求
            'warnings': [],            # 警告请求
            'suspicious': []           # 可疑请求
        }
    
    def parse_apache_log(self, line):
        """
        解析Apache访问日志的每一行
        标准Apache Combined Log Format:
        %h %l %u %t "%r" %>s %b "%{Referer}i" "%{User-agent}i"
        
        参数:
            line (str): 日志的一行
            
        返回:
            dict: 解析后的日志条目，如果解析失败返回None
        """
        # Apache日志正则表达式
        # 这个正则匹配标准的Apache CLF格式
        pattern = r'(\d+\.\d+\.\d+\.\d+)\s+'  # IP地址
        pattern += r'-\s+-\s+'                 # 日志名和用户名
        pattern += r'\[([^\]]+)\]\s+'          # 时间戳
        pattern += r'"([^"]+)"\s+'             # 请求行
        pattern += r'(\d+)\s+'                 # 状态码
        pattern += r'(\d+|-)'                  # 响应大小
        
        match = re.match(pattern, line)
        
        if not match:
            return None
        
        ip, timestamp, request, status, size = match.groups()
        
        # 解析HTTP方法、路径和协议
        # 格式通常是: GET /path HTTP/1.1
        request_parts = request.split()
        method = request_parts[0] if request_parts else "UNKNOWN"
        path = request_parts[1] if len(request_parts) > 1 else "/"
        
        return {
            'ip': ip,
            'timestamp': timestamp,
            'method': method,
            'path': path,
            'status': int(status),
            'size': size
        }
    
    def parse_nginx_log(self, line):
        """
        解析Nginx访问日志
        Nginx默认格式与Apache类似
        
        参数:
            line (str): 日志的一行
            
        返回:
            dict: 解析后的日志条目
        """
        # 尝试用Apache格式解析，大部分情况下通用
        return self.parse_apache_log(line)
    
    def load_logs(self):
        """加载并解析日志文件"""
        print(f"[*] 正在读取日志文件: {self.log_file_path}")
        
        try:
            with open(self.log_file_path, 'r', encoding='utf-8', errors='ignore') as f:
                for line_num, line in enumerate(f, 1):
                    line = line.strip()
                    if not line:
                        continue
                    
                    # 尝试解析为Apache或Nginx日志
                    entry = self.parse_apache_log(line) or self.parse_nginx_log(line)
                    
                    if entry:
                        entry['line_num'] = line_num
                        self.log_entries.append(entry)
            
            print(f"[+] 成功解析 {len(self.log_entries)} 条日志记录")
            
        except FileNotFoundError:
            print(f"[-] 错误：日志文件不存在: {self.log_file_path}")
            sys.exit(1)
        except Exception as e:
            print(f"[-] 读取日志文件出错: {e}")
            sys.exit(1)
    
    def analyze(self):
        """执行日志分析"""
        print("[*] 开始分析日志...\n")
        
        for entry in self.log_entries:
            # 统计总请求数
            self.stats['total_requests'] += 1
            
            # 记录独立IP
            self.stats['unique_ips'].add(entry['ip'])
            
            # 统计状态码
            self.stats['status_codes'][entry['status']] += 1
            
            # 统计HTTP方法
            self.stats['methods'][entry['method']] += 1
            
            # 统计访问路径
            self.stats['paths'][entry['path']] += 1
            
            # 统计IP访问次数
            self.stats['ips'][entry['ip']] += 1
            
            # 检测错误请求（4xx和5xx）
            if 400 <= entry['status'] < 500:
                self.stats['errors'].append(entry)
            elif 500 <= entry['status'] < 600:
                self.stats['errors'].append(entry)
            
            # 检测可疑行为
            self._check_suspicious(entry)
        
        # 将set转换为int用于显示
        self.stats['unique_ips'] = len(self.stats['unique_ips'])
    
    def _check_suspicious(self, entry):
        """
        检测可疑请求
        
        参数:
            entry (dict): 日志条目
        """
        path = entry['path'].lower()
        method = entry['method']
        
        # 1. 检测敏感路径扫描
        sensitive_paths = [
            '/admin', '/login', '/phpmyadmin', '/wp-admin',
            '/.env', '/config', '/backup', '/etc/passwd',
            '/wp-login.php', '/xmlrpc.php'
        ]
        
        for sensitive in sensitive_paths:
            if sensitive in path:
                self.stats['suspicious'].append({
                    'type': '敏感路径访问',
                    'entry': entry,
                    'description': f"访问敏感路径: {entry['path']}"
                })
                return
        
        # 2. 检测目录遍历攻击
        if '..' in path or '../' in path:
            self.stats['suspicious'].append({
                'type': '目录遍历尝试',
                'entry': entry,
                'description': f"可能的目录遍历攻击: {entry['path']}"
            })
            return
        
        # 3. 检测SQL注入尝试
        sql_patterns = ['union', 'select', 'insert', 'update', 'delete', 'drop', 'exec', 'script']
        for pattern in sql_patterns:
            if pattern in path:
                self.stats['suspicious'].append({
                    'type': 'SQL注入尝试',
                    'entry': entry,
                    'description': f"可能的SQL注入: {entry['path']}"
                })
                return
        
        # 4. 检测XSS尝试
        xss_patterns = ['<script', 'javascript:', 'onerror=', 'onload=']
        for pattern in xss_patterns:
            if pattern in path:
                self.stats['suspicious'].append({
                    'type': 'XSS尝试',
                    'entry': entry,
                    'description': f"可能的XSS攻击: {entry['path']}"
                })
                return
        
        # 5. 检测恶意文件访问
        malicious_ext = ['.php', '.asp', '.jsp', '.exe', '.sh', '.bat']
        if any(path.endswith(ext) for ext in malicious_ext):
            if entry['status'] == 200:  # 成功访问了可执行文件
                self.stats['suspicious'].append({
                    'type': '可执行文件访问',
                    'entry': entry,
                    'description': f"访问可执行文件: {entry['path']}"
                })
    
    def generate_report(self):
        """生成分析报告"""
        print("\n" + "="*60)
        print("                    日志分析报告")
        print("="*60)
        
        # 基本统计
        print("\n【基本统计】")
        print(f"  总请求数: {self.stats['total_requests']}")
        print(f"  独立IP数: {self.stats['unique_ips']}")
        print(f"  日均请求: {self.stats['total_requests']}")
        
        # HTTP方法统计
        print("\n【HTTP方法统计】")
        for method, count in self.stats['methods'].most_common(5):
            percentage = (count / self.stats['total_requests']) * 100
            print(f"  {method}: {count} ({percentage:.1f}%)")
        
        # 状态码统计
        print("\n【状态码分布】")
        for status, count in sorted(self.stats['status_codes'].items()):
            percentage = (count / self.stats['total_requests']) * 100
            if status == 200:
                desc = "成功"
            elif status == 301 or status == 302:
                desc = "重定向"
            elif status == 400:
                desc = "错误请求"
            elif status == 403:
                desc = "禁止访问"
            elif status == 404:
                desc = "未找到"
            elif status == 500:
                desc = "服务器错误"
            else:
                desc = ""
            print(f"  {status} {desc}: {count} ({percentage:.1f}%)")
        
        # Top 10 访问路径
        print("\n【Top 10 访问路径】")
        for path, count in self.stats['paths'].most_common(10):
            print(f"  {count:5d} 次 - {path}")
        
        # Top 10 活跃IP
        print("\n【Top 10 活跃IP】")
        for ip, count in self.stats['ips'].most_common(10):
            print(f"  {count:5d} 次 - {ip}")
        
        # 错误请求
        if self.stats['errors']:
            print(f"\n【错误请求】(共 {len(self.stats['errors'])} 条)")
            for error in self.stats['errors'][:10]:  # 只显示前10条
                print(f"  [{error['status']}] {error['ip']} -> {error['path']}")
        
        # 可疑行为
        if self.stats['suspicious']:
            print(f"\n【⚠️ 可疑行为检测】(共 {len(self.stats['suspicious'])} 条)")
            print("="*60)
            
            # 按类型分组显示
            by_type = defaultdict(list)
            for item in self.stats['suspicious']:
                by_type[item['type']].append(item)
            
            for type_name, items in by_type.items():
                print(f"\n  【{type_name}】{len(items)} 次")
                for item in items[:5]:  # 每类最多显示5条
                    entry = item['entry']
                    print(f"    {entry['ip']} -> {item['description']}")
        else:
            print("\n【⚠️ 可疑行为检测】未发现可疑行为")
        
        print("\n" + "="*60)
        print("报告生成完毕")
        print("="*60)

def main():
    """主函数"""
    print("="*60)
    print("       Python日志分析工具 - 网络安全学习项目")
    print("="*60)
    
    # 获取用户输入
    log_file = input("\n请输入日志文件路径: ").strip()
    
    if not log_file:
        print("[-] 错误：文件路径不能为空！")
        return
    
    # 创建分析器并执行分析
    analyzer = LogAnalyzer(log_file)
    analyzer.load_logs()
    analyzer.analyze()
    analyzer.generate_report()
    
    print("\n[*] 提示：这是基础版日志分析器，可以进一步扩展:")
    print("    - 添加更多攻击特征检测")
    print("    - 生成HTML格式报告")
    print("    - 支持更多日志格式")
    print("    - 添加时间范围过滤")
    print("    - 导出JSON/CSV格式\n")

if __name__ == "__main__":
    main()