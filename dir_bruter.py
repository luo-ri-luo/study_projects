#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
目录爆破工具 - Python安全工具项目
功能：暴力枚举Web服务器的目录和文件
作者：luo-ri-luo
"""

import requests
import sys
from urllib.parse import urljoin
from concurrent.futures import ThreadPoolExecutor

class DirectoryBruter:
    """目录爆破器类"""
    
    def __init__(self, target_url, wordlist_path=None, threads=10):
        """
        初始化目录爆破器
        
        参数:
            target_url (str): 目标网站URL，格式：http://example.com
            wordlist_path (str): 字典文件路径，如果为None则使用内置小字典
            threads (int): 线程数，默认10
        """
        self.target_url = target_url
        self.wordlist_path = wordlist_path
        self.threads = threads
        self.found_paths = []  # 存储发现的路径
        
        # 内置的小字典，包含常见的Web目录和文件
        self.default_wordlist = [
            # 常见管理后台路径
            "admin", "administrator", "login", "admin/login",
            "dashboard", "cpanel", "webadmin",
            
            # 常见的配置文件路径
            "config", "configuration", "settings",
            ".env", "config.php", "config.xml",
            
            # 备份文件
            "backup", "backups", "backup.zip", "backup.tar",
            "www.zip", "www.rar", "site.zip",
            
            # 常见的Web文件
            "index.html", "index.php", "default.html",
            "robots.txt", "sitemap.xml", "crossdomain.xml",
            
            # API相关
            "api", "api-docs", "swagger", "v1", "v2",
            
            # 版本控制
            ".git", ".git/config", ".git/HEAD",
            ".svn", ".svn/entries",
            
            # 数据库文件
            "database.sql", "db.sql", "dump.sql",
            
            # 上传目录
            "upload", "uploads", "files", "images",
            "assets", "static", "media",
            
            # 其他常见路径
            "test", "debug", "backup.old",
            "wp-admin", "wordpress", "wp-login.php",
            "phpmyadmin", "mysql", "admin.php"
        ]
    
    def load_wordlist(self):
        """
        加载字典文件
        
        返回:
            list: 路径列表
        """
        if self.wordlist_path:
            try:
                # 读取用户提供的字典文件
                with open(self.wordlist_path, 'r', encoding='utf-8') as f:
                    wordlist = [line.strip() for line in f if line.strip()]
                print(f"[*] 从文件加载了 {len(wordlist)} 个路径")
                return wordlist
            except FileNotFoundError:
                print(f"[-] 字典文件不存在: {self.wordlist_path}")
                print("[*] 使用内置字典")
            except Exception as e:
                print(f"[-] 读取字典文件出错: {e}")
                print("[*] 使用内置字典")
        
        print(f"[*] 使用内置字典，共 {len(self.default_wordlist)} 个路径")
        return self.default_wordlist
    
    def check_path(self, path):
        """
        检查单个路径是否存在
        
        参数:
            path (str): 要检查的路径
            
        返回:
            dict: 包含路径和状态的信息
        """
        # 确保URL格式正确，拼接完整URL
        # urljoin会自动处理路径拼接
        url = urljoin(self.target_url, path)
        
        try:
            # 发送HTTP请求
            # allow_redirects=False: 不跟随重定向
            response = requests.get(
                url, 
                timeout=5,  # 超时时间5秒
                allow_redirects=False,
                headers={
                    # 模拟浏览器User-Agent
                    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
                },
                verify=False  # 不验证SSL证书
            )
            
            # 判断路径是否存在
            # 常见判断依据：状态码200-299表示存在
            # 有些路径可能返回301/302重定向，也视为存在
            if response.status_code in [200, 301, 302, 403]:
                return {
                    'path': path,
                    'url': url,
                    'status_code': response.status_code,
                    'exists': True
                }
            else:
                return {
                    'path': path,
                    'url': url,
                    'status_code': response.status_code,
                    'exists': False
                }
                
        except requests.exceptions.Timeout:
            # 请求超时
            return {'path': path, 'url': url, 'status_code': 0, 'exists': False}
        except requests.exceptions.ConnectionError:
            # 连接错误（服务器拒绝连接，可能端口没开）
            return {'path': path, 'url': url, 'status_code': 0, 'exists': False}
        except Exception as e:
            # 其他错误
            return {'path': path, 'url': url, 'status_code': 0, 'exists': False}
    
    def brute(self):
        """执行目录爆破"""
        # 加载字典
        wordlist = self.load_wordlist()
        
        print(f"\n[*] 开始爆破目标: {self.target_url}")
        print(f"[*] 使用 {self.threads} 个线程")
        print(f"[*] 正在测试 {len(wordlist)} 个路径...\n")
        
        # 使用线程池进行并发爆破
        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            # 提交所有任务
            results = list(executor.map(self.check_path, wordlist))
        
        # 统计结果
        print("\n" + "="*60)
        print("[*] 爆破完成！发现以下存在的路径:")
        print("="*60)
        
        for result in results:
            if result['exists']:
                status = result['status_code']
                if status == 200:
                    print(f"[+] {result['path']} (状态码: {status})")
                elif status == 301:
                    print(f"[→] {result['path']} (301重定向)")
                elif status == 302:
                    print(f"[→] {result['path']} (302重定向)")
                elif status == 403:
                    print(f"[!] {result['path']} (403禁止访问，可能有东西)")
                else:
                    print(f"[?] {result['path']} (状态码: {status})")
                self.found_paths.append(result)
        
        if not self.found_paths:
            print("[-] 未发现任何路径")
        
        print("\n" + "="*60)
        print(f"[*] 共发现 {len(self.found_paths)} 个路径")
        
        return self.found_paths

def main():
    """主函数"""
    print("="*60)
    print("       Python目录爆破工具 - 网络安全学习项目")
    print("="*60)
    
    # 获取用户输入
    target_url = input("\n请输入目标URL（格式: http://example.com）: ").strip()
    
    if not target_url:
        print("[-] 错误：URL不能为空！")
        return
    
    # 确保URL格式正确
    if not target_url.startswith(('http://', 'https://')):
        target_url = 'http://' + target_url
    
    # 可选：指定字典文件
    wordlist_path = input("请输入字典文件路径（直接回车使用内置字典）: ").strip()
    wordlist_path = wordlist_path if wordlist_path else None
    
    # 可选：指定线程数
    try:
        threads = input("请输入线程数（直接回车默认10）: ").strip()
        threads = int(threads) if threads else 10
    except ValueError:
        threads = 10
    
    # 创建爆破器实例并执行
    bruter = DirectoryBruter(target_url, wordlist_path, threads)
    bruter.brute()
    
    print("\n[*] 提示: 发现的管理后台和配置目录需要进一步手动测试")
    print("[*] 提示: robots.txt和.svn/.git可能包含敏感信息\n")

if __name__ == "__main__":
    main()