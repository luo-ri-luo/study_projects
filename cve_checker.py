#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
CVE查询工具 - Python安全工具项目
功能：查询已知漏洞编号的安全信息
作者：luo-ri-luo
"""

import requests
import sys
import json
from datetime import datetime

class CVEChecker:
    """CVE查询器类"""
    
    # NVD (National Vulnerability Database) API 地址
    # 这是美国国家漏洞数据库，提供免费的CVE数据API
    NVD_API_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    
    def __init__(self):
        """初始化CVE查询器"""
        self.session = requests.Session()
        # 设置请求头，模拟浏览器访问
        self.session.headers.update({
            'User-Agent': 'Python-CVE-Checker/1.0 (Educational Purpose)',
            'Accept': 'application/json'
        })
    
    def search_by_cve_id(self, cve_id):
        """
        通过CVE编号查询漏洞详情
        
        参数:
            cve_id (str): CVE编号，格式如 CVE-2021-44228
            
        返回:
            dict: 漏洞详情字典
        """
        print(f"\n[*] 正在查询: {cve_id}")
        
        # CVE编号格式验证
        # 标准格式: CVE-年份-数字
        if not cve_id.upper().startswith('CVE-'):
            cve_id = cve_id.upper()
        
        # 移除可能存在的空格
        cve_id = cve_id.strip()
        
        try:
            # 调用NVD API查询
            # 使用关键字查询方式
            params = {
                'keywordSearch': cve_id,
                'resultsPerPage': 5
            }
            
            response = self.session.get(
                self.NVD_API_BASE,
                params=params,
                timeout=30  # 超时30秒
            )
            
            # 检查响应状态
            if response.status_code == 200:
                data = response.json()
                return self._parse_nvd_response(data, cve_id)
            elif response.status_code == 403:
                print("[-] API访问频率限制，请稍后再试")
                return None
            else:
                print(f"[-] API返回错误: {response.status_code}")
                return None
                
        except requests.exceptions.Timeout:
            print("[-] 请求超时，请检查网络连接")
        except requests.exceptions.ConnectionError:
            print("[-] 连接失败，请检查网络")
        except Exception as e:
            print(f"[-] 查询出错: {e}")
        
        return None
    
    def search_by_keyword(self, keyword, limit=10):
        """
        通过关键字搜索漏洞
        
        参数:
            keyword (str): 搜索关键字，如软件名称、厂商名
            limit (int): 返回结果数量限制
            
        返回:
            list: 漏洞列表
        """
        print(f"\n[*] 正在搜索: {keyword}")
        
        try:
            params = {
                'keywordSearch': keyword,
                'resultsPerPage': limit
            }
            
            response = self.session.get(
                self.NVD_API_BASE,
                params=params,
                timeout=30
            )
            
            if response.status_code == 200:
                data = response.json()
                return self._parse_nvd_response(data, keyword)
            else:
                print(f"[-] API返回错误: {response.status_code}")
                return None
                
        except Exception as e:
            print(f"[-] 搜索出错: {e}")
        
        return None
    
    def _parse_nvd_response(self, data, search_term):
        """
        解析NVD API返回的数据
        
        参数:
            data (dict): API返回的JSON数据
            search_term (str): 搜索关键词
            
        返回:
            dict/list: 解析后的结果
        """
        results = []
        
        # 获取漏洞列表
        vulnerabilities = data.get('vulnerabilities', [])
        
        if not vulnerabilities:
            print(f"[-] 未找到与 '{search_term}' 相关的漏洞")
            return None
        
        print(f"[+] 找到 {len(vulnerabilities)} 条相关漏洞\n")
        
        for vuln in vulnerabilities:
            # 获取CVE信息
            cve = vuln.get('cve', {})
            
            # 提取CVE编号
            cve_id = cve.get('id', 'N/A')
            
            # 提取描述（可能有多个描述，取第一个英文描述）
            descriptions = cve.get('descriptions', [])
            description = "N/A"
            for desc in descriptions:
                if desc.get('lang') == 'en':
                    description = desc.get('value', 'N/A')
                    break
            
            # 提取严重等级 (CVSS)
            metrics = cve.get('metrics', {})
            
            # 尝试获取CVSS 3.1评分
            cvss_v31 = metrics.get('cvssMetricV31', [])
            cvss_v30 = metrics.get('cvssMetricV30', [])
            cvss_v2 = metrics.get('cvssMetricV2', [])
            
            severity = "N/A"
            score = "N/A"
            
            if cvss_v31:
                cvss_data = cvss_v31[0].get('cvssData', {})
                score = cvss_data.get('baseScore', 'N/A')
                severity = cvss_data.get('baseSeverity', 'N/A')
            elif cvss_v30:
                cvss_data = cvss_v30[0].get('cvssData', {})
                score = cvss_data.get('baseScore', 'N/A')
                severity = cvss_data.get('baseSeverity', 'N/A')
            elif cvss_v2:
                cvss_data = cvss_v2[0].get('cvssData', {})
                score = cvss_data.get('baseScore', 'N/A')
            
            # 提取已知漏洞利用 (KEV)
            # CISA已知被利用的漏洞目录
            cisa_kev = cve.get('cisaExploitAdd', 'N/A')
            
            # 提取发布日期
            published = cve.get('published', 'N/A')
            if published != 'N/A':
                published = published[:10]  # 只取日期部分
            
            # 提取最后修改日期
            last_modified = cve.get('lastModified', 'N/A')
            if last_modified != 'N/A':
                last_modified = last_modified[:10]
            
            # 提取参考资料
            references = cve.get('references', [])
            ref_urls = [ref.get('url') for ref in references[:3]]  # 只取前3个
            
            # 构建结果字典
            result = {
                'cve_id': cve_id,
                'description': description,
                'severity': severity,
                'score': score,
                'published': published,
                'last_modified': last_modified,
                'is_exploited': cisa_kev != 'N/A',
                'references': ref_urls
            }
            
            results.append(result)
        
        return results
    
    def display_results(self, results):
        """
        显示查询结果
        
        参数:
            results (list): 漏洞列表
        """
        if not results:
            return
        
        print("="*70)
        print("                         CVE 查询结果")
        print("="*70)
        
        for i, vuln in enumerate(results, 1):
            print(f"\n【{i}】{vuln['cve_id']}")
            print("-"*70)
            
            # 严重程度用颜色标识（这里用符号）
            severity_icon = ""
            if vuln['severity'] == 'CRITICAL':
                severity_icon = "🔴"
            elif vuln['severity'] == 'HIGH':
                severity_icon = "🟠"
            elif vuln['severity'] == 'MEDIUM':
                severity_icon = "🟡"
            elif vuln['severity'] == 'LOW':
                severity_icon = "🟢"
            
            print(f"  严重程度: {severity_icon} {vuln['severity']} (CVSS: {vuln['score']})")
            print(f"  发布日期: {vuln['published']}")
            print(f"  更新日期: {vuln['last_modified']}")
            
            # 是否被主动利用
            if vuln['is_exploited']:
                print(f"  ⚠️ CISA已知的主动利用漏洞!")
            
            # 漏洞描述
            desc = vuln['description']
            if len(desc) > 200:
                desc = desc[:200] + "..."
            print(f"\n  描述: {desc}")
            
            # 参考链接
            if vuln['references']:
                print(f"\n  参考链接:")
                for url in vuln['references']:
                    print(f"    - {url}")
        
        print("\n" + "="*70)

def main():
    """主函数"""
    print("="*60)
    print("       Python CVE查询工具 - 网络安全学习项目")
    print("="*60)
    print("\n功能说明:")
    print("  1. 查询指定CVE编号的漏洞详情")
    print("  2. 通过关键字搜索相关漏洞")
    print("\n使用示例:")
    print("  CVE-2021-44228 (Log4j漏洞)")
    print("  CVE-2017-0144 (永恒之蓝)")
    print("  CVE-2019-0708 (BlueKeep)")
    print("="*60)
    
    checker = CVEChecker()
    
    while True:
        print("\n请选择查询方式:")
        print("  1. 通过CVE编号查询")
        print("  2. 通过关键字搜索")
        print("  3. 退出")
        
        choice = input("\n请输入选项 (1/2/3): ").strip()
        
        if choice == '3':
            print("\n[*] 感谢使用！")
            break
        
        if choice == '1':
            cve_id = input("请输入CVE编号 (如 CVE-2021-44228): ").strip()
            if cve_id:
                results = checker.search_by_cve_id(cve_id)
                if results:
                    checker.display_results(results)
        
        elif choice == '2':
            keyword = input("请输入搜索关键字 (如 nginx, apache): ").strip()
            if keyword:
                results = checker.search_by_keyword(keyword)
                if results:
                    checker.display_results(results)
        
        else:
            print("[-] 无效选项，请重新选择")
    
    print("\n[*] 提示：")
    print("    - CVE数据来源于NVD (美国国家漏洞数据库)")
    print("    - 可以访问 https://nvd.nist.gov/ 查看完整信息")
    print("    - CVSS评分: 9.0-10.0=严重, 7.0-8.9=高危, 4.0-6.9=中危, 0-3.9=低危\n")

if __name__ == "__main__":
    main()