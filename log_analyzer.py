# --- Load environment variables from .env file ---
from dotenv import load_dotenv  # pip install python-dotenv
import os

# This will automatically load variables defined in a .env file into the environment
load_dotenv()

# Example: Access your API key securely from the .env file
# api_key = os.getenv('API_KEY')
# (Replace 'API_KEY' with the actual variable name you use in your .env file)
#!/usr/bin/env python3
"""
Log Analysis & CTI Tool
Analyzes web server access logs and performs threat intelligence checks using VirusTotal API
and generates AI-powered insights using Google Gemini API.
"""

import os
import sys
import re
import json
import time
from pyparsing import line
import requests
from datetime import datetime
from collections import defaultdict, Counter
import google.generativeai as genai

class LogAnalyzer:
    def __init__(self, virustotal_api_key, gemini_api_key):
        """Initialize the log analyzer with API keys"""
        self.vt_api_key = virustotal_api_key
        self.gemini_api_key = gemini_api_key
        
        # Configure Gemini
        genai.configure(api_key=gemini_api_key)
        self.model = genai.GenerativeModel('gemini-2.5-pro')
        
        # Data storage
        self.parsed_logs = []
        self.ip_stats = defaultdict(lambda: {'total_requests': 0, 'error_4xx': 0, 'methods': [], 'status_codes': []})
        self.cti_results = {}
        self.suspicious_ips = []
        
        # Create reports directory
        self.reports_dir = "reports"
        os.makedirs(self.reports_dir, exist_ok=True)

        # Malicious activity detection
        self.dir_brute_force_ips = set()
        self.attack_pattern_logs = []
        self.high_freq_ips = set()

    def parse_log_line(self, line):
        try:
            parts = line.strip().split('\t')
            if len(parts) >= 3:
                json_part = parts[2].strip()
                # Quick sanity check: must start with { and end with }
                if not (json_part.startswith("{") and json_part.endswith("}")):
                    return None  # skip non-JSON lines
                log_data = json.loads(json_part)
                ip = log_data.get('remote_addr', '')
                timestamp = log_data.get('timestamp', '')
                method = log_data.get('method', '')
                status_code = int(log_data.get('status', 0))
                user_agent = log_data.get('user_agent', '')
                url = log_data.get('url', '')
                return {
                    'ip': ip,
                    'timestamp': timestamp,
                    'method': method,
                    'status_code': status_code,
                    'user_agent': user_agent,
                    'url': url
                }
            else:
                # Try fallback regex for Apache/Nginx common log format
                pattern = r'(\S+) \S+ \S+ \[(.*?)\] "(\S+) (.*?) .*?" (\d+) \S+(?: "(.*?)" "(.*?)")?'
                match = re.match(pattern, line.strip())
                if match:
                    ip = match.group(1)
                    timestamp = match.group(2)
                    method = match.group(3)
                    url = match.group(4)
                    status_code = int(match.group(5))
                    user_agent = match.group(7) if match.group(7) else ""
                    return {
                        'ip': ip,
                        'timestamp': timestamp,
                        'method': method,
                        'status_code': status_code,
                        'user_agent': user_agent,
                        'url': url
                    }
                return None  # skip if no match
        except json.JSONDecodeError:
            return None
        except Exception as e:
            print(f"Error parsing log line: {e}")
            return None
    def parse_log_file(self, log_file_path):
        """Parse the entire log file"""
        try:
            print(f"Parsing log file: {log_file_path}")
            with open(log_file_path, 'r') as file:
                for line_num, line in enumerate(file, 1):
                    parsed_line = self.parse_log_line(line)
                    if parsed_line:
                        self.parsed_logs.append(parsed_line)
                        
                        # Update IP statistics
                        ip = parsed_line['ip']
                        self.ip_stats[ip]['total_requests'] += 1
                        self.ip_stats[ip]['methods'].append(parsed_line['method'])
                        self.ip_stats[ip]['status_codes'].append(parsed_line['status_code'])
                        
                        # Count 4xx errors
                        if 400 <= parsed_line['status_code'] < 500:
                            self.ip_stats[ip]['error_4xx'] += 1
            
            print(f"Successfully parsed {len(self.parsed_logs)} log entries")
            print(f"Found {len(self.ip_stats)} unique IP addresses")
            
        except FileNotFoundError:
            print(f"Error: Log file '{log_file_path}' not found!")
            sys.exit(1)
        except Exception as e:
            print(f"Error reading log file: {e}")
            sys.exit(1)
    
    def check_virustotal(self, ip):
        """Check IP reputation using VirusTotal API"""
        url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
        headers = {
            "x-apikey": self.vt_api_key
        }
        
        try:
            print(f"Checking VirusTotal for IP: {ip}")
            response = requests.get(url, headers=headers, timeout=10)
            
            if response.status_code == 200:
                data = response.json()
                
                # Extract relevant information
                attributes = data.get('data', {}).get('attributes', {})
                last_analysis_stats = attributes.get('last_analysis_stats', {})
                
                result = {
                    'ip': ip,
                    'malicious_count': last_analysis_stats.get('malicious', 0),
                    'suspicious_count': last_analysis_stats.get('suspicious', 0),
                    'clean_count': last_analysis_stats.get('harmless', 0),
                    'total_engines': sum(last_analysis_stats.values()),
                    'country': attributes.get('country', 'Unknown'),
                    'as_owner': attributes.get('as_owner', 'Unknown'),
                    'reputation': attributes.get('reputation', 0)
                }
                
                return result
                
            elif response.status_code == 404:
                print(f"IP {ip} not found in VirusTotal database")
                return {'ip': ip, 'error': 'Not found in database'}
            else:
                print(f"VirusTotal API error for {ip}: {response.status_code}")
                return {'ip': ip, 'error': f'API error: {response.status_code}'}
                
        except requests.exceptions.RequestException as e:
            print(f"Network error checking VirusTotal for {ip}: {e}")
            return {'ip': ip, 'error': f'Network error: {str(e)}'}
        except Exception as e:
            print(f"Error checking VirusTotal for {ip}: {e}")
            return {'ip': ip, 'error': f'Unexpected error: {str(e)}'}
    
    def is_suspicious_ip(self, cti_result):
        """Determine if an IP is suspicious based on CTI results"""
        if 'error' in cti_result:
            return False
        
        malicious_count = cti_result.get('malicious_count', 0)
        suspicious_count = cti_result.get('suspicious_count', 0)
        reputation = cti_result.get('reputation', 0)
        
        # Consider IP suspicious if:
        # - At least 2 engines flagged it as malicious
        # - At least 5 engines flagged it as suspicious
        # - Reputation score is negative
        return (malicious_count >= 2 or suspicious_count >= 5 or reputation < -50)
    
    def analyze_user_agent(self, user_agent):
        """Check for malicious user agents (bonus feature)"""
        malicious_agents = [
            'sqlmap', 'nmap', 'hydra', 'nikto', 'dirb', 'gobuster',
            'burpsuite', 'zap', 'w3af', 'acunetix', 'nessus'
        ]
        
        if user_agent:
            user_agent_lower = user_agent.lower()
            for agent in malicious_agents:
                if agent in user_agent_lower:
                    return True, agent
        return False, None
    
    def perform_cti_analysis(self):
        """Perform CTI analysis on all unique IPs"""
        unique_ips = list(self.ip_stats.keys())
        print(f"\nStarting CTI analysis for {len(unique_ips)} unique IPs...")
        
        for i, ip in enumerate(unique_ips):
            print(f"Progress: {i+1}/{len(unique_ips)} IPs")
            
            # Skip private/local IPs
            if self.is_private_ip(ip):
                print(f"Skipping private IP: {ip}")
                continue
            
            cti_result = self.check_virustotal(ip)
            self.cti_results[ip] = cti_result
            
            # Check if IP is suspicious
            if self.is_suspicious_ip(cti_result):
                self.suspicious_ips.append(ip)
                print(f"⚠️  Suspicious IP detected: {ip}")
            
            # Rate limiting for VirusTotal (4 requests per minute for free tier)
            time.sleep(15)  # Wait 15 seconds between requests
    
    def is_private_ip(self, ip):
        """Check if IP is private/local"""
        private_ranges = [
            r'^192\.168\.',
            r'^10\.',
            r'^172\.(1[6-9]|2[0-9]|3[0-1])\.',
            r'^127\.',
            r'^169\.254\.',
            r'^::1$',
            r'^localhost$'
        ]
        
        for pattern in private_ranges:
            if re.match(pattern, ip):
                return True
        return False
    
    def generate_ai_insight(self, ip_data):
        """Generate AI-powered insights using Gemini"""
        try:
            cti_data = self.cti_results.get(ip_data['ip'], {})
            stats = self.ip_stats[ip_data['ip']]
            
            prompt = f"""
            As a cybersecurity analyst, please provide a brief, plain-English explanation of this threat for a non-technical person:

            IP Address: {ip_data['ip']}
            Country: {cti_data.get('country', 'Unknown')}
            Malicious detections: {cti_data.get('malicious_count', 0)} out of {cti_data.get('total_engines', 0)} security engines
            Total requests: {stats['total_requests']}
            Error requests (4xx): {stats['error_4xx']}
            AS Owner: {cti_data.get('as_owner', 'Unknown')}

            Provide a single, clear sentence explaining what this means and the potential risk level.
            """
            
            response = self.model.generate_content(prompt)
            return response.text.strip()
            
        except Exception as e:
            print(f"Error generating AI insight: {e}")
            return "AI analysis unavailable due to technical error."
    
    def generate_advanced_ai_analysis(self):
        """Generate advanced AI analysis of overall log patterns (bonus feature)"""
        try:
            # Calculate overall statistics
            total_requests = len(self.parsed_logs)
            total_4xx = sum(1 for log in self.parsed_logs if 400 <= log['status_code'] < 500)
            total_5xx = sum(1 for log in self.parsed_logs if 500 <= log['status_code'] < 600)
            unique_ips = len(self.ip_stats)
            
            # Most common status codes
            status_codes = Counter(log['status_code'] for log in self.parsed_logs)
            top_status_codes = status_codes.most_common(5)
            
            # Most active IPs
            top_ips = sorted(self.ip_stats.items(), key=lambda x: x[1]['total_requests'], reverse=True)[:5]
            
            prompt = f"""
            As a cybersecurity analyst, analyze these web server log statistics and identify any anomalous patterns that could indicate a coordinated attack:
            not extra word only about analyze
            Overall Statistics:
            - Total requests: {total_requests}
            - Unique IP addresses: {unique_ips}
            - 4xx errors: {total_4xx} ({total_4xx/total_requests*100:.1f}%)
            - 5xx errors: {total_5xx} ({total_5xx/total_requests*100:.1f}%)
            
            Top Status Codes: {top_status_codes}
            
            Most Active IPs:
            {chr(10).join([f"- {ip}: {stats['total_requests']} requests ({stats['error_4xx']} errors)" for ip, stats in top_ips])}
            
            Suspicious IPs detected: {len(self.suspicious_ips)}
            
            Please identify any patterns that could indicate:
            1. Coordinated attacks (multiple IPs with similar behavior)
            2. Scanning activities (high 4xx error rates)
            3. DDoS attempts (unusual request volumes)
            4. Any other security concerns
            
            Provide a concise analysis in 2-3 sentences.
            """
            
            response = self.model.generate_content(prompt)
            return response.text.strip()
            
        except Exception as e:
            print(f"Error generating advanced AI analysis: {e}")
            return "Advanced AI analysis unavailable due to technical error."
    
    def generate_report(self):
        """Generate comprehensive security report"""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        report_filename = f"{self.reports_dir}/security_analysis_report_{timestamp}.md"
        
        try:
            with open(report_filename, 'w') as f:
                f.write("# Security Analysis Report\n\n")
                f.write(f"**Generated:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n")
                
                # Executive Summary
                f.write("## Executive Summary\n\n")
                f.write(f"- **Total log entries analyzed:** {len(self.parsed_logs)}\n")
                f.write(f"- **Unique IP addresses:** {len(self.ip_stats)}\n")
                f.write(f"- **Suspicious IPs identified:** {len(self.suspicious_ips)}\n")
                f.write(f"- **Total 4xx errors:** {sum(stats['error_4xx'] for stats in self.ip_stats.values())}\n\n")
                
                # Advanced AI Analysis (Bonus)
                f.write("## Advanced Threat Analysis\n\n")
                ai_analysis = self.generate_advanced_ai_analysis()
                f.write(f"{ai_analysis}\n\n")
                
                # Suspicious IP Details
                if self.suspicious_ips:
                    f.write("## Suspicious IP Addresses\n\n")
                    
                    for ip in self.suspicious_ips:
                        f.write(f"### IP Address: {ip}\n\n")
                        
                        # CTI Data
                        cti_data = self.cti_results.get(ip, {})
                        if 'error' not in cti_data:
                            f.write("**Threat Intelligence:**\n")
                            f.write(f"- Malicious detections: {cti_data.get('malicious_count', 0)}/{cti_data.get('total_engines', 0)} engines\n")
                            f.write(f"- Suspicious detections: {cti_data.get('suspicious_count', 0)}/{cti_data.get('total_engines', 0)} engines\n")
                            f.write(f"- Country: {cti_data.get('country', 'Unknown')}\n")
                            f.write(f"- AS Owner: {cti_data.get('as_owner', 'Unknown')}\n")
                            f.write(f"- Reputation Score: {cti_data.get('reputation', 0)}\n\n")
                        
                        # Statistics
                        stats = self.ip_stats[ip]
                        f.write("**Activity Statistics:**\n")
                        f.write(f"- Total requests: {stats['total_requests']}\n")
                        f.write(f"- 4xx errors: {stats['error_4xx']}\n")
                        f.write(f"- Error rate: {stats['error_4xx']/stats['total_requests']*100:.1f}%\n\n")
                        
                        # Check for malicious user agents (Bonus)
                        malicious_ua_found = False
                        for log in self.parsed_logs:
                            if log['ip'] == ip:
                                is_malicious, agent = self.analyze_user_agent(log['user_agent'])
                                if is_malicious:
                                    f.write(f"⚠️  **Malicious User-Agent detected:** {agent}\n\n")
                                    malicious_ua_found = True
                                    break
                        
                        # AI Analysis
                        f.write("**AI Analysis:**\n")
                        ai_insight = self.generate_ai_insight({'ip': ip})
                        f.write(f"{ai_insight}\n\n")
                        
                        f.write("---\n\n")
                
                else:
                    f.write("## Suspicious IP Addresses\n\n")
                    f.write("No suspicious IP addresses detected based on current criteria.\n\n")
                
                # Top Active IPs (for reference)
                f.write("## Most Active IP Addresses\n\n")
                top_ips = sorted(self.ip_stats.items(), key=lambda x: x[1]['total_requests'], reverse=True)[:10]
                
                for i, (ip, stats) in enumerate(top_ips, 1):
                    f.write(f"{i}. **{ip}** - {stats['total_requests']} requests ({stats['error_4xx']} errors)\n")
                
                f.write("\n---\n")
                f.write("*Report generated by Log Analysis & CTI Tool*\n")
            
            print(f"\n✅ Report generated successfully: {report_filename}")
            return report_filename
            
        except Exception as e:
            print(f"Error generating report: {e}")
            return None

def main():
    """Main function"""
    # Check command line arguments
    if len(sys.argv) != 2:
        print("Usage: python log_analyzer.py <log_file_path>")
        print("Example: python log_analyzer.py access.log")
        sys.exit(1)
    
    log_file_path = sys.argv[1]
    
    # API Keys (you need to set these)
    VIRUSTOTAL_API_KEY = os.getenv('VIRUSTOTAL_API_KEY')
    GEMINI_API_KEY = os.getenv('GEMINI_API_KEY')
    
    if not VIRUSTOTAL_API_KEY:
        print("Error: VIRUSTOTAL_API_KEY environment variable not set!")
        print("Get your free API key from: https://www.virustotal.com/gui/join-us")
        sys.exit(1)
    
    if not GEMINI_API_KEY:
        print("Error: GEMINI_API_KEY environment variable not set!")
        print("Get your free API key from: https://ai.google.dev/")
        sys.exit(1)
    
    # Initialize analyzer
    print("🔍 Starting Log Analysis & CTI Tool...")
    analyzer = LogAnalyzer(VIRUSTOTAL_API_KEY, GEMINI_API_KEY)
    
    # Parse log file
    analyzer.parse_log_file(log_file_path)
    
    # Perform CTI analysis
    analyzer.perform_cti_analysis()
    
    # Generate report
    report_file = analyzer.generate_report()
    
    print("\n" + "="*50)
    print("📊 ANALYSIS COMPLETE")
    print("="*50)
    print(f"Suspicious IPs found: {len(analyzer.suspicious_ips)}")
    if analyzer.suspicious_ips:
        print("Suspicious IPs:", ", ".join(analyzer.suspicious_ips))
    print(f"Report saved to: {report_file}")
    print("="*50)

if __name__ == "__main__":
    main()
