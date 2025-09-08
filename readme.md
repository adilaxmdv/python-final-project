# Log Analysis & CTI Tool

A Python-based tool that automates the analysis of web server access logs to identify, enrich, and report on potential security threats using VirusTotal API and Google Gemini AI.

## Features

### Minimum Requirements ✅
- **Log Parsing**: Parses web server access logs and extracts IP addresses, timestamps, HTTP methods, and status codes
- **Threat Intelligence**: Uses VirusTotal API for IP reputation checking
- **Statistical Analysis**: Analyzes suspicious IPs for request patterns and error rates
- **AI Integration**: Uses Google Gemini to generate plain-English threat explanations
- **Error Handling**: Graceful handling of file errors, network issues, and malformed log entries
- **Report Generation**: Creates detailed security reports in Markdown format

### Bonus Features ✅
- **Advanced AI Analysis**: Uses AI to detect coordinated attacks and anomalous patterns
- **Advanced Reporting**: Generates reports in Markdown format with organized structure
- **Command Line Interface**: Accepts log file path as command line argument
- **Automated Directory Creation**: Creates reports/ directory automatically
- **Malicious User-Agent Detection**: Identifies suspicious user agents (sqlmap, nmap, etc.)


## Dependencies

- Python 3.7+
- requests
- google-generativeai
- python-dotenv (for loading environment variables from .env)

## Setup Instructions

### 1. Install Dependencies
```bash
pip install -r requirements.txt
```
pip install -r requirements.txt
```



### 2. Configure API Keys with `.env`

Create a `.env` file in the project directory (this file is already in `.gitignore` for security):

```
# .env example
VIRUSTOTAL_API_KEY=your_virustotal_api_key_here
GEMINI_API_KEY=your_gemini_api_key_here
```

Replace the values with your actual API keys. Do not share your `.env` file or commit it to version control.

In your Python code, access them with:

```python
import os
virustotal_key = os.getenv('VIRUSTOTAL_API_KEY')
gemini_key = os.getenv('GEMINI_API_KEY')
```

### 3. Run the Tool
```
python log_analyzer.py access_log.txt
```

The script will automatically load environment variables from the `.env` file.


### 3. Get API Keys

#### VirusTotal API Key (Required)
1. Visit https://www.virustotal.com/gui/join-us
2. Create a free account
3. Go to your profile and copy your API key
4. Paste it in your `.env` file as shown above.

#### Google Gemini API Key (Required)
1. Visit https://ai.google.dev/
2. Create a free account
3. Generate an API key
4. Paste it in your `.env` file as shown above.


### 3. Prepare Log File
Ensure your log file is in standard web server access log format:
```
192.168.1.100 - - [10/Oct/2023:13:55:36 +0000] "GET /index.html HTTP/1.1" 200 2326 "-" "Mozilla/5.0"
```

## Usage

### Basic Usage

```bash
python -m venv venv_name

source venv/bin/activate
```



```bash
python log_analyzer.py access.log
```

### Example with Sample Data
```bash
python log_analyzer.py sample_access.log
```

## Output

The tool generates a comprehensive security report in the `reports/` directory with:

- **Executive Summary**: Overview of analysis results
- **Advanced Threat Analysis**: AI-powered pattern detection
- **Suspicious IP Details**: Detailed analysis of flagged IPs including:
  - VirusTotal threat intelligence data
  - Request statistics and error rates
  - AI-generated threat explanations
  - Malicious user-agent detection
- **Most Active IPs**: Reference list of high-traffic sources

## Report Example

```markdown
# Security Analysis Report

**Generated:** 2025-09-03 14:30:15

## Executive Summary
- **Total log entries analyzed:** 1,247
- **Unique IP addresses:** 89
- **Suspicious IPs identified:** 3
- **Total 4xx errors:** 156

## Advanced Threat Analysis
The log data shows signs of reconnaissance activity with multiple IPs generating high 4xx error rates, suggesting automated scanning tools. The concentration of failed requests to common web application paths indicates potential vulnerability probing.

## Suspicious IP Addresses

### IP Address: 203.0.113.45
**Threat Intelligence:**
- Malicious detections: 8/89 engines
- Country: Unknown
- AS Owner: Example ISP

**AI Analysis:**
This IP address has been flagged by multiple security companies as potentially malicious and appears to be scanning your website for vulnerabilities, which could be a precursor to an attack attempt.
```

## API Rate Limits

- **VirusTotal Free Tier**: 4 requests per minute (the tool includes automatic rate limiting)
- **Google Gemini**: Generous free tier with rate limiting

## Error Handling

The tool gracefully handles:
- Missing log files
- Malformed log entries
- Network connectivity issues
- API errors and timeouts
- Invalid IP addresses

## File Structure

```
project/
├── log_analyzer.py          # Main application
├── requirements.txt         # Python dependencies
├── README.md               # This file
├── reports/                # Generated reports (auto-created)
│   └── security_analysis_report_YYYYMMDD_HHMMSS.md
└── access.log              # Your log file (not included)
```

## Security Notes

- API keys should be kept secure and not committed to version control
- The tool respects API rate limits to avoid service disruption
- Private/local IP addresses are automatically skipped in CTI checks

## Troubleshooting

### Common Issues

1. **"VIRUSTOTAL_API_KEY environment variable not set!"**
   - Solution: Set your VirusTotal API key as an environment variable

2. **"GEMINI_API_KEY environment variable not set!"**
   - Solution: Set your Google Gemini API key as an environment variable

3. **"Network error checking VirusTotal"**
   - Solution: Check internet connectivity and API key validity

4. **"Could not parse log line"**
   - Solution: Verify your log file is in standard access log format

### Getting Help

- Check API key validity on respective platforms
- Ensure log file format matches expected structure
- Verify internet connectivity for API calls

## License

This project is created for educational purposes as part of the Azrieli School of Continuing Studies cybersecurity program.