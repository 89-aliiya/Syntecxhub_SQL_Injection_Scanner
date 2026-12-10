# Syntecxhub SQL Injection Scanner

A simple Python script that probes web input parameters for common SQL injection indicators. Built as part of the Syntecxhub Cyber Security Internship (Task 3, Project 1).

> **Legal & ethical notice:** This tool is for education only. It refuses to run against any host except `localhost`, `127.0.0.1` and `::1`. Test it only on systems you own or have permission to test, such as DVWA running locally.

## Features

- Sends crafted requests to each query parameter of a target URL
- **Error-based detection:** looks for database error messages (MySQL, PostgreSQL, SQLite, Oracle, etc.) in the response
- **Boolean-based detection:** compares the response to a "true" and a "false" condition
- **Concurrency:** multi-threaded requests (`--threads`)
- **Rate limiting:** minimum delay between requests (`--delay`)
- **Logging:** every request and finding is saved to `scanner.log`
- **Report:** findings are saved to a JSON file (`report.json`)

## Requirements

- Python 3.8+
- `requests` library

```
pip install requests
```

## Test Environment (DVWA)

1. Install XAMPP and start Apache and MySQL.
2. Place DVWA in `C:\xampp\htdocs\dvwa` and configure `config/config.inc.php` (`db_user = 'root'`, empty password).
3. Open `http://localhost/dvwa/setup.php` and click **Create / Reset Database**.
4. Log in (`admin` / `password`) and set **DVWA Security** to **Low**.
5. Copy your `PHPSESSID` cookie value from the browser (DevTools > Application > Cookies).

## Usage

```
python sqli_scanner.py --url "http://localhost/dvwa/vulnerabilities/sqli/?id=1&Submit=Submit" --cookie "PHPSESSID=<your_session_id>; security=low" --threads 4 --delay 0.5 --output report.json
```

| Option | Description | Default |
|---|---|---|
| `--url` | Target URL with query parameters | required |
| `--cookie` | Session cookie (needed for DVWA) | none |
| `--threads` | Number of concurrent threads | 4 |
| `--delay` | Minimum seconds between requests | 0.5 |
| `--timeout` | Request timeout in seconds | 10 |
| `--output` | JSON report file | report.json |
| `--log` | Log file | scanner.log |

## Example Result

Scan of DVWA (security level Low):

```
[*] Baseline: status=200, length=4626
[+] Scan complete. Findings: 3
    - [error-based] param=id payload='
    - [error-based] param=id payload=')
    - [error-based] param=id payload='--
[+] Report: report.json | Log: scanner.log
```

![Scan report](report.png)

The `id` parameter returned a `mysqli_sql_exception` error for these payloads, which shows that the input is not properly sanitized.

## How It Works

1. The script requests the page normally to get a **baseline** response.
2. For each parameter, it appends test payloads to the original value.
3. **Error-based:** if the response contains a known SQL error signature that was not in the baseline, it is reported.
4. **Boolean-based:** if the "true" payload response is close to the baseline but the "false" payload response is clearly different, it is reported as a possible finding.
5. Results are written to the log and the JSON report.

## Limitations

- Only GET parameters are tested
- Boolean-based results are marked "possible" and need manual verification
- It detects indicators only and does not extract any data

## Project Files

- `sqli_scanner.py` - the scanner
- `report.json` - sample report from a DVWA scan
- `scanner.log` - sample log from a DVWA scan
- `report.png` - screenshot of the report
- `README.md` - this file

## Author

Aliya Zaidi - Syntecxhub Cyber Security Internship
