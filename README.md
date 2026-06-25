# Secure Code Analyzer

## Overview

Secure Code Analyzer is a Python-based static analysis tool that scans Python source files and detects common security vulnerabilities.

## Features
 
- Function Level Analysis
- Hardcoded Secret Detection
- eval() Detection
- exec() Detection
- Input Validation Detection
- Automatic Security Report Generation

## Technologies

- Python
- AST Module

## How It Works

1. Parses Python source code.
2. Extracts functions.
3. Scans for insecure patterns.
4. Generates a security report.
5. Suggests remediation patches.

## Run

python secure_code_analyzer.py

## Example

Input:
sample_vulnerable.py

Output:
security_report.txt

## Learning Outcomes

- Static Code Analysis
- Secure Coding Practices
- Vulnerability Assessment
- Security Reporting
