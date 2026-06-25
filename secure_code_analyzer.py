import ast
import os

class SecurityAnalyzer(ast.NodeVisitor):
    def __init__(self):
        self.issues = []

    def visit_FunctionDef(self, node):
        vulnerabilities = []

        for child in ast.walk(node):

            if isinstance(child, ast.Call):

                if isinstance(child.func, ast.Name):

                    if child.func.id == "eval":
                        vulnerabilities.append(
                            {
                                "type": "Code Injection",
                                "risk": "Use of eval() may execute malicious code.",
                                "patch": "Replace eval() with safer alternatives such as ast.literal_eval()."
                            }
                        )

                    if child.func.id == "exec":
                        vulnerabilities.append(
                            {
                                "type": "Code Execution",
                                "risk": "exec() can run arbitrary code.",
                                "patch": "Avoid exec() and use controlled logic."
                            }
                        )

                    if child.func.id == "input":
                        vulnerabilities.append(
                            {
                                "type": "Unvalidated Input",
                                "risk": "User input is accepted without validation.",
                                "patch": "Validate and sanitize all user inputs."
                            }
                        )

            if isinstance(child, ast.Constant):
                if isinstance(child.value, str):

                    keywords = [
                        "password",
                        "admin123",
                        "secret",
                        "apikey",
                        "token"
                    ]

                    for keyword in keywords:
                        if keyword.lower() in child.value.lower():
                            vulnerabilities.append(
                                {
                                    "type": "Hardcoded Secret",
                                    "risk": "Sensitive information found in source code.",
                                    "patch": "Store secrets in environment variables."
                                }
                            )

        if vulnerabilities:
            self.issues.append(
                {
                    "function": node.name,
                    "line": node.lineno,
                    "vulnerabilities": vulnerabilities
                }
            )

        self.generic_visit(node)


def analyze_file(file_path):
    with open(file_path, "r", encoding="utf-8") as file:
        source = file.read()

    tree = ast.parse(source)

    analyzer = SecurityAnalyzer()
    analyzer.visit(tree)

    return analyzer.issues


def generate_report(issues, output_file):
    with open(output_file, "w", encoding="utf-8") as report:

        report.write("SECURE CODE REVIEW REPORT\n")
        report.write("=" * 50 + "\n\n")

        if not issues:
            report.write("No major vulnerabilities detected.\n")
            return

        for issue in issues:

            report.write(
                f"Function: {issue['function']}\n"
            )

            report.write(
                f"Line Number: {issue['line']}\n"
            )

            report.write("-" * 40 + "\n")

            for vuln in issue["vulnerabilities"]:

                report.write(
                    f"Vulnerability : {vuln['type']}\n"
                )

                report.write(
                    f"Risk          : {vuln['risk']}\n"
                )

                report.write(
                    f"Recommended Fix: {vuln['patch']}\n\n"
                )

            report.write("\n")

    print(f"\nReport saved to: {output_file}")


def main():
    file_path = input("Enter Python file path: ").strip()

    if not os.path.exists(file_path):
        print("File not found.")
        return

    issues = analyze_file(file_path)

    os.makedirs("reports", exist_ok=True)

    report_file = "reports/security_report.txt"

    generate_report(issues, report_file)

    print("\nSummary")
    print("=" * 30)

    if not issues:
        print("No vulnerabilities found.")
    else:
        for issue in issues:
            print(
                f"{issue['function']} -> {len(issue['vulnerabilities'])} issue(s)"
            )


if __name__ == "__main__":
    main()