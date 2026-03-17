# Semgrep JSON to HTML Converter

**Introduction:**

The Semgrep JSON to HTML Converter is a lightweight, zero-dependency Python utility designed to take the JSON output from a local Semgrep scan and transform it into a highly readable, interactive HTML dashboard. When running Semgrep locally, the default terminal output or raw JSON can become overwhelming to review, especially for large codebases with hundreds of findings. This tool bridges that gap by providing a self-contained, beautifully styled HTML file that you can easily view in your browser, share with your team, or store as an artifact. 

**Key Features:**

*   **Interactive Filtering System:** The generated HTML includes a dynamic, JavaScript-powered top panel that allows users to instantly filter findings. You can toggle specific severities (ERROR, WARNING, INFO) and confidence levels (HIGH, MEDIUM, LOW) using simple checkboxes without reloading the page.
*   **Granular Path and Category Search:** Security teams can easily narrow down issues by using the dedicated category dropdown menu, which automatically populates with all vulnerability classes found in the scan (such as SQL Injection or Cryptographic Issues). Additionally, a real-time path filtering search box allows you to isolate findings to specific subdirectories (for example, typing `sources/auth/` will instantly hide all findings outside that directory path).
*   **Intelligent Automated Sorting:** Finding the most critical issues is effortless because the script automatically sorts the output before generating the HTML. Vulnerabilities are ranked strictly by Severity (highest first), followed by Confidence (highest first), then categorized alphabetically, and finally sorted by file path and line number for sequential reading.
*   **Zero External Dependencies:** The application is built entirely using standard built-in Python libraries. You do not need to install complex templating engines like Jinja2 or manage a `requirements.txt` file. You can simply download the single Python script and run it immediately on any machine with Python installed.

**Prerequisites:**

To use this script, you only need a standard installation of Python 3.x on your system. Because the script relies entirely on built-in libraries such as `json`, `argparse`, `html`, and `os`, no external pip installations or virtual environments are necessary. You will also need Semgrep installed locally to generate the initial JSON report.

**How to Use:**

First, you must generate a JSON report using the standard Semgrep command line interface. You can do this by navigating to your target source code directory and running a scan while explicitly requesting JSON output. Save this output to a file, such as `semgrep-results.json`.

```bash
semgrep scan --config=auto --json -o semgrep-results.json
```

Once your JSON report is successfully generated, pass it to the Python converter script. Use the `-i` flag to specify your input JSON file and the `-o` flag to define the desired name for your output HTML file. If you do not provide an output filename, the script will default to creating `semgrep_report.html` in your current directory.

```bash
python semgrep_to_html.py -i semgrep-results.json -o interactive_report.html
```

After the script finishes execution, simply locate the newly created `interactive_report.html` file on your filesystem and double-click it to open it in any modern web browser. From there, you can utilize the interactive dashboard to sort, filter, and review your codebase vulnerabilities.
