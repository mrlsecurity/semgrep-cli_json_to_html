import json
import argparse
import html
import os

def get_severity_weight(severity):
    weights = {'ERROR': 1, 'WARNING': 2, 'INFO': 3}
    return weights.get(severity.upper(), 4)

def get_confidence_weight(item):
    confidence = item.get('extra', {}).get('metadata', {}).get('confidence', 'UNKNOWN').upper()
    weights = {'HIGH': 1, 'MEDIUM': 2, 'LOW': 3}
    return weights.get(confidence, 4)

def get_category(item):
    metadata = item.get('extra', {}).get('metadata', {})
    vuln_class = metadata.get('vulnerability_class', [])
    if vuln_class:
        if isinstance(vuln_class, list):
            return vuln_class[0]
        return str(vuln_class)
    return metadata.get('category', 'Uncategorized').title()

def generate_html(json_data):
    results = json_data.get('results', [])
    version = json_data.get('version', 'Unknown')
    scanned_paths = json_data.get('paths', {}).get('scanned', [])
    
    # Extract unique categories for the dropdown filter
    unique_categories = sorted(list(set(get_category(item) for item in results)))
    
    # Sort results
    results.sort(key=lambda x: (
        get_severity_weight(x.get('extra', {}).get('severity', 'INFO')),
        get_confidence_weight(x),
        get_category(x).lower(),
        x.get('path', ''),
        x.get('start', {}).get('line', 0)
    ))
    
    category_options = "".join(f'<option value="{html.escape(c)}">{html.escape(c)}</option>' for c in unique_categories)
    
    html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Semgrep Scan Report</title>
    <style>
        body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; margin: 0; padding: 20px; background-color: #f8f9fa; color: #333; }}
        h1 {{ color: #2c3e50; border-bottom: 2px solid #3498db; padding-bottom: 10px; }}
        .top-panel {{ display: flex; gap: 20px; flex-wrap: wrap; margin-bottom: 20px; }}
        .summary {{ background: #fff; padding: 15px; border-radius: 5px; box-shadow: 0 2px 5px rgba(0,0,0,0.1); display: flex; gap: 20px; flex: 1; min-width: 300px; }}
        .summary div {{ padding-right: 20px; border-right: 1px solid #eee; }}
        .summary div:last-child {{ border-right: none; }}
        .filters {{ background: #fff; padding: 15px; border-radius: 5px; box-shadow: 0 2px 5px rgba(0,0,0,0.1); flex: 2; min-width: 400px; }}
        .filter-group {{ margin-bottom: 10px; display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }}
        .filter-group label {{ font-weight: bold; margin-right: 10px; font-size: 0.9em; }}
        .filter-input {{ padding: 5px; border: 1px solid #ccc; border-radius: 3px; font-size: 0.9em; }}
        input[type="text"].filter-input {{ width: 250px; }}
        .finding {{ background: #fff; border-left: 5px solid #ccc; padding: 15px; margin-bottom: 15px; border-radius: 4px; box-shadow: 0 1px 3px rgba(0,0,0,0.1); transition: all 0.2s; }}
        .ERROR {{ border-left-color: #e74c3c; }}
        .WARNING {{ border-left-color: #f1c40f; }}
        .INFO {{ border-left-color: #3498db; }}
        .finding-header {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px; }}
        .badges-right {{ display: flex; gap: 10px; align-items: center; }}
        .severity {{ font-weight: bold; padding: 3px 8px; border-radius: 3px; font-size: 0.85em; color: white; }}
        .ERROR .severity {{ background: #e74c3c; }}
        .WARNING .severity {{ background: #f39c12; }}
        .INFO .severity {{ background: #3498db; }}
        .confidence {{ font-weight: bold; padding: 3px 8px; border-radius: 3px; font-size: 0.85em; background: #95a5a6; color: white; }}
        .category-badge {{ background: #6c757d; color: white; padding: 3px 8px; border-radius: 12px; font-size: 0.8em; font-weight: bold; margin-left: 10px; }}
        .file-path {{ font-family: monospace; font-size: 1.1em; font-weight: bold; }}
        .rule-id {{ color: #7f8c8d; font-size: 0.9em; margin-bottom: 10px; font-family: monospace; }}
        .message {{ margin-top: 10px; line-height: 1.5; background: #f9f9f9; padding: 10px; border-radius: 4px; border: 1px solid #eee; }}
        .meta-tags {{ margin-top: 10px; display: flex; flex-wrap: wrap; gap: 5px; }}
        .tag {{ background: #ecf0f1; padding: 2px 6px; border-radius: 3px; font-size: 0.8em; color: #2c3e50; border: 1px solid #bdc3c7; }}
        .hidden {{ display: none !important; }}
    </style>
</head>
<body>

    <h1>Semgrep Scan Report</h1>
    
    <div class="top-panel">
        <div class="summary">
            <div><strong>Version:</strong><br> {html.escape(version)}</div>
            <div><strong>Files:</strong><br> {len(scanned_paths)}</div>
            <div><strong>Total Issues:</strong><br> {len(results)}</div>
            <div><strong>Visible:</strong><br> <span id="visible-count">{len(results)}</span></div>
        </div>

        <div class="filters">
            <div class="filter-group">
                <label>Severity:</label>
                <label><input type="checkbox" class="cb-sev" value="ERROR" checked> ERROR</label>
                <label><input type="checkbox" class="cb-sev" value="WARNING" checked> WARNING</label>
                <label><input type="checkbox" class="cb-sev" value="INFO" checked> INFO</label>
            </div>
            <div class="filter-group">
                <label>Confidence:</label>
                <label><input type="checkbox" class="cb-conf" value="HIGH" checked> HIGH</label>
                <label><input type="checkbox" class="cb-conf" value="MEDIUM" checked> MEDIUM</label>
                <label><input type="checkbox" class="cb-conf" value="LOW" checked> LOW</label>
                <label><input type="checkbox" class="cb-conf" value="UNKNOWN" checked> UNKNOWN</label>
            </div>
            <div class="filter-group">
                <label for="cat-filter">Category:</label>
                <select id="cat-filter" class="filter-input">
                    <option value="ALL">-- All Categories --</option>
                    {category_options}
                </select>
            </div>
            <div class="filter-group">
                <label for="path-filter">Subfolder / Path:</label>
                <input type="text" id="path-filter" class="filter-input" placeholder="e.g., sources/at/gv/">
            </div>
        </div>
    </div>
    
    <div id="findings-container">
"""

    if not results:
        html_content += "<p>No vulnerabilities found! Great job.</p>"
    else:
        for item in results:
            extra = item.get('extra', {})
            severity = extra.get('severity', 'INFO').upper()
            check_id = item.get('check_id', 'Unknown Rule')
            file_path = item.get('path', 'Unknown File')
            start_line = item.get('start', {}).get('line', '?')
            message = extra.get('message', 'No description provided.')
            metadata = extra.get('metadata', {})
            
            category = get_category(item)
            confidence = metadata.get('confidence', 'UNKNOWN').upper()
            
            cwes = metadata.get('cwe', [])
            owasps = metadata.get('owasp', [])
            
            # Add data attributes to make JS filtering fast and easy
            html_content += f"""
            <div class="finding {severity}" 
                 data-severity="{severity}" 
                 data-confidence="{confidence}" 
                 data-category="{html.escape(category)}" 
                 data-path="{html.escape(file_path)}">
                 
                <div class="finding-header">
                    <div>
                        <span class="file-path">{html.escape(file_path)} : Line {start_line}</span>
                        <span class="category-badge">{html.escape(category)}</span>
                    </div>
                    <div class="badges-right">
                        <span class="confidence" title="Confidence">Conf: {html.escape(confidence)}</span>
                        <span class="severity">{severity}</span>
                    </div>
                </div>
                <div class="rule-id">Rule: {html.escape(check_id)}</div>
                <div class="message">{html.escape(message)}</div>
                <div class="meta-tags">
            """
            
            for cwe in cwes:
                html_content += f'<span class="tag">{html.escape(cwe)}</span>'
            for owasp in owasps:
                html_content += f'<span class="tag">{html.escape(owasp)}</span>'
                
            html_content += """
                </div>
            </div>
            """

    html_content += """
    </div>

    <script>
        function applyFilters() {
            // Get selected severities
            const activeSevs = Array.from(document.querySelectorAll('.cb-sev:checked')).map(cb => cb.value);
            // Get selected confidences
            const activeConfs = Array.from(document.querySelectorAll('.cb-conf:checked')).map(cb => cb.value);
            // Get category
            const selectedCat = document.getElementById('cat-filter').value;
            // Get path search (case insensitive)
            const pathQuery = document.getElementById('path-filter').value.toLowerCase();

            const findings = document.querySelectorAll('.finding');
            let visibleCount = 0;

            findings.forEach(finding => {
                const sev = finding.getAttribute('data-severity');
                const conf = finding.getAttribute('data-confidence');
                const cat = finding.getAttribute('data-category');
                const path = finding.getAttribute('data-path').toLowerCase();

                // Logic checks
                const matchSev = activeSevs.includes(sev);
                const matchConf = activeConfs.includes(conf);
                const matchCat = (selectedCat === "ALL" || cat === selectedCat);
                const matchPath = (pathQuery === "" || path.includes(pathQuery));

                if (matchSev && matchConf && matchCat && matchPath) {
                    finding.classList.remove('hidden');
                    visibleCount++;
                } else {
                    finding.classList.add('hidden');
                }
            });

            // Update UI count
            document.getElementById('visible-count').innerText = visibleCount;
        }

        // Attach event listeners
        document.querySelectorAll('.cb-sev, .cb-conf').forEach(cb => {
            cb.addEventListener('change', applyFilters);
        });
        document.getElementById('cat-filter').addEventListener('change', applyFilters);
        document.getElementById('path-filter').addEventListener('keyup', applyFilters);
    </script>
</body>
</html>
"""
    return html_content

def main():
    parser = argparse.ArgumentParser(description="Convert Semgrep JSON report to an Interactive HTML report.")
    parser.add_argument("-i", "--input", required=True, help="Path to the Semgrep JSON file")
    parser.add_argument("-o", "--output", default="semgrep_report.html", help="Path to the output HTML file")
    
    args = parser.parse_args()

    if not os.path.exists(args.input):
        print(f"Error: Input file '{args.input}' not found.")
        return

    try:
        with open(args.input, 'r', encoding='utf-8') as f:
            json_data = json.load(f)
            
        html_output = generate_html(json_data)
        
        with open(args.output, 'w', encoding='utf-8') as f:
            f.write(html_output)
            
        print(f"Successfully generated HTML report: {args.output}")
        
    except json.JSONDecodeError:
        print("Error: Input file is not a valid JSON document.")
    except Exception as e:
        print(f"An unexpected error occurred: {e}")

if __name__ == "__main__":
    main()
