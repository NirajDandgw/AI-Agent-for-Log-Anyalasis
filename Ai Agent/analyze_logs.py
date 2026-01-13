"""
Universal Log Analysis Script
Analyzes any log data and generates/updates a single HTML report file
"""

from log_analyzer import LogAnalysisAgent
import sys
import os

# Initialize agent
agent = LogAnalysisAgent()

# HTML report filename (consistent, gets overwritten each time)
HTML_REPORT_FILE = "log_analysis_report.html"

def analyze_logs_from_file(file_path: str, environment: str = "production"):
    """Analyze logs from a file and generate report"""
    print("=" * 80)
    print(f"Analyzing logs from: {file_path}")
    print("=" * 80)
    
    if not os.path.exists(file_path):
        print(f"❌ Error: File '{file_path}' not found!")
        return
    
    # Read logs
    with open(file_path, "r", encoding="utf-8") as f:
        logs = f.read()
    
    if not logs.strip():
        print("❌ Error: File is empty!")
        return
    
    print(f"✅ Logs loaded: {len(logs.splitlines())} lines")
    print("\nAnalyzing...")
    print("-" * 80)
    
    # Generate analysis
    result = agent.analyze(logs, environment=environment, output_format="formatted")
    
    # Display formatted report
    print("\n" + result["report"])
    
    # Generate and save HTML report (overwrites existing)
    print("\n" + "=" * 80)
    print("Generating HTML report...")
    print("=" * 80)
    
    html_result = agent.analyze(logs, environment=environment, output_format="html")
    
    with open(HTML_REPORT_FILE, "w", encoding="utf-8") as f:
        f.write(html_result["report"])
    
    print(f"\n✅ HTML report saved/updated: {HTML_REPORT_FILE}")
    
    # Print summary
    print("\n" + "=" * 80)
    print("ANALYSIS SUMMARY")
    print("=" * 80)
    print(f"📊 Total Logs Analyzed: {len(result['parsed_logs'])}")
    print(f"🚨 Anomalies Detected: {len(result['anomalies'])}")
    print(f"🎯 Root Causes Identified: {len(result['root_causes'])}")
    print(f"🔧 Remediation Plans: {len(result['remediation_plans'])}")
    
    if result['root_causes']:
        print(f"\n🎯 Top Root Causes:")
        for i, rc in enumerate(result['root_causes'][:3], 1):
            print(f"   {i}. {rc.title} ({int(rc.confidence * 100)}% confidence)")
    
    print("\n" + "=" * 80)
    print(f"✅ Analysis complete! Open {HTML_REPORT_FILE} in your browser")
    print("=" * 80)
    
    # Open HTML report in browser
    try:
        os.startfile(HTML_REPORT_FILE)
        print(f"🌐 Opening {HTML_REPORT_FILE} in browser...")
    except:
        print(f"📄 Please open {HTML_REPORT_FILE} manually in your browser")

def analyze_logs_from_string(logs: str, environment: str = "production"):
    """Analyze logs from a string and generate report"""
    print("=" * 80)
    print("Analyzing provided log data...")
    print("=" * 80)
    
    if not logs.strip():
        print("❌ Error: No log data provided!")
        return
    
    print(f"✅ Logs loaded: {len(logs.splitlines())} lines")
    print("\nAnalyzing...")
    print("-" * 80)
    
    # Generate analysis
    result = agent.analyze(logs, environment=environment, output_format="formatted")
    
    # Display formatted report
    print("\n" + result["report"])
    
    # Generate and save HTML report (overwrites existing)
    print("\n" + "=" * 80)
    print("Generating HTML report...")
    print("=" * 80)
    
    html_result = agent.analyze(logs, environment=environment, output_format="html")
    
    with open(HTML_REPORT_FILE, "w", encoding="utf-8") as f:
        f.write(html_result["report"])
    
    print(f"\n✅ HTML report saved/updated: {HTML_REPORT_FILE}")
    
    # Print summary
    print("\n" + "=" * 80)
    print("ANALYSIS SUMMARY")
    print("=" * 80)
    print(f"📊 Total Logs Analyzed: {len(result['parsed_logs'])}")
    print(f"🚨 Anomalies Detected: {len(result['anomalies'])}")
    print(f"🎯 Root Causes Identified: {len(result['root_causes'])}")
    
    print("\n" + "=" * 80)
    print(f"✅ Analysis complete! Open {HTML_REPORT_FILE} in your browser")
    print("=" * 80)
    
    # Open HTML report in browser
    try:
        os.startfile(HTML_REPORT_FILE)
        print(f"🌐 Opening {HTML_REPORT_FILE} in browser...")
    except:
        print(f"📄 Please open {HTML_REPORT_FILE} manually in your browser")

if __name__ == "__main__":
    # Check if file path provided as argument
    if len(sys.argv) > 1:
        file_path = sys.argv[1]
        environment = sys.argv[2] if len(sys.argv) > 2 else "production"
        analyze_logs_from_file(file_path, environment)
    else:
        # Default: analyze sample_logs.txt
        if os.path.exists("sample_logs.txt"):
            analyze_logs_from_file("sample_logs.txt", "production")
        else:
            print("Usage: python analyze_logs.py [log_file_path] [environment]")
            print("Example: python analyze_logs.py sample_logs.txt production")
            print("\nOr place logs in 'sample_logs.txt' and run without arguments")

