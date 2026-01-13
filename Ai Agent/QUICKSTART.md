# Quick Start Guide

## Installation

```bash
pip install -r requirements.txt
```

## Basic Usage

### 1. Simple Text Logs

```python
from log_analyzer import LogAnalysisAgent

agent = LogAnalysisAgent()

logs = """
2024-01-15 10:30:15 ERROR [service-a] Database connection failed
2024-01-15 10:30:16 ERROR [service-a] Database connection failed
2024-01-15 10:30:17 FATAL [service-a] Service unavailable
"""

result = agent.analyze(logs, environment="production")
print(result["report"])
```

### 2. JSON Logs

```python
logs = [
    {
        "timestamp": "2024-01-15T10:30:15Z",
        "level": "ERROR",
        "service": "payment-service",
        "message": "Payment processing failed"
    }
]

result = agent.analyze(logs, environment="production")
```

### 3. From File

```python
result = agent.analyze_file("logs.txt", environment="production")
print(result["report"])
```

### 4. Formatted Output (with colors and Unicode)

```python
# Formatted output with colors and Unicode box drawing
result = agent.analyze(logs, environment="production", output_format="formatted")
print(result["report"])
```

### 5. HTML Output

```python
# Generate HTML report
result = agent.analyze(logs, environment="production", output_format="html")

# Save to file
with open("report.html", "w") as f:
    f.write(result["report"])
```

### 6. JSON Output

```python
result = agent.analyze(logs, environment="production", output_format="json")
import json
print(json.dumps(result["report"], indent=2))
```

## Understanding the Output

The agent provides:

1. **Incident Summary**: Overview of affected services, environment, impact, and severity
2. **Key Observations**: Top anomalies and patterns detected
3. **Root Cause Analysis**: Identified root causes with confidence scores and evidence
4. **Recommended Actions**: Immediate fixes and long-term solutions
5. **Prevention & Monitoring**: Suggestions for monitoring and preventing future incidents

## Common Use Cases

### Incident Response
```python
# During an active incident
result = agent.analyze(incident_logs, environment="production")
# Review root causes and immediate fixes
for plan in result["remediation_plans"]:
    for fix in plan.immediate_fixes:
        print(f"Step {fix.step_number}: {fix.title}")
```

### Post-Incident Analysis
```python
# Analyze logs from a past incident
result = agent.analyze_file("incident_logs.txt", environment="production")
# Focus on long-term fixes
for plan in result["remediation_plans"]:
    for fix in plan.long_term_fixes:
        print(fix.title, fix.description)
```

### Proactive Monitoring
```python
# Analyze recent logs for early warning signs
result = agent.analyze(recent_logs, environment="production")
# Check for anomalies
if result["anomalies"]:
    print(f"Warning: {len(result['anomalies'])} anomalies detected")
```

## Advanced Features

### Custom Time Windows
```python
agent = LogAnalysisAgent(
    time_window_minutes=30,  # For anomaly detection
    time_window_seconds=120  # For correlation
)
```

### Data Masking
```python
masked = agent.mask_sensitive_data(log_text)
```

### Feedback Loop
```python
agent.provide_feedback(
    root_cause_id="rc-123",
    correct=True,
    feedback_text="Root cause was accurate"
)
```

## Output Formats

The agent supports multiple output formats:

- **"text"** (default): Standard text output
- **"formatted"** or **"fancy"** or **"color"**: Formatted output with colors and Unicode
- **"html"**: HTML report (save to file and open in browser)
- **"json"**: JSON format for programmatic access

```python
# Examples
result = agent.analyze(logs, output_format="formatted")  # Colored output
result = agent.analyze(logs, output_format="html")       # HTML report
result = agent.analyze(logs, output_format="json")      # JSON data
```

## Running Examples

```bash
# Run all examples
python example_usage.py

# Run formatted output examples
python example_formatted_output.py

# Run quick test
python test_agent.py
```

## Next Steps

- Read the full [README.md](README.md) for detailed documentation
- Check [example_usage.py](example_usage.py) for more examples
- Customize the agent for your specific log formats and use cases

