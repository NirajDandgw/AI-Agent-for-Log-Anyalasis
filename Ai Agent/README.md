# AI-Driven Log Analysis and Root Cause Identification Agent

Enterprise-grade AI agent designed for IT operations, DevOps, and SRE teams to analyze large-scale system, application, and infrastructure logs and identify the most probable root cause(s) of incidents, outages, performance degradation, or anomalies.

## 🎯 Primary Objectives

- **Ingest and analyze logs** from multiple sources
- **Detect anomalies, errors, and patterns** automatically
- **Correlate events** across distributed systems
- **Identify the most likely root cause(s)** with confidence scoring
- **Provide actionable remediation steps**
- **Explain reasoning** in clear, human-readable format
- **Support continuous learning** and feedback

## 📋 Supported Log Sources

- Application logs (Java, Spring Boot, .NET, Node.js, Python)
- Web servers (Apache, Nginx, IIS)
- Databases (Oracle, MySQL, PostgreSQL, MongoDB)
- Middleware (Kafka, RabbitMQ)
- Infrastructure (Linux, Windows, Kubernetes, Docker)
- Cloud platforms (AWS CloudWatch, Azure Monitor, GCP Logs)
- CI/CD pipelines
- Security & audit logs
- APM / monitoring tools (Dynatrace, AppDynamics, Splunk, ELK)

## 🚀 Quick Start

### Installation

```bash
# Clone or download the project
cd "Ai Agent"

# Install dependencies
pip install -r requirements.txt
```

### Basic Usage

```python
from log_analyzer import LogAnalysisAgent

# Initialize the agent
agent = LogAnalysisAgent()

# Analyze logs (text format)
logs = """
2024-01-15 10:30:15 ERROR [service-a] Database connection failed
2024-01-15 10:30:16 ERROR [service-a] Database connection failed
2024-01-15 10:30:17 FATAL [service-a] Service unavailable
"""

result = agent.analyze(logs, environment="production")
print(result["report"])
```

### JSON Log Format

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

### File Analysis

```python
result = agent.analyze_file("path/to/logs.txt", environment="production")
```

### Formatted Output (with colors)

```python
# Formatted output with colors and Unicode box drawing
result = agent.analyze(logs, environment="production", output_format="formatted")
print(result["report"])
```

### HTML Output

```python
# Generate HTML report
result = agent.analyze(logs, environment="production", output_format="html")

# Save to file
with open("report.html", "w", encoding="utf-8") as f:
    f.write(result["report"])
```

### JSON Output

```python
result = agent.analyze(logs, environment="production", output_format="json")
import json
print(json.dumps(result["report"], indent=2))
```

## 📊 Core Capabilities

### 1. Log Parsing & Normalization
- Automatic format detection (text, JSON, structured)
- Extracts key fields (timestamp, severity, service, message)
- Normalizes logs for cross-system comparison
- Handles missing or malformed data gracefully

### 2. Error & Anomaly Detection
Detects:
- Exceptions and stack traces
- Repeated failures
- Timeouts
- Resource exhaustion (memory, disk, connections)
- Error spikes
- Performance degradation
- Connection failures
- Database errors

### 3. Correlation & Dependency Analysis
- Correlates by trace IDs and correlation IDs
- Time-window based correlation
- Service dependency mapping
- Cascading failure detection
- Upstream/downstream impact analysis

### 4. Root Cause Identification
Identifies root causes with confidence scoring:
- Application bugs
- Misconfigurations
- Database issues
- Network problems
- Resource exhaustion
- Deployment failures
- Dependency outages
- Infrastructure failures

### 5. Remediation & Recommendations
Provides:
- **Immediate mitigation steps** (with time estimates)
- **Long-term fix suggestions**
- **Configuration recommendations**
- **Monitoring improvements**
- **Preventive actions**

## 📝 Output Formats

The agent supports multiple output formats:

- **"text"** (default): Standard text output
- **"formatted"**, **"fancy"**, or **"color"**: Enhanced formatted output with ANSI colors and Unicode box drawing
- **"html"**: Professional HTML report (save to file and open in browser)
- **"json"**: JSON format for programmatic access

### Report Structure

The agent generates comprehensive reports with:

```
🔍 INCIDENT SUMMARY
- Affected Service(s)
- Environment
- Impact
- Start Time
- Severity

📊 KEY OBSERVATIONS
- Top anomalies and patterns detected

🧠 ROOT CAUSE ANALYSIS
- Root causes with confidence scores
- Evidence from logs
- Contributing factors

🔧 RECOMMENDED ACTIONS
- Immediate fixes
- Long-term fixes

🚨 PREVENTION & MONITORING SUGGESTIONS
- Metrics to monitor
- Alert thresholds
- Log enrichment recommendations
```

## 🔧 Configuration

```python
# Customize time windows
agent = LogAnalysisAgent(
    time_window_minutes=15,  # For anomaly detection
    time_window_seconds=60   # For correlation
)
```

## 📚 Examples

See `example_usage.py` for comprehensive examples including:
- Simple text log analysis
- JSON structured logs
- Mixed log formats
- Error spike detection
- Cascading failure detection
- File-based analysis

Run examples:
```bash
python example_usage.py
```

## 🛡️ Security Features

The agent includes data masking capabilities:

```python
masked_text = agent.mask_sensitive_data(log_text)
# Masks: emails, credit cards, API keys, passwords, tokens
```

## 🔄 Feedback Loop

Provide feedback to improve analysis:

```python
agent.provide_feedback(
    root_cause_id="rc-123",
    correct=True,
    feedback_text="Root cause was accurate"
)
```

## 📦 Project Structure

```
log_analyzer/
├── __init__.py              # Package initialization
├── agent.py                 # Main agent class
├── log_parser.py            # Log parsing and normalization
├── anomaly_detector.py      # Anomaly detection engine
├── correlation_engine.py    # Event correlation
├── root_cause_analyzer.py   # Root cause identification
├── remediation.py           # Remediation recommendations
└── output_formatter.py      # Report formatting

example_usage.py             # Usage examples
requirements.txt             # Dependencies
README.md                    # This file
```

## 🎓 Use Cases

1. **Incident Response**: Quickly identify root causes during outages
2. **Proactive Monitoring**: Detect issues before they become critical
3. **Post-Incident Analysis**: Learn from incidents to prevent recurrence
4. **Performance Optimization**: Identify performance bottlenecks
5. **Compliance**: Analyze audit and security logs

## 🔮 Advanced Features (Future Enhancements)

- Machine learning-based pattern recognition
- Predictive incident detection
- Auto-generation of incident tickets
- Integration with ITSM tools (ServiceNow, JIRA)
- Link to known-error database (KEDB)
- Auto-generation of runbooks

## 📄 License

This project is provided as-is for enterprise use.

## 🤝 Contributing

This is an enterprise tool. For improvements or issues, please contact your IT operations team.

## 📞 Support

For support and questions, contact your DevOps or SRE team.

---

**Version**: 1.0.0  
**Last Updated**: 2024

