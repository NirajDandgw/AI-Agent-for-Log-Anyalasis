"""
Main Log Analysis Agent
Orchestrates all components to provide complete log analysis and root cause identification
"""

from typing import List, Dict, Any, Optional, Union
from datetime import datetime

from .log_parser import LogParser, ParsedLogEntry
from .anomaly_detector import AnomalyDetector, Anomaly
from .correlation_engine import CorrelationEngine
from .root_cause_analyzer import RootCauseAnalyzer, RootCause
from .remediation import RemediationGenerator, RemediationPlan
from .output_formatter import OutputFormatter
from .formatted_output import FormattedOutputFormatter


class LogAnalysisAgent:
    """
    AI-Driven Log Analysis and Root Cause Identification Agent
    
    Primary responsibility: Analyze large-scale system, application, and infrastructure
    logs and identify the most probable root cause(s) of incidents, outages, performance
    degradation, or anomalies.
    """
    
    def __init__(self, time_window_minutes: int = 15, time_window_seconds: int = 60):
        """
        Initialize the Log Analysis Agent
        
        Args:
            time_window_minutes: Time window for anomaly detection (default: 15 minutes)
            time_window_seconds: Time window for correlation (default: 60 seconds)
        """
        self.parser = LogParser()
        self.anomaly_detector = AnomalyDetector(time_window_minutes=time_window_minutes)
        self.correlation_engine = CorrelationEngine(time_window_seconds=time_window_seconds)
        self.root_cause_analyzer = RootCauseAnalyzer()
        self.remediation_generator = RemediationGenerator()
        self.output_formatter = OutputFormatter()
        self.formatted_formatter = FormattedOutputFormatter()
        
        self.analysis_history = []
    
    def analyze(self, log_input: Union[str, List[str], Dict, List[Dict]],
             environment: Optional[str] = None,
             output_format: str = "text") -> Dict[str, Any]:
        """
        Main analysis method - analyzes logs and returns complete report
        
        Args:
            log_input: Logs in various formats (string, list of strings, JSON, etc.)
            environment: Environment name (e.g., "production", "staging")
            output_format: Output format - "text", "json", "formatted", "fancy", "color", or "html"
            
        Returns:
            Dictionary containing:
            - report: Formatted report (text or JSON)
            - parsed_logs: List of parsed log entries
            - anomalies: List of detected anomalies
            - root_causes: List of identified root causes
            - remediation_plans: List of remediation plans
            - correlations: Correlation analysis results
        """
        # Step 1: Parse and normalize logs
        parsed_logs = self.parser.parse(log_input)
        
        if not parsed_logs:
            return {
                "report": "No logs could be parsed from the input.",
                "parsed_logs": [],
                "anomalies": [],
                "root_causes": [],
                "remediation_plans": [],
                "correlations": {},
                "error": "No parsable logs found"
            }
        
        # Step 2: Detect anomalies
        anomalies = self.anomaly_detector.detect(parsed_logs)
        
        # Step 3: Correlate events
        correlations = self.correlation_engine.correlate(parsed_logs, anomalies)
        
        # Step 4: Identify root causes
        root_causes = self.root_cause_analyzer.analyze(
            parsed_logs, anomalies, correlations
        )
        
        # Step 5: Generate remediation plans
        remediation_plans = self.remediation_generator.generate(root_causes, anomalies)
        
        # Step 6: Format output
        output_fmt = output_format.lower()
        if output_fmt == "json":
            report = self.output_formatter.format_json(
                parsed_logs, anomalies, root_causes, remediation_plans, correlations
            )
        elif output_fmt in ["formatted", "fancy", "color"]:
            report = self.formatted_formatter.format_report(
                parsed_logs, anomalies, root_causes, remediation_plans,
                correlations, environment
            )
        elif output_fmt == "html":
            report = self.formatted_formatter.format_html(
                parsed_logs, anomalies, root_causes, remediation_plans,
                correlations, environment
            )
        else:
            report = self.output_formatter.format_report(
                parsed_logs, anomalies, root_causes, remediation_plans,
                correlations, environment
            )
        
        # Store analysis in history
        analysis_result = {
            "timestamp": datetime.now().isoformat(),
            "environment": environment,
            "log_count": len(parsed_logs),
            "anomaly_count": len(anomalies),
            "root_cause_count": len(root_causes),
            "severity": max((a.severity for a in anomalies), default="unknown") if anomalies else "none"
        }
        self.analysis_history.append(analysis_result)
        
        return {
            "report": report,
            "parsed_logs": parsed_logs,
            "anomalies": anomalies,
            "root_causes": root_causes,
            "remediation_plans": remediation_plans,
            "correlations": correlations,
            "metadata": analysis_result
        }
    
    def analyze_file(self, file_path: str, environment: Optional[str] = None,
                    output_format: str = "text") -> Dict[str, Any]:
        """
        Analyze logs from a file
        
        Args:
            file_path: Path to log file
            environment: Environment name
            output_format: Output format - "text", "json", "formatted", "fancy", "color", or "html"
            
        Returns:
            Analysis results dictionary
        """
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                content = f.read()
            
            return self.analyze(content, environment, output_format)
        except Exception as e:
            return {
                "error": f"Failed to read file: {str(e)}",
                "report": f"Error: Could not read log file at {file_path}"
            }
    
    def get_analysis_history(self) -> List[Dict[str, Any]]:
        """Get history of all analyses performed"""
        return self.analysis_history
    
    def clear_history(self):
        """Clear analysis history"""
        self.analysis_history = []
    
    def mask_sensitive_data(self, text: str) -> str:
        """
        Mask sensitive data (PII, credentials, secrets) in log text
        
        Args:
            text: Text to mask
            
        Returns:
            Text with sensitive data masked
        """
        import re
        
        # Mask email addresses
        text = re.sub(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b', '[EMAIL_MASKED]', text)
        
        # Mask credit card numbers
        text = re.sub(r'\b\d{4}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b', '[CARD_MASKED]', text)
        
        # Mask potential API keys
        text = re.sub(r'\b[A-Za-z0-9]{32,}\b', lambda m: '[KEY_MASKED]' if len(m.group()) > 32 else m.group(), text)
        
        # Mask passwords (simple heuristic)
        text = re.sub(r'(?i)(password|pwd|pass)[=:\s]+([^\s]+)', r'\1=[MASKED]', text)
        
        # Mask tokens
        text = re.sub(r'\b(?:token|bearer|api[_-]?key)[=:\s]+([^\s]+)', r'[TOKEN_MASKED]', text, flags=re.IGNORECASE)
        
        return text
    
    def provide_feedback(self, root_cause_id: Optional[str] = None,
                        correct: bool = True,
                        feedback_text: Optional[str] = None):
        """
        Accept feedback on root cause analysis
        
        Args:
            root_cause_id: Identifier for the root cause (optional)
            correct: Whether the root cause was correct
            feedback_text: Additional feedback text
        """
        # In production, this would update ML models or knowledge base
        feedback = {
            "timestamp": datetime.now().isoformat(),
            "root_cause_id": root_cause_id,
            "correct": correct,
            "feedback": feedback_text
        }
        
        # Store feedback (in production, persist to database)
        if not hasattr(self, 'feedback_history'):
            self.feedback_history = []
        self.feedback_history.append(feedback)
        
        return feedback

