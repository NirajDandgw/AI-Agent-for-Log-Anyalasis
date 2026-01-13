"""
Formatted Output Formatter Module
Provides enhanced visual formatting with colors, tables, and HTML output
"""

from typing import List, Dict, Any, Optional
from datetime import datetime
import json

from .log_parser import ParsedLogEntry
from .anomaly_detector import Anomaly
from .root_cause_analyzer import RootCause
from .remediation import RemediationPlan


class FormattedOutputFormatter:
    """Enhanced formatter with visual formatting, colors, and HTML support"""
    
    # ANSI color codes for terminal output
    COLORS = {
        'reset': '\033[0m',
        'bold': '\033[1m',
        'red': '\033[91m',
        'green': '\033[92m',
        'yellow': '\033[93m',
        'blue': '\033[94m',
        'magenta': '\033[95m',
        'cyan': '\033[96m',
        'white': '\033[97m',
        'gray': '\033[90m',
    }
    
    # Unicode box drawing characters
    BOX = {
        'horizontal': '─',
        'vertical': '│',
        'top_left': '┌',
        'top_right': '┐',
        'bottom_left': '└',
        'bottom_right': '┘',
        'cross': '┼',
        't_left': '├',
        't_right': '┤',
        't_top': '┬',
        't_bottom': '┴',
    }
    
    def __init__(self, use_colors: bool = True, use_unicode: bool = True):
        """
        Initialize formatted output formatter
        
        Args:
            use_colors: Enable ANSI color codes (default: True)
            use_unicode: Use Unicode box drawing characters (default: True)
        """
        self.use_colors = use_colors
        self.use_unicode = use_unicode
    
    def format_report(self, logs: List[ParsedLogEntry], anomalies: List[Anomaly],
                     root_causes: List[RootCause], remediation_plans: List[RemediationPlan],
                     correlations: Dict[str, Any], environment: Optional[str] = None) -> str:
        """Format complete analysis report with enhanced formatting"""
        report = []
        
        # Header
        report.append(self._format_header())
        report.append("")
        
        # Incident Summary
        report.append(self._format_section_header("🔍 INCIDENT SUMMARY"))
        summary = self._generate_summary(logs, anomalies, root_causes, environment)
        report.extend(summary)
        report.append("")
        
        # Key Observations
        report.append(self._format_section_header("📊 KEY OBSERVATIONS"))
        observations = self._generate_observations(anomalies, correlations)
        report.extend(observations)
        report.append("")
        
        # Root Cause Analysis
        report.append(self._format_section_header("🧠 ROOT CAUSE ANALYSIS"))
        rca = self._format_root_cause_analysis(root_causes)
        report.extend(rca)
        report.append("")
        
        # Recommended Actions
        report.append(self._format_section_header("🔧 RECOMMENDED ACTIONS"))
        actions = self._format_remediation_plans(remediation_plans)
        report.extend(actions)
        report.append("")
        
        # Prevention & Monitoring
        report.append(self._format_section_header("🚨 PREVENTION & MONITORING SUGGESTIONS"))
        prevention = self._format_monitoring_suggestions(remediation_plans)
        report.extend(prevention)
        report.append("")
        
        # Footer
        report.append(self._format_footer())
        
        return "\n".join(report)
    
    def format_html(self, logs: List[ParsedLogEntry], anomalies: List[Anomaly],
                   root_causes: List[RootCause], remediation_plans: List[RemediationPlan],
                   correlations: Dict[str, Any], environment: Optional[str] = None) -> str:
        """Format report as HTML"""
        html = []
        html.append("<!DOCTYPE html>")
        html.append("<html lang='en'>")
        html.append("<head>")
        html.append("    <meta charset='UTF-8'>")
        html.append("    <meta name='viewport' content='width=device-width, initial-scale=1.0'>")
        html.append("    <title>Log Analysis Report</title>")
        html.append(self._get_html_styles())
        html.append("</head>")
        html.append("<body>")
        html.append("    <div class='container'>")
        
        # Header
        html.append("        <header>")
        html.append("            <h1>🔍 AI Log Analysis Report</h1>")
        html.append(f"            <p class='timestamp'>Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S UTC')}</p>")
        html.append("        </header>")
        
        # Incident Summary
        html.append("        <section class='summary'>")
        html.append("            <h2>📊 Incident Summary</h2>")
        html.append(self._html_summary(logs, anomalies, root_causes, environment))
        html.append("        </section>")
        
        # Key Observations
        html.append("        <section class='observations'>")
        html.append("            <h2>📊 Key Observations</h2>")
        html.append(self._html_observations(anomalies, correlations))
        html.append("        </section>")
        
        # Root Cause Analysis
        html.append("        <section class='root-causes'>")
        html.append("            <h2>🧠 Root Cause Analysis</h2>")
        html.append(self._html_root_causes(root_causes))
        html.append("        </section>")
        
        # Remediation
        html.append("        <section class='remediation'>")
        html.append("            <h2>🔧 Recommended Actions</h2>")
        html.append(self._html_remediation(remediation_plans))
        html.append("        </section>")
        
        # Monitoring
        html.append("        <section class='monitoring'>")
        html.append("            <h2>🚨 Prevention & Monitoring Suggestions</h2>")
        html.append(self._html_monitoring(remediation_plans))
        html.append("        </section>")
        
        html.append("    </div>")
        html.append("</body>")
        html.append("</html>")
        
        return "\n".join(html)
    
    def _format_header(self) -> str:
        """Format report header"""
        header = []
        if self.use_unicode:
            header.append(self._color("┌" + "─" * 78 + "┐", 'cyan'))
            header.append(self._color("│" + " " * 20 + "AI LOG ANALYSIS REPORT" + " " * 35 + "│", 'cyan', 'bold'))
            header.append(self._color("│" + " " * 78 + "│", 'cyan'))
            header.append(self._color("│" + f" Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S UTC')}".ljust(78) + "│", 'cyan'))
            header.append(self._color("└" + "─" * 78 + "┘", 'cyan'))
        else:
            header.append(self._color("=" * 80, 'cyan', 'bold'))
            header.append(self._color("AI LOG ANALYSIS REPORT".center(80), 'cyan', 'bold'))
            header.append(self._color(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S UTC')}".center(80), 'cyan'))
            header.append(self._color("=" * 80, 'cyan', 'bold'))
        return "\n".join(header)
    
    def _format_footer(self) -> str:
        """Format report footer"""
        footer = []
        if self.use_unicode:
            footer.append(self._color("┌" + "─" * 78 + "┐", 'gray'))
            footer.append(self._color("│" + " End of Report ".center(78) + "│", 'gray'))
            footer.append(self._color("└" + "─" * 78 + "┘", 'gray'))
        else:
            footer.append(self._color("=" * 80, 'gray'))
            footer.append(self._color("End of Report".center(80), 'gray'))
            footer.append(self._color("=" * 80, 'gray'))
        return "\n".join(footer)
    
    def _format_section_header(self, title: str) -> str:
        """Format section header"""
        if self.use_unicode:
            line = "─" * 78
            return self._color(f"┌{line}┐\n│ {title:<76} │\n└{line}┘", 'yellow', 'bold')
        else:
            return self._color(f"\n{'=' * 80}\n{title}\n{'=' * 80}", 'yellow', 'bold')
    
    def _generate_summary(self, logs: List[ParsedLogEntry], anomalies: List[Anomaly],
                         root_causes: List[RootCause], environment: Optional[str]) -> List[str]:
        """Generate formatted incident summary"""
        summary = []
        
        # Affected Services
        all_services = set()
        for anomaly in anomalies:
            all_services.update(anomaly.affected_services)
        for root_cause in root_causes:
            all_services.update(root_cause.affected_services)
        
        services_str = ', '.join(all_services) if all_services else 'Unknown'
        summary.append(self._format_key_value("Affected Service(s)", services_str))
        
        # Environment
        env_str = environment if environment else "Not specified"
        summary.append(self._format_key_value("Environment", env_str))
        
        # Impact
        impact = self._calculate_impact(anomalies, root_causes)
        severity_color = self._get_severity_color(impact['severity'].lower())
        summary.append(self._format_key_value("Impact", 
            self._color(impact['severity'], severity_color, 'bold') + f" - {impact['description']}"))
        
        # Start Time
        timestamps = [log.timestamp for log in logs if log.timestamp]
        start_time_str = min(timestamps).strftime('%Y-%m-%d %H:%M:%S UTC') if timestamps else "Unknown"
        summary.append(self._format_key_value("Start Time", start_time_str))
        
        # Severity
        if anomalies:
            max_severity = max(anomaly.severity for anomaly in anomalies)
            severity_icon = self._get_severity_icon(max_severity)
            severity_color = self._get_severity_color(max_severity)
            summary.append(self._format_key_value("Severity", 
                self._color(f"{severity_icon} {max_severity.capitalize()}", severity_color, 'bold')))
        else:
            summary.append(self._format_key_value("Severity", "Unknown"))
        
        # Statistics
        summary.append("")
        summary.append(self._format_key_value("Total Logs Analyzed", str(len(logs))))
        summary.append(self._format_key_value("Anomalies Detected", 
            self._color(str(len(anomalies)), 'yellow' if anomalies else 'green')))
        summary.append(self._format_key_value("Root Causes Identified", 
            self._color(str(len(root_causes)), 'yellow' if root_causes else 'green')))
        
        return summary
    
    def _generate_observations(self, anomalies: List[Anomaly],
                              correlations: Dict[str, Any]) -> List[str]:
        """Generate formatted observations"""
        observations = []
        
        if not anomalies:
            observations.append(self._color("  • No clear anomalies detected in the provided logs", 'green'))
            return observations
        
        top_anomalies = sorted(anomalies, key=lambda x: (
            self._severity_weight(x.severity),
            -x.confidence
        ), reverse=True)[:5]
        
        for i, anomaly in enumerate(top_anomalies, 1):
            severity_color = self._get_severity_color(anomaly.severity)
            icon = self._get_severity_icon(anomaly.severity)
            
            obs = f"  {icon} Observation {i}: {self._color(anomaly.anomaly_type.value, 'cyan', 'bold')}"
            obs += f" - {anomaly.description}"
            if anomaly.affected_services:
                obs += f" {self._color(f'(Services: {', '.join(anomaly.affected_services[:3])})', 'gray')}"
            
            observations.append(obs)
        
        if correlations.get('cascading_failures'):
            observations.append("")
            observations.append(self._color(
                f"  ⚠️  Cascading failures detected: {len(correlations['cascading_failures'])} failure chain(s)",
                'red', 'bold'
            ))
        
        return observations
    
    def _format_root_cause_analysis(self, root_causes: List[RootCause]) -> List[str]:
        """Format root cause analysis with table"""
        lines = []
        
        if not root_causes:
            lines.append(self._color("  ⚠️  Insufficient data to conclusively determine root cause.", 'yellow'))
            lines.append("")
            lines.append("  Recommendation: Provide more log data or enable additional logging.")
            return lines
        
        # Create formatted table
        if self.use_unicode:
            lines.append(self._color("┌" + "─" * 40 + "┬" + "─" * 30 + "┬" + "─" * 10 + "┐", 'cyan'))
            lines.append(self._color(
                f"│ {'Root Cause':<38} │ {'Evidence':<28} │ {'Conf':<8} │",
                'cyan', 'bold'
            ))
            lines.append(self._color("├" + "─" * 40 + "┼" + "─" * 30 + "┼" + "─" * 10 + "┤", 'cyan'))
        else:
            lines.append(self._color(f"{'Root Cause':<40} {'Evidence':<30} {'Confidence':<12}", 'cyan', 'bold'))
            lines.append(self._color("-" * 82, 'cyan'))
        
        for root_cause in root_causes:
            title = root_cause.title[:38] + ".." if len(root_cause.title) > 40 else root_cause.title
            evidence = root_cause.evidence[0][:28] + ".." if root_cause.evidence and len(root_cause.evidence[0]) > 30 else (root_cause.evidence[0] if root_cause.evidence else "N/A")
            confidence_str = f"{int(root_cause.confidence * 100)}%"
            
            # Color code confidence
            if root_cause.confidence >= 0.8:
                conf_color = 'green'
            elif root_cause.confidence >= 0.6:
                conf_color = 'yellow'
            else:
                conf_color = 'red'
            
            if self.use_unicode:
                lines.append(self._color(
                    f"│ {title:<38} │ {evidence:<28} │ {self._color(confidence_str, conf_color):<8} │",
                    'white'
                ))
            else:
                lines.append(f"{title:<40} {evidence:<30} {self._color(confidence_str, conf_color):<12}")
        
        if self.use_unicode:
            lines.append(self._color("└" + "─" * 40 + "┴" + "─" * 30 + "┴" + "─" * 10 + "┘", 'cyan'))
        
        lines.append("")
        lines.append(self._color("Detailed Analysis:", 'yellow', 'bold'))
        lines.append("")
        
        for i, root_cause in enumerate(root_causes, 1):
            lines.append(self._color(f"{i}. {root_cause.title}", 'cyan', 'bold'))
            lines.append(f"   Category: {self._color(root_cause.category.value, 'magenta')}")
            lines.append(f"   Description: {root_cause.description}")
            lines.append(f"   Confidence: {self._color(f'{int(root_cause.confidence * 100)}%', self._get_confidence_color(root_cause.confidence))}")
            
            if root_cause.affected_services:
                lines.append(f"   Affected Services: {', '.join(root_cause.affected_services)}")
            
            if root_cause.evidence:
                lines.append(f"   Key Evidence:")
                for evidence in root_cause.evidence[:3]:
                    lines.append(f"     • {evidence[:100]}...")
            
            lines.append("")
        
        return lines
    
    def _format_remediation_plans(self, remediation_plans: List[RemediationPlan]) -> List[str]:
        """Format remediation plans"""
        lines = []
        
        if not remediation_plans:
            lines.append(self._color("  No specific remediation plans generated.", 'yellow'))
            return lines
        
        for plan in remediation_plans:
            lines.append(self._color(f"Root Cause: {plan.root_cause.title}", 'cyan', 'bold'))
            lines.append("")
            
            if plan.immediate_fixes:
                lines.append(self._color("  ⚡ Immediate Fix:", 'red', 'bold'))
                for fix in plan.immediate_fixes:
                    priority_color = self._get_priority_color(fix.priority)
                    lines.append(f"    {self._color(f'Step {fix.step_number}:', 'yellow')} {self._color(fix.title, priority_color, 'bold')}")
                    lines.append(f"      {fix.description}")
                    if fix.estimated_time:
                        lines.append(self._color(f"      ⏱️  Estimated Time: {fix.estimated_time}", 'gray'))
                    lines.append("")
            
            if plan.long_term_fixes:
                lines.append(self._color("  🔧 Long-Term Fix:", 'blue', 'bold'))
                for fix in plan.long_term_fixes:
                    lines.append(f"    {self._color(f'Step {fix.step_number}:', 'yellow')} {self._color(fix.title, 'blue', 'bold')}")
                    lines.append(f"      {fix.description}")
                    if fix.estimated_time:
                        lines.append(self._color(f"      ⏱️  Estimated Time: {fix.estimated_time}", 'gray'))
                    lines.append("")
            
            lines.append(self._color("─" * 80, 'gray'))
            lines.append("")
        
        return lines
    
    def _format_monitoring_suggestions(self, remediation_plans: List[RemediationPlan]) -> List[str]:
        """Format monitoring suggestions"""
        lines = []
        
        all_suggestions = []
        for plan in remediation_plans:
            all_suggestions.extend(plan.monitoring_suggestions)
        
        if not all_suggestions:
            lines.append("  • Enable comprehensive monitoring for all services")
            lines.append("  • Set up alerts for error rates and resource usage")
            return lines
        
        lines.append(self._color("Metrics to Monitor:", 'yellow', 'bold'))
        lines.append("")
        
        for i, suggestion in enumerate(all_suggestions[:10], 1):
            lines.append(f"  {self._color(f'{i}.', 'cyan')} {self._color(suggestion.get('metric', 'Unknown'), 'cyan', 'bold')}")
            lines.append(f"     Threshold: {self._color(suggestion.get('threshold', 'N/A'), 'yellow')}")
            lines.append(f"     Description: {suggestion.get('description', 'N/A')}")
            lines.append(f"     Tool: {self._color(suggestion.get('recommended_tool', 'N/A'), 'gray')}")
            lines.append("")
        
        return lines
    
    def _format_key_value(self, key: str, value: str) -> str:
        """Format key-value pair"""
        if self.use_unicode:
            return f"  {self._color('│', 'cyan')} {self._color(f'{key}:', 'yellow', 'bold'):<25} {value}"
        else:
            return f"  {self._color(f'{key}:', 'yellow', 'bold'):<25} {value}"
    
    def _color(self, text: str, color: str = 'white', style: str = '') -> str:
        """Apply color to text"""
        if not self.use_colors:
            return text
        
        color_code = self.COLORS.get(color, '')
        style_code = self.COLORS.get(style, '')
        reset = self.COLORS['reset']
        
        return f"{style_code}{color_code}{text}{reset}"
    
    def _get_severity_color(self, severity: str) -> str:
        """Get color for severity level"""
        colors = {
            'critical': 'red',
            'high': 'red',
            'medium': 'yellow',
            'low': 'green'
        }
        return colors.get(severity, 'white')
    
    def _get_severity_icon(self, severity: str) -> str:
        """Get icon for severity level"""
        icons = {
            'critical': '🔴',
            'high': '🟠',
            'medium': '🟡',
            'low': '🟢'
        }
        return icons.get(severity, '⚪')
    
    def _get_priority_color(self, priority: str) -> str:
        """Get color for priority"""
        colors = {
            'critical': 'red',
            'high': 'yellow',
            'medium': 'blue',
            'low': 'green'
        }
        return colors.get(priority, 'white')
    
    def _get_confidence_color(self, confidence: float) -> str:
        """Get color for confidence level"""
        if confidence >= 0.8:
            return 'green'
        elif confidence >= 0.6:
            return 'yellow'
        else:
            return 'red'
    
    def _calculate_impact(self, anomalies: List[Anomaly], root_causes: List[RootCause]) -> Dict[str, Any]:
        """Calculate impact severity"""
        if not anomalies:
            return {"severity": "Low", "description": "No anomalies detected"}
        
        max_severity = max(anomaly.severity for anomaly in anomalies)
        affected_services = set()
        for anomaly in anomalies:
            affected_services.update(anomaly.affected_services)
        
        severity_map = {
            "critical": "Critical - Multiple services affected, immediate action required",
            "high": "High - Significant impact on service availability",
            "medium": "Medium - Moderate impact, some services affected",
            "low": "Low - Minimal impact, isolated issues"
        }
        
        description = severity_map.get(max_severity, "Unknown")
        if affected_services:
            description += f" ({len(affected_services)} service(s) affected)"
        
        return {"severity": max_severity.capitalize(), "description": description}
    
    def _severity_weight(self, severity: str) -> int:
        """Convert severity to weight for sorting"""
        weights = {"critical": 4, "high": 3, "medium": 2, "low": 1}
        return weights.get(severity, 0)
    
    # HTML formatting methods
    def _get_html_styles(self) -> str:
        """Get CSS styles for HTML output"""
        return """
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            line-height: 1.6;
            color: #333;
            background: #f5f5f5;
            padding: 20px;
        }
        .container {
            max-width: 1200px;
            margin: 0 auto;
            background: white;
            padding: 30px;
            border-radius: 8px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
        }
        header {
            border-bottom: 3px solid #4CAF50;
            padding-bottom: 20px;
            margin-bottom: 30px;
        }
        h1 {
            color: #2c3e50;
            font-size: 2.5em;
            margin-bottom: 10px;
        }
        .timestamp {
            color: #7f8c8d;
            font-size: 0.9em;
        }
        section {
            margin-bottom: 40px;
            padding: 20px;
            background: #fafafa;
            border-radius: 5px;
            border-left: 4px solid #3498db;
        }
        h2 {
            color: #2c3e50;
            margin-bottom: 20px;
            font-size: 1.8em;
        }
        .summary-item {
            display: flex;
            padding: 10px;
            margin: 5px 0;
            background: white;
            border-radius: 3px;
        }
        .summary-key {
            font-weight: bold;
            color: #34495e;
            min-width: 200px;
        }
        .summary-value {
            color: #2c3e50;
        }
        .severity-critical { color: #e74c3c; font-weight: bold; }
        .severity-high { color: #e67e22; font-weight: bold; }
        .severity-medium { color: #f39c12; }
        .severity-low { color: #27ae60; }
        .observation {
            padding: 15px;
            margin: 10px 0;
            background: white;
            border-left: 4px solid #3498db;
            border-radius: 3px;
        }
        .root-cause-table {
            width: 100%;
            border-collapse: collapse;
            margin: 20px 0;
            background: white;
        }
        .root-cause-table th {
            background: #34495e;
            color: white;
            padding: 12px;
            text-align: left;
        }
        .root-cause-table td {
            padding: 10px;
            border-bottom: 1px solid #ddd;
        }
        .root-cause-table tr:hover {
            background: #f5f5f5;
        }
        .confidence-high { color: #27ae60; font-weight: bold; }
        .confidence-medium { color: #f39c12; }
        .confidence-low { color: #e74c3c; }
        .remediation-step {
            padding: 15px;
            margin: 10px 0;
            background: white;
            border-radius: 3px;
            border-left: 4px solid #9b59b6;
        }
        .step-title {
            font-weight: bold;
            color: #2c3e50;
            margin-bottom: 5px;
        }
        .step-description {
            color: #555;
            margin-left: 20px;
        }
        .monitoring-item {
            padding: 15px;
            margin: 10px 0;
            background: white;
            border-radius: 3px;
        }
        .metric-name {
            font-weight: bold;
            color: #3498db;
        }
    </style>
    """
    
    def _html_summary(self, logs: List[ParsedLogEntry], anomalies: List[Anomaly],
                     root_causes: List[RootCause], environment: Optional[str]) -> str:
        """Generate HTML summary"""
        html = []
        all_services = set()
        for anomaly in anomalies:
            all_services.update(anomaly.affected_services)
        for root_cause in root_causes:
            all_services.update(root_cause.affected_services)
        
        html.append(f'<div class="summary-item"><span class="summary-key">Affected Service(s):</span><span class="summary-value">{", ".join(all_services) if all_services else "Unknown"}</span></div>')
        html.append(f'<div class="summary-item"><span class="summary-key">Environment:</span><span class="summary-value">{environment or "Not specified"}</span></div>')
        
        if anomalies:
            max_severity = max(anomaly.severity for anomaly in anomalies)
            html.append(f'<div class="summary-item"><span class="summary-key">Severity:</span><span class="summary-value severity-{max_severity}">{max_severity.capitalize()}</span></div>')
        
        html.append(f'<div class="summary-item"><span class="summary-key">Total Logs:</span><span class="summary-value">{len(logs)}</span></div>')
        html.append(f'<div class="summary-item"><span class="summary-key">Anomalies:</span><span class="summary-value">{len(anomalies)}</span></div>')
        html.append(f'<div class="summary-item"><span class="summary-key">Root Causes:</span><span class="summary-value">{len(root_causes)}</span></div>')
        
        return "\n".join(html)
    
    def _html_observations(self, anomalies: List[Anomaly], correlations: Dict[str, Any]) -> str:
        """Generate HTML observations"""
        html = []
        for anomaly in anomalies[:5]:
            html.append(f'<div class="observation"><strong>{anomaly.anomaly_type.value}</strong>: {anomaly.description}</div>')
        return "\n".join(html)
    
    def _html_root_causes(self, root_causes: List[RootCause]) -> str:
        """Generate HTML root causes table"""
        html = []
        html.append('<table class="root-cause-table">')
        html.append('<tr><th>Root Cause</th><th>Evidence</th><th>Confidence</th></tr>')
        for rc in root_causes:
            conf_class = 'confidence-high' if rc.confidence >= 0.8 else ('confidence-medium' if rc.confidence >= 0.6 else 'confidence-low')
            evidence = rc.evidence[0][:50] + "..." if rc.evidence and len(rc.evidence[0]) > 50 else (rc.evidence[0] if rc.evidence else "N/A")
            html.append(f'<tr><td>{rc.title}</td><td>{evidence}</td><td class="{conf_class}">{int(rc.confidence * 100)}%</td></tr>')
        html.append('</table>')
        return "\n".join(html)
    
    def _html_remediation(self, remediation_plans: List[RemediationPlan]) -> str:
        """Generate HTML remediation"""
        html = []
        for plan in remediation_plans:
            html.append(f'<h3>{plan.root_cause.title}</h3>')
            html.append('<h4>Immediate Fixes:</h4>')
            for fix in plan.immediate_fixes:
                html.append(f'<div class="remediation-step"><div class="step-title">Step {fix.step_number}: {fix.title}</div><div class="step-description">{fix.description}</div></div>')
            html.append('<h4>Long-Term Fixes:</h4>')
            for fix in plan.long_term_fixes:
                html.append(f'<div class="remediation-step"><div class="step-title">Step {fix.step_number}: {fix.title}</div><div class="step-description">{fix.description}</div></div>')
        return "\n".join(html)
    
    def _html_monitoring(self, remediation_plans: List[RemediationPlan]) -> str:
        """Generate HTML monitoring suggestions"""
        html = []
        all_suggestions = []
        for plan in remediation_plans:
            all_suggestions.extend(plan.monitoring_suggestions)
        
        for suggestion in all_suggestions[:10]:
            html.append(f'<div class="monitoring-item"><span class="metric-name">{suggestion.get("metric", "Unknown")}</span>: {suggestion.get("description", "N/A")} (Threshold: {suggestion.get("threshold", "N/A")})</div>')
        return "\n".join(html)

