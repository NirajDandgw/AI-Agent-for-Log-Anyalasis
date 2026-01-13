"""
Output Formatter Module
Formats analysis results into structured, human-readable reports
"""

from typing import List, Dict, Any, Optional
from datetime import datetime

from .log_parser import ParsedLogEntry
from .anomaly_detector import Anomaly
from .root_cause_analyzer import RootCause
from .remediation import RemediationPlan


class OutputFormatter:
    """Formats analysis results into structured output"""
    
    def format_report(self, logs: List[ParsedLogEntry], anomalies: List[Anomaly],
                     root_causes: List[RootCause], remediation_plans: List[RemediationPlan],
                     correlations: Dict[str, Any], environment: Optional[str] = None) -> str:
        """
        Format complete analysis report
        
        Args:
            logs: List of parsed log entries
            anomalies: List of detected anomalies
            root_causes: List of identified root causes
            remediation_plans: List of remediation plans
            correlations: Correlation analysis results
            environment: Environment name (optional)
            
        Returns:
            Formatted report string
        """
        report = []
        
        # Incident Summary
        report.append("=" * 80)
        report.append("🔍 INCIDENT SUMMARY")
        report.append("=" * 80)
        report.append("")
        
        summary = self._generate_summary(logs, anomalies, root_causes, environment)
        report.extend(summary)
        report.append("")
        
        # Key Observations
        report.append("=" * 80)
        report.append("📊 KEY OBSERVATIONS")
        report.append("=" * 80)
        report.append("")
        
        observations = self._generate_observations(anomalies, correlations)
        report.extend(observations)
        report.append("")
        
        # Root Cause Analysis
        report.append("=" * 80)
        report.append("🧠 ROOT CAUSE ANALYSIS")
        report.append("=" * 80)
        report.append("")
        
        rca = self._format_root_cause_analysis(root_causes)
        report.extend(rca)
        report.append("")
        
        # Recommended Actions
        report.append("=" * 80)
        report.append("🔧 RECOMMENDED ACTIONS")
        report.append("=" * 80)
        report.append("")
        
        actions = self._format_remediation_plans(remediation_plans)
        report.extend(actions)
        report.append("")
        
        # Prevention & Monitoring
        report.append("=" * 80)
        report.append("🚨 PREVENTION & MONITORING SUGGESTIONS")
        report.append("=" * 80)
        report.append("")
        
        prevention = self._format_monitoring_suggestions(remediation_plans)
        report.extend(prevention)
        report.append("")
        
        return "\n".join(report)
    
    def _generate_summary(self, logs: List[ParsedLogEntry], anomalies: List[Anomaly],
                         root_causes: List[RootCause], environment: Optional[str]) -> List[str]:
        """Generate incident summary section"""
        summary = []
        
        # Affected Services
        all_services = set()
        for anomaly in anomalies:
            all_services.update(anomaly.affected_services)
        for root_cause in root_causes:
            all_services.update(root_cause.affected_services)
        
        summary.append(f"Affected Service(s): {', '.join(all_services) if all_services else 'Unknown'}")
        
        # Environment
        if environment:
            summary.append(f"Environment: {environment}")
        else:
            summary.append("Environment: Not specified")
        
        # Impact
        impact_analysis = self._calculate_impact(anomalies, root_causes)
        summary.append(f"Impact: {impact_analysis['severity']} - {impact_analysis['description']}")
        
        # Start Time
        timestamps = []
        for log in logs:
            if log.timestamp:
                timestamps.append(log.timestamp)
        if timestamps:
            start_time = min(timestamps)
            summary.append(f"Start Time: {start_time.strftime('%Y-%m-%d %H:%M:%S UTC')}")
        else:
            summary.append("Start Time: Unknown")
        
        # Severity
        if anomalies:
            max_severity = max(anomaly.severity for anomaly in anomalies)
            severity_map = {"critical": "🔴 Critical", "high": "🟠 High", "medium": "🟡 Medium", "low": "🟢 Low"}
            summary.append(f"Severity: {severity_map.get(max_severity, max_severity.capitalize())}")
        else:
            summary.append("Severity: Unknown")
        
        return summary
    
    def _generate_observations(self, anomalies: List[Anomaly],
                              correlations: Dict[str, Any]) -> List[str]:
        """Generate key observations"""
        observations = []
        
        if not anomalies:
            observations.append("• No clear anomalies detected in the provided logs")
            return observations
        
        # Top anomalies
        top_anomalies = sorted(anomalies, key=lambda x: (
            self._severity_weight(x.severity),
            -x.confidence
        ), reverse=True)[:5]
        
        for i, anomaly in enumerate(top_anomalies, 1):
            obs = f"• Observation {i}: {anomaly.anomaly_type.value} - {anomaly.description}"
            if anomaly.affected_services:
                obs += f" (Services: {', '.join(anomaly.affected_services[:3])})"
            observations.append(obs)
        
        # Correlation observations
        if correlations.get('cascading_failures'):
            observations.append(f"• Cascading failures detected: {len(correlations['cascading_failures'])} failure chain(s)")
        
        impact = correlations.get('impact_analysis', {})
        if impact.get('affected_services'):
            observations.append(f"• Total services affected: {len(impact['affected_services'])}")
        
        return observations
    
    def _format_root_cause_analysis(self, root_causes: List[RootCause]) -> List[str]:
        """Format root cause analysis table"""
        lines = []
        
        if not root_causes:
            lines.append("Insufficient data to conclusively determine root cause.")
            lines.append("")
            lines.append("Recommendation: Provide more log data or enable additional logging.")
            return lines
        
        # Table header
        lines.append(f"{'Root Cause':<40} {'Evidence':<30} {'Confidence':<12}")
        lines.append("-" * 82)
        
        # Root cause rows
        for i, root_cause in enumerate(root_causes, 1):
            # Truncate title if too long
            title = root_cause.title[:38] + ".." if len(root_cause.title) > 40 else root_cause.title
            
            # Get first evidence entry
            evidence = root_cause.evidence[0][:28] + ".." if root_cause.evidence and len(root_cause.evidence[0]) > 30 else (root_cause.evidence[0] if root_cause.evidence else "N/A")
            
            confidence_str = f"{int(root_cause.confidence * 100)}%"
            
            lines.append(f"{title:<40} {evidence:<30} {confidence_str:<12}")
        
        lines.append("")
        lines.append("Detailed Root Cause Analysis:")
        lines.append("")
        
        for i, root_cause in enumerate(root_causes, 1):
            lines.append(f"{i}. {root_cause.title}")
            lines.append(f"   Category: {root_cause.category.value}")
            lines.append(f"   Description: {root_cause.description}")
            lines.append(f"   Confidence: {int(root_cause.confidence * 100)}%")
            
            if root_cause.affected_services:
                lines.append(f"   Affected Services: {', '.join(root_cause.affected_services)}")
            
            if root_cause.evidence:
                lines.append(f"   Key Evidence:")
                for evidence in root_cause.evidence[:3]:  # Top 3 evidence entries
                    lines.append(f"     - {evidence[:100]}...")
            
            if root_cause.contributing_factors:
                lines.append(f"   Contributing Factors:")
                for factor in root_cause.contributing_factors:
                    lines.append(f"     - {factor}")
            
            lines.append("")
        
        return lines
    
    def _format_remediation_plans(self, remediation_plans: List[RemediationPlan]) -> List[str]:
        """Format remediation plans"""
        lines = []
        
        if not remediation_plans:
            lines.append("No specific remediation plans generated.")
            return lines
        
        for plan in remediation_plans:
            lines.append(f"Root Cause: {plan.root_cause.title}")
            lines.append("")
            
            # Immediate Fixes
            if plan.immediate_fixes:
                lines.append("Immediate Fix:")
                for fix in plan.immediate_fixes:
                    lines.append(f"  Step {fix.step_number}: {fix.title}")
                    lines.append(f"    {fix.description}")
                    if fix.estimated_time:
                        lines.append(f"    Estimated Time: {fix.estimated_time}")
                    lines.append("")
            
            # Long-term Fixes
            if plan.long_term_fixes:
                lines.append("Long-Term Fix:")
                for fix in plan.long_term_fixes:
                    lines.append(f"  Step {fix.step_number}: {fix.title}")
                    lines.append(f"    {fix.description}")
                    if fix.estimated_time:
                        lines.append(f"    Estimated Time: {fix.estimated_time}")
                    lines.append("")
            
            lines.append("-" * 80)
            lines.append("")
        
        return lines
    
    def _format_monitoring_suggestions(self, remediation_plans: List[RemediationPlan]) -> List[str]:
        """Format monitoring and prevention suggestions"""
        lines = []
        
        all_suggestions = []
        for plan in remediation_plans:
            all_suggestions.extend(plan.monitoring_suggestions)
        
        if not all_suggestions:
            lines.append("• Enable comprehensive monitoring for all services")
            lines.append("• Set up alerts for error rates and resource usage")
            return lines
        
        lines.append("Metrics to Monitor:")
        lines.append("")
        
        for i, suggestion in enumerate(all_suggestions[:10], 1):  # Limit to top 10
            lines.append(f"{i}. {suggestion.get('metric', 'Unknown Metric')}")
            lines.append(f"   Threshold: {suggestion.get('threshold', 'N/A')}")
            lines.append(f"   Description: {suggestion.get('description', 'N/A')}")
            lines.append(f"   Recommended Tool: {suggestion.get('recommended_tool', 'N/A')}")
            lines.append("")
        
        # Prevention actions
        lines.append("Prevention Actions:")
        lines.append("")
        
        prevention_count = 0
        for plan in remediation_plans:
            for action in plan.prevention_actions[:2]:  # Top 2 per plan
                prevention_count += 1
                lines.append(f"{prevention_count}. {action.title}")
                lines.append(f"   {action.description}")
                lines.append("")
        
        return lines
    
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
    
    def format_json(self, logs: List[ParsedLogEntry], anomalies: List[Anomaly],
                   root_causes: List[RootCause], remediation_plans: List[RemediationPlan],
                   correlations: Dict[str, Any]) -> Dict[str, Any]:
        """Format results as JSON"""
        import json
        
        return {
            "incident_summary": {
                "affected_services": list(set(
                    s for rc in root_causes for s in rc.affected_services
                )),
                "severity": max((a.severity for a in anomalies), default="unknown"),
                "start_time": min((log.timestamp.isoformat() for log in logs if log.timestamp), default=None),
                "total_logs_analyzed": len(logs),
                "anomalies_detected": len(anomalies)
            },
            "observations": [
                {
                    "type": anomaly.anomaly_type.value,
                    "description": anomaly.description,
                    "severity": anomaly.severity,
                    "affected_services": anomaly.affected_services
                }
                for anomaly in anomalies[:10]
            ],
            "root_causes": [
                {
                    "category": rc.category.value,
                    "title": rc.title,
                    "description": rc.description,
                    "confidence": rc.confidence,
                    "evidence": rc.evidence[:5],
                    "affected_services": rc.affected_services
                }
                for rc in root_causes
            ],
            "remediation": [
                {
                    "root_cause": plan.root_cause.title,
                    "immediate_fixes": [
                        {
                            "title": fix.title,
                            "description": fix.description,
                            "priority": fix.priority,
                            "estimated_time": fix.estimated_time
                        }
                        for fix in plan.immediate_fixes
                    ],
                    "long_term_fixes": [
                        {
                            "title": fix.title,
                            "description": fix.description,
                            "priority": fix.priority
                        }
                        for fix in plan.long_term_fixes
                    ]
                }
                for plan in remediation_plans
            ],
            "monitoring_suggestions": [
                suggestion
                for plan in remediation_plans
                for suggestion in plan.monitoring_suggestions
            ],
            "correlations": {
                "cascading_failures": correlations.get("cascading_failures", []),
                "impact_analysis": correlations.get("impact_analysis", {})
            }
        }

