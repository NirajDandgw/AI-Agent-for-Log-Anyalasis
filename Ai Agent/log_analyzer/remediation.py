"""
Remediation and Recommendations Module
Provides actionable remediation steps and preventive measures
"""

from typing import List, Dict, Any, Optional
from dataclasses import dataclass

from .root_cause_analyzer import RootCause, RootCauseCategory
from .anomaly_detector import Anomaly, AnomalyType


@dataclass
class RemediationStep:
    """Represents a remediation step"""
    step_number: int
    title: str
    description: str
    category: str  # "immediate", "long_term", "monitoring", "prevention"
    priority: str  # "critical", "high", "medium", "low"
    estimated_time: Optional[str]  # e.g., "5 minutes", "1 hour"


@dataclass
class RemediationPlan:
    """Complete remediation plan for a root cause"""
    root_cause: RootCause
    immediate_fixes: List[RemediationStep]
    long_term_fixes: List[RemediationStep]
    monitoring_suggestions: List[Dict[str, Any]]
    prevention_actions: List[RemediationStep]


class RemediationGenerator:
    """Generates remediation plans based on root causes"""
    
    def generate(self, root_causes: List[RootCause], anomalies: List[Anomaly]) -> List[RemediationPlan]:
        """
        Generate remediation plans for root causes
        
        Args:
            root_causes: List of identified root causes
            anomalies: List of detected anomalies
            
        Returns:
            List of remediation plans
        """
        plans = []
        
        for root_cause in root_causes:
            plan = RemediationPlan(
                root_cause=root_cause,
                immediate_fixes=self._generate_immediate_fixes(root_cause, anomalies),
                long_term_fixes=self._generate_long_term_fixes(root_cause),
                monitoring_suggestions=self._generate_monitoring_suggestions(root_cause),
                prevention_actions=self._generate_prevention_actions(root_cause)
            )
            plans.append(plan)
        
        return plans
    
    def _generate_immediate_fixes(self, root_cause: RootCause, anomalies: List[Anomaly]) -> List[RemediationStep]:
        """Generate immediate mitigation steps"""
        fixes = []
        step_num = 1
        
        if root_cause.category == RootCauseCategory.RESOURCE_EXHAUSTION:
            resource_type = self._extract_resource_type(root_cause)
            if resource_type == 'memory':
                fixes.append(RemediationStep(
                    step_number=step_num,
                    title="Restart Affected Services",
                    description=f"Restart services on affected hosts to free up memory: {', '.join(root_cause.affected_hosts[:3])}",
                    category="immediate",
                    priority="critical",
                    estimated_time="5-10 minutes"
                ))
                step_num += 1
                fixes.append(RemediationStep(
                    step_number=step_num,
                    title="Increase Memory Limits",
                    description="Temporarily increase memory limits for affected services/containers",
                    category="immediate",
                    priority="high",
                    estimated_time="10-15 minutes"
                ))
            elif resource_type == 'disk':
                fixes.append(RemediationStep(
                    step_number=step_num,
                    title="Free Up Disk Space",
                    description="Identify and remove unnecessary files, clear logs, or expand disk storage",
                    category="immediate",
                    priority="critical",
                    estimated_time="15-30 minutes"
                ))
            elif resource_type == 'connection':
                fixes.append(RemediationStep(
                    step_number=step_num,
                    title="Increase Connection Pool Size",
                    description="Temporarily increase database/connection pool size to handle current load",
                    category="immediate",
                    priority="high",
                    estimated_time="5 minutes"
                ))
        
        elif root_cause.category == RootCauseCategory.DATABASE_ISSUE:
            fixes.append(RemediationStep(
                step_number=step_num,
                title="Check Database Status",
                description="Verify database server is running and accessible",
                category="immediate",
                priority="critical",
                estimated_time="2-5 minutes"
            ))
            step_num += 1
            fixes.append(RemediationStep(
                step_number=step_num,
                title="Review Active Connections",
                description="Check for connection leaks or long-running queries blocking the database",
                category="immediate",
                priority="high",
                estimated_time="10 minutes"
            ))
        
        elif root_cause.category == RootCauseCategory.NETWORK_ISSUE:
            fixes.append(RemediationStep(
                step_number=step_num,
                title="Verify Network Connectivity",
                description="Test connectivity between affected services and their dependencies",
                category="immediate",
                priority="critical",
                estimated_time="5 minutes"
            ))
            step_num += 1
            fixes.append(RemediationStep(
                step_number=step_num,
                title="Check Firewall Rules",
                description="Verify firewall rules allow traffic between affected services",
                category="immediate",
                priority="high",
                estimated_time="10 minutes"
            ))
        
        elif root_cause.category == RootCauseCategory.DEPENDENCY_OUTAGE:
            fixes.append(RemediationStep(
                step_number=step_num,
                title="Verify Dependency Service Status",
                description="Check if upstream dependency services are operational",
                category="immediate",
                priority="critical",
                estimated_time="5 minutes"
            ))
            step_num += 1
            fixes.append(RemediationStep(
                step_number=step_num,
                title="Enable Circuit Breaker Fallback",
                description="If circuit breaker exists, verify fallback mechanisms are working",
                category="immediate",
                priority="high",
                estimated_time="5 minutes"
            ))
        
        elif root_cause.category == RootCauseCategory.APPLICATION_BUG:
            fixes.append(RemediationStep(
                step_number=step_num,
                title="Rollback Recent Deployment",
                description="If issue started after recent deployment, consider rolling back to previous version",
                category="immediate",
                priority="high",
                estimated_time="15-30 minutes"
            ))
            step_num += 1
            fixes.append(RemediationStep(
                step_number=step_num,
                title="Enable Detailed Logging",
                description="Enable debug/trace logging for affected services to gather more diagnostic information",
                category="immediate",
                priority="medium",
                estimated_time="5 minutes"
            ))
        
        elif root_cause.category == RootCauseCategory.MISCONFIGURATION:
            fixes.append(RemediationStep(
                step_number=step_num,
                title="Review Recent Configuration Changes",
                description="Check configuration management system for recent changes that may have caused the issue",
                category="immediate",
                priority="high",
                estimated_time="10 minutes"
            ))
            step_num += 1
            fixes.append(RemediationStep(
                step_number=step_num,
                title="Validate Configuration",
                description="Verify configuration values are correct and within acceptable ranges",
                category="immediate",
                priority="high",
                estimated_time="15 minutes"
            ))
        
        elif root_cause.category == RootCauseCategory.DEPLOYMENT_FAILURE:
            fixes.append(RemediationStep(
                step_number=step_num,
                title="Rollback Deployment",
                description="Immediately rollback the recent deployment to restore service stability",
                category="immediate",
                priority="critical",
                estimated_time="15-30 minutes"
            ))
        
        # Generic immediate fix if no specific fixes generated
        if not fixes:
            fixes.append(RemediationStep(
                step_number=1,
                title="Isolate Affected Services",
                description="Consider temporarily isolating affected services to prevent cascading failures",
                category="immediate",
                priority="high",
                estimated_time="10 minutes"
            ))
        
        return fixes
    
    def _generate_long_term_fixes(self, root_cause: RootCause) -> List[RemediationStep]:
        """Generate long-term fix recommendations"""
        fixes = []
        step_num = 1
        
        if root_cause.category == RootCauseCategory.APPLICATION_BUG:
            fixes.append(RemediationStep(
                step_number=step_num,
                title="Fix Application Code",
                description=f"Address the root cause in application code: {root_cause.title}",
                category="long_term",
                priority="high",
                estimated_time="Varies"
            ))
            step_num += 1
            fixes.append(RemediationStep(
                step_number=step_num,
                title="Add Error Handling",
                description="Implement proper error handling and retry logic for similar scenarios",
                category="long_term",
                priority="medium",
                estimated_time="1-2 days"
            ))
        
        elif root_cause.category == RootCauseCategory.RESOURCE_EXHAUSTION:
            resource_type = self._extract_resource_type(root_cause)
            fixes.append(RemediationStep(
                step_number=step_num,
                title="Optimize Resource Usage",
                description=f"Review and optimize {resource_type} usage patterns in application code",
                category="long_term",
                priority="high",
                estimated_time="1-2 weeks"
            ))
            step_num += 1
            fixes.append(RemediationStep(
                step_number=step_num,
                title="Implement Resource Limits",
                description="Set appropriate resource limits and implement auto-scaling policies",
                category="long_term",
                priority="high",
                estimated_time="3-5 days"
            ))
        
        elif root_cause.category == RootCauseCategory.DATABASE_ISSUE:
            fixes.append(RemediationStep(
                step_number=step_num,
                title="Optimize Database Queries",
                description="Review and optimize slow or resource-intensive database queries",
                category="long_term",
                priority="high",
                estimated_time="1 week"
            ))
            step_num += 1
            fixes.append(RemediationStep(
                step_number=step_num,
                title="Implement Connection Pooling Best Practices",
                description="Review connection pool configuration and implement proper connection lifecycle management",
                category="long_term",
                priority="medium",
                estimated_time="2-3 days"
            ))
        
        elif root_cause.category == RootCauseCategory.MISCONFIGURATION:
            fixes.append(RemediationStep(
                step_number=step_num,
                title="Implement Configuration Validation",
                description="Add automated configuration validation in CI/CD pipeline",
                category="long_term",
                priority="high",
                estimated_time="1 week"
            ))
            step_num += 1
            fixes.append(RemediationStep(
                step_number=step_num,
                title="Configuration Change Management",
                description="Implement proper change management process with rollback capabilities",
                category="long_term",
                priority="medium",
                estimated_time="2-3 days"
            ))
        
        elif root_cause.category == RootCauseCategory.NETWORK_ISSUE:
            fixes.append(RemediationStep(
                step_number=step_num,
                title="Network Architecture Review",
                description="Review network architecture and implement redundancy for critical paths",
                category="long_term",
                priority="high",
                estimated_time="2-3 weeks"
            ))
        
        elif root_cause.category == RootCauseCategory.DEPENDENCY_OUTAGE:
            fixes.append(RemediationStep(
                step_number=step_num,
                title="Implement Circuit Breaker Pattern",
                description="Implement circuit breaker pattern to gracefully handle dependency failures",
                category="long_term",
                priority="high",
                estimated_time="1-2 weeks"
            ))
            step_num += 1
            fixes.append(RemediationStep(
                step_number=step_num,
                title="Add Dependency Health Checks",
                description="Implement health checks and monitoring for all critical dependencies",
                category="long_term",
                priority="medium",
                estimated_time="3-5 days"
            ))
        
        return fixes
    
    def _generate_monitoring_suggestions(self, root_cause: RootCause) -> List[Dict[str, Any]]:
        """Generate monitoring and alerting suggestions"""
        suggestions = []
        
        if root_cause.category == RootCauseCategory.RESOURCE_EXHAUSTION:
            resource_type = self._extract_resource_type(root_cause)
            suggestions.append({
                'metric': f'{resource_type.capitalize()} Usage',
                'threshold': '80%',
                'description': f'Alert when {resource_type} usage exceeds 80%',
                'recommended_tool': 'Prometheus, Datadog, or CloudWatch'
            })
        
        if root_cause.affected_services:
            suggestions.append({
                'metric': 'Error Rate',
                'threshold': '5 errors/minute',
                'description': f'Alert when error rate exceeds threshold for services: {", ".join(root_cause.affected_services[:3])}',
                'recommended_tool': 'ELK Stack, Splunk, or Grafana'
            })
        
        if root_cause.category == RootCauseCategory.DATABASE_ISSUE:
            suggestions.append({
                'metric': 'Database Connection Pool Usage',
                'threshold': '75%',
                'description': 'Alert when connection pool usage exceeds 75%',
                'recommended_tool': 'Database monitoring tools or APM'
            })
            suggestions.append({
                'metric': 'Database Query Duration',
                'threshold': '1 second',
                'description': 'Alert when slow queries detected',
                'recommended_tool': 'Database query analyzer'
            })
        
        if root_cause.category == RootCauseCategory.NETWORK_ISSUE:
            suggestions.append({
                'metric': 'Network Latency',
                'threshold': '100ms',
                'description': 'Alert when network latency exceeds threshold between services',
                'recommended_tool': 'Network monitoring tools or APM'
            })
        
        # Generic monitoring suggestions
        suggestions.append({
            'metric': 'Service Health',
            'threshold': 'Any degradation',
            'description': 'Implement health check endpoints and monitor service availability',
            'recommended_tool': 'Kubernetes probes, Consul, or custom health checks'
        })
        
        return suggestions
    
    def _generate_prevention_actions(self, root_cause: RootCause) -> List[RemediationStep]:
        """Generate preventive action recommendations"""
        actions = []
        step_num = 1
        
        actions.append(RemediationStep(
            step_number=step_num,
            title="Implement Comprehensive Logging",
            description="Ensure all services log structured data with trace IDs, correlation IDs, and proper log levels",
            category="prevention",
            priority="high",
            estimated_time="1-2 weeks"
        ))
        step_num += 1
        
        actions.append(RemediationStep(
            step_number=step_num,
            title="Set Up Automated Alerting",
            description="Configure alerts based on monitoring suggestions to catch issues early",
            category="prevention",
            priority="high",
            estimated_time="3-5 days"
        ))
        step_num += 1
        
        if root_cause.category == RootCauseCategory.APPLICATION_BUG:
            actions.append(RemediationStep(
                step_number=step_num,
                title="Improve Testing Coverage",
                description="Increase unit, integration, and end-to-end test coverage to catch bugs before production",
                category="prevention",
                priority="medium",
                estimated_time="Ongoing"
            ))
            step_num += 1
        
        if root_cause.category == RootCauseCategory.DEPLOYMENT_FAILURE:
            actions.append(RemediationStep(
                step_number=step_num,
                title="Implement Canary Deployments",
                description="Use canary deployments to gradually roll out changes and catch issues early",
                category="prevention",
                priority="high",
                estimated_time="2-3 weeks"
            ))
            step_num += 1
        
        actions.append(RemediationStep(
            step_number=step_num,
            title="Create Runbooks",
            description=f"Document runbooks for common issues related to: {root_cause.category.value}",
            category="prevention",
            priority="medium",
            estimated_time="1 week"
        ))
        
        return actions
    
    def _extract_resource_type(self, root_cause: RootCause) -> str:
        """Extract resource type from root cause"""
        title_lower = root_cause.title.lower()
        if 'memory' in title_lower:
            return 'memory'
        elif 'disk' in title_lower:
            return 'disk'
        elif 'connection' in title_lower:
            return 'connection'
        elif 'thread' in title_lower:
            return 'thread'
        else:
            return 'unknown'

