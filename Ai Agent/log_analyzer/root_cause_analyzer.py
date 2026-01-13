"""
Root Cause Analyzer Module
Identifies the most probable root cause(s) of incidents with confidence scoring
"""

from typing import List, Dict, Any, Optional
from dataclasses import dataclass
from enum import Enum
from collections import defaultdict

from .log_parser import ParsedLogEntry
from .anomaly_detector import Anomaly, AnomalyType
from .correlation_engine import CorrelationGroup, ServiceDependency


class RootCauseCategory(Enum):
    """Categories of root causes"""
    APPLICATION_BUG = "Application Bug"
    MISCONFIGURATION = "Misconfiguration"
    DATABASE_ISSUE = "Database Issue"
    NETWORK_ISSUE = "Network Issue"
    RESOURCE_EXHAUSTION = "Resource Exhaustion"
    DEPLOYMENT_FAILURE = "Deployment Failure"
    DEPENDENCY_OUTAGE = "Dependency Outage"
    SECURITY_ISSUE = "Security Issue"
    INFRASTRUCTURE_FAILURE = "Infrastructure Failure"
    DATA_ISSUE = "Data Issue"
    UNKNOWN = "Unknown"


@dataclass
class RootCause:
    """Represents an identified root cause"""
    category: RootCauseCategory
    title: str
    description: str
    confidence: float  # 0.0 to 1.0 (percentage)
    evidence: List[str]  # Log evidence supporting this root cause
    affected_services: List[str]
    affected_hosts: List[str]
    contributing_factors: List[str]
    timeline: Optional[Dict[str, Any]]


class RootCauseAnalyzer:
    """Analyzes anomalies and correlations to identify root causes"""
    
    def __init__(self):
        self.root_causes = []
    
    def analyze(self, logs: List[ParsedLogEntry], anomalies: List[Anomaly],
                correlations: Dict[str, Any]) -> List[RootCause]:
        """
        Analyze logs, anomalies, and correlations to identify root causes
        
        Args:
            logs: List of parsed log entries
            anomalies: List of detected anomalies
            correlations: Correlation analysis results
            
        Returns:
            List of identified root causes sorted by confidence
        """
        root_causes = []
        
        if not anomalies:
            # If no anomalies, check for other indicators
            root_causes.extend(self._analyze_without_anomalies(logs))
        else:
            # Analyze based on anomaly types
            root_causes.extend(self._analyze_by_anomaly_type(anomalies, correlations))
            
            # Analyze cascading failures
            if correlations.get('cascading_failures'):
                root_causes.extend(self._analyze_cascading_failures(
                    correlations['cascading_failures'], anomalies
                ))
            
            # Analyze resource issues
            resource_anomalies = [
                a for a in anomalies
                if a.anomaly_type == AnomalyType.RESOURCE_EXHAUSTION
            ]
            if resource_anomalies:
                root_causes.extend(self._analyze_resource_issues(resource_anomalies))
            
            # Analyze database issues
            db_anomalies = [
                a for a in anomalies
                if a.anomaly_type == AnomalyType.DATABASE_ERROR
            ]
            if db_anomalies:
                root_causes.extend(self._analyze_database_issues(db_anomalies, correlations))
            
            # Analyze connection issues
            conn_anomalies = [
                a for a in anomalies
                if a.anomaly_type == AnomalyType.CONNECTION_FAILURE
            ]
            if conn_anomalies:
                root_causes.extend(self._analyze_connection_issues(conn_anomalies, correlations))
        
        # Deduplicate and merge similar root causes
        root_causes = self._deduplicate_root_causes(root_causes)
        
        # Sort by confidence
        root_causes.sort(key=lambda x: x.confidence, reverse=True)
        
        return root_causes
    
    def _analyze_by_anomaly_type(self, anomalies: List[Anomaly],
                                 correlations: Dict[str, Any]) -> List[RootCause]:
        """Analyze root causes based on anomaly types"""
        root_causes = []
        
        # Group anomalies by type
        anomaly_groups = defaultdict(list)
        for anomaly in anomalies:
            anomaly_groups[anomaly.anomaly_type].append(anomaly)
        
        # Analyze each anomaly type
        for anomaly_type, anomaly_list in anomaly_groups.items():
            if anomaly_type == AnomalyType.EXCEPTION:
                root_causes.extend(self._analyze_exceptions(anomaly_list))
            elif anomaly_type == AnomalyType.REPEATED_FAILURE:
                root_causes.extend(self._analyze_repeated_failures(anomaly_list))
            elif anomaly_type == AnomalyType.TIMEOUT:
                root_causes.extend(self._analyze_timeouts(anomaly_list, correlations))
            elif anomaly_type == AnomalyType.ERROR_SPIKE:
                root_causes.extend(self._analyze_error_spikes(anomaly_list, correlations))
        
        return root_causes
    
    def _analyze_exceptions(self, anomalies: List[Anomaly]) -> List[RootCause]:
        """Analyze exception-based root causes"""
        root_causes = []
        
        # Group by exception type
        exception_groups = defaultdict(list)
        for anomaly in anomalies:
            exc_type = anomaly.metrics.get('exception_type', 'Unknown')
            exception_groups[exc_type].append(anomaly)
        
        for exc_type, exc_anomalies in exception_groups.items():
            all_services = set()
            all_hosts = set()
            evidence = []
            
            for anomaly in exc_anomalies:
                all_services.update(anomaly.affected_services)
                all_hosts.update(anomaly.affected_hosts)
                evidence.extend([
                    f"{log.message[:100]}..." if len(log.message) > 100 else log.message
                    for log in anomaly.log_entries[:5]  # Top 5 evidence entries
                ])
            
            # Determine if it's likely an application bug
            confidence = 0.85 if len(exc_anomalies) > 1 else 0.65
            
            root_causes.append(RootCause(
                category=RootCauseCategory.APPLICATION_BUG,
                title=f"Application Bug: {exc_type}",
                description=f"{exc_type} exception occurring in {len(exc_anomalies)} instances across {len(all_services)} service(s)",
                confidence=confidence,
                evidence=evidence[:10],  # Limit evidence
                affected_services=list(all_services),
                affected_hosts=list(all_hosts),
                contributing_factors=[f"Exception count: {len(exc_anomalies)}"],
                timeline=self._build_timeline(exc_anomalies)
            ))
        
        return root_causes
    
    def _analyze_repeated_failures(self, anomalies: List[Anomaly]) -> List[RootCause]:
        """Analyze repeated failure root causes"""
        root_causes = []
        
        for anomaly in anomalies:
            error_pattern = anomaly.metrics.get('error_pattern', 'Unknown error')
            count = anomaly.metrics.get('count', 0)
            
            # Determine root cause category
            if 'configuration' in error_pattern.lower() or 'config' in error_pattern.lower():
                category = RootCauseCategory.MISCONFIGURATION
                confidence = 0.75
            elif 'database' in error_pattern.lower() or 'sql' in error_pattern.lower():
                category = RootCauseCategory.DATABASE_ISSUE
                confidence = 0.80
            else:
                category = RootCauseCategory.APPLICATION_BUG
                confidence = 0.70
            
            root_causes.append(RootCause(
                category=category,
                title=f"Repeated Failure: {error_pattern[:50]}",
                description=f"Same error pattern repeated {count} times in {anomaly.affected_services[0] if anomaly.affected_services else 'unknown service'}",
                confidence=confidence,
                evidence=[
                    log.message[:100] + "..." if len(log.message) > 100 else log.message
                    for log in anomaly.log_entries[:5]
                ],
                affected_services=anomaly.affected_services,
                affected_hosts=anomaly.affected_hosts,
                contributing_factors=[f"Failure count: {count}"],
                timeline=self._build_timeline([anomaly])
            ))
        
        return root_causes
    
    def _analyze_timeouts(self, anomalies: List[Anomaly],
                         correlations: Dict[str, Any]) -> List[RootCause]:
        """Analyze timeout root causes"""
        root_causes = []
        
        for anomaly in anomalies:
            # Check if it's network-related
            dependencies = correlations.get('dependencies', [])
            network_deps = [
                d for d in dependencies
                if d.dependency_type == 'api' and d.source_service in anomaly.affected_services
            ]
            
            if network_deps:
                category = RootCauseCategory.NETWORK_ISSUE
                confidence = 0.75
                description = f"Network timeout affecting service-to-service communication"
            else:
                category = RootCauseCategory.DEPENDENCY_OUTAGE
                confidence = 0.70
                description = f"Timeout errors suggesting dependency service may be unavailable or slow"
            
            root_causes.append(RootCause(
                category=category,
                title="Timeout Issues",
                description=description,
                confidence=confidence,
                evidence=[
                    log.message[:100] + "..." if len(log.message) > 100 else log.message
                    for log in anomaly.log_entries[:5]
                ],
                affected_services=anomaly.affected_services,
                affected_hosts=anomaly.affected_hosts,
                contributing_factors=[f"Timeout count: {anomaly.metrics.get('count', 0)}"],
                timeline=self._build_timeline([anomaly])
            ))
        
        return root_causes
    
    def _analyze_error_spikes(self, anomalies: List[Anomaly],
                             correlations: Dict[str, Any]) -> List[RootCause]:
        """Analyze error spike root causes"""
        root_causes = []
        
        for anomaly in anomalies:
            spike_count = anomaly.metrics.get('spike_count', 0)
            avg_errors = anomaly.metrics.get('average', 0)
            
            # High spike suggests deployment or configuration change
            if spike_count > avg_errors * 5:
                category = RootCauseCategory.DEPLOYMENT_FAILURE
                confidence = 0.80
                description = f"Sudden error spike ({spike_count} errors) likely caused by recent deployment or configuration change"
            else:
                category = RootCauseCategory.APPLICATION_BUG
                confidence = 0.65
                description = f"Error spike detected: {spike_count} errors (normal: {avg_errors:.1f})"
            
            root_causes.append(RootCause(
                category=category,
                title="Error Spike",
                description=description,
                confidence=confidence,
                evidence=[
                    log.message[:100] + "..." if len(log.message) > 100 else log.message
                    for log in anomaly.log_entries[:5]
                ],
                affected_services=anomaly.affected_services,
                affected_hosts=anomaly.affected_hosts,
                contributing_factors=[
                    f"Spike magnitude: {spike_count / avg_errors:.1f}x normal"
                ],
                timeline=self._build_timeline([anomaly])
            ))
        
        return root_causes
    
    def _analyze_resource_issues(self, anomalies: List[Anomaly]) -> List[RootCause]:
        """Analyze resource exhaustion root causes"""
        root_causes = []
        
        for anomaly in anomalies:
            resource_type = anomaly.metrics.get('resource_type', 'unknown')
            
            root_causes.append(RootCause(
                category=RootCauseCategory.RESOURCE_EXHAUSTION,
                title=f"{resource_type.capitalize()} Exhaustion",
                description=f"{resource_type.capitalize()} resource exhausted, causing {len(anomaly.log_entries)} failures",
                confidence=0.90,  # High confidence for resource issues
                evidence=[
                    log.message[:100] + "..." if len(log.message) > 100 else log.message
                    for log in anomaly.log_entries[:5]
                ],
                affected_services=anomaly.affected_services,
                affected_hosts=anomaly.affected_hosts,
                contributing_factors=[f"Resource type: {resource_type}"],
                timeline=self._build_timeline([anomaly])
            ))
        
        return root_causes
    
    def _analyze_database_issues(self, anomalies: List[Anomaly],
                                correlations: Dict[str, Any]) -> List[RootCause]:
        """Analyze database-related root causes"""
        root_causes = []
        
        for anomaly in anomalies:
            # Check if it's a connection pool issue
            if 'connection pool' in ' '.join(log.message.lower() for log in anomaly.log_entries[:3]):
                description = "Database connection pool exhausted"
                confidence = 0.85
            elif 'deadlock' in ' '.join(log.message.lower() for log in anomaly.log_entries[:3]):
                description = "Database deadlock detected"
                confidence = 0.80
            else:
                description = "Database errors detected"
                confidence = 0.75
            
            root_causes.append(RootCause(
                category=RootCauseCategory.DATABASE_ISSUE,
                title="Database Issue",
                description=description,
                confidence=confidence,
                evidence=[
                    log.message[:100] + "..." if len(log.message) > 100 else log.message
                    for log in anomaly.log_entries[:5]
                ],
                affected_services=anomaly.affected_services,
                affected_hosts=anomaly.affected_hosts,
                contributing_factors=[f"Error count: {anomaly.metrics.get('count', 0)}"],
                timeline=self._build_timeline([anomaly])
            ))
        
        return root_causes
    
    def _analyze_connection_issues(self, anomalies: List[Anomaly],
                                   correlations: Dict[str, Any]) -> List[RootCause]:
        """Analyze connection failure root causes"""
        root_causes = []
        
        for anomaly in anomalies:
            # Determine if it's network or dependency issue
            dependencies = correlations.get('dependencies', [])
            affected_deps = [
                d for d in dependencies
                if d.source_service in anomaly.affected_services
            ]
            
            if affected_deps:
                category = RootCauseCategory.DEPENDENCY_OUTAGE
                description = f"Connection failures to dependent services: {', '.join(set(d.target_service for d in affected_deps))}"
                confidence = 0.75
            else:
                category = RootCauseCategory.NETWORK_ISSUE
                description = "Network connectivity issues detected"
                confidence = 0.70
            
            root_causes.append(RootCause(
                category=category,
                title="Connection Failure",
                description=description,
                confidence=confidence,
                evidence=[
                    log.message[:100] + "..." if len(log.message) > 100 else log.message
                    for log in anomaly.log_entries[:5]
                ],
                affected_services=anomaly.affected_services,
                affected_hosts=anomaly.affected_hosts,
                contributing_factors=[f"Failure count: {anomaly.metrics.get('count', 0)}"],
                timeline=self._build_timeline([anomaly])
            ))
        
        return root_causes
    
    def _analyze_cascading_failures(self, cascading_failures: List[Dict[str, Any]],
                                   anomalies: List[Anomaly]) -> List[RootCause]:
        """Analyze cascading failure root causes"""
        root_causes = []
        
        for cascade in cascading_failures:
            root_service = cascade['root_service']
            root_causes.append(RootCause(
                category=RootCauseCategory.DEPENDENCY_OUTAGE,
                title=f"Cascading Failure from {root_service}",
                description=f"Failure in {root_service} cascaded to dependent services: {', '.join(cascade['affected_dependencies'])}",
                confidence=cascade.get('confidence', 0.7),
                evidence=[f"Root service: {root_service}", f"Affected: {', '.join(cascade['affected_dependencies'])}"],
                affected_services=[root_service] + cascade['affected_dependencies'],
                affected_hosts=[],
                contributing_factors=[f"Root anomaly: {cascade['root_anomaly']}"],
                timeline=None
            ))
        
        return root_causes
    
    def _analyze_without_anomalies(self, logs: List[ParsedLogEntry]) -> List[RootCause]:
        """Analyze when no clear anomalies are detected"""
        # This is a fallback - in production, would use more sophisticated analysis
        return [
            RootCause(
                category=RootCauseCategory.UNKNOWN,
                title="Insufficient Data",
                description="No clear anomalies detected. Insufficient data to conclusively determine root cause.",
                confidence=0.0,
                evidence=[],
                affected_services=[],
                affected_hosts=[],
                contributing_factors=[],
                timeline=None
            )
        ]
    
    def _build_timeline(self, anomalies: List[Anomaly]) -> Optional[Dict[str, Any]]:
        """Build timeline for root cause"""
        if not anomalies:
            return None
        
        timestamps = []
        for anomaly in anomalies:
            if anomaly.start_time:
                timestamps.append(anomaly.start_time)
            if anomaly.end_time:
                timestamps.append(anomaly.end_time)
        
        if not timestamps:
            return None
        
        return {
            'start': min(timestamps).isoformat() if timestamps else None,
            'end': max(timestamps).isoformat() if timestamps else None,
            'duration_seconds': (max(timestamps) - min(timestamps)).total_seconds() if len(timestamps) > 1 else 0
        }
    
    def _deduplicate_root_causes(self, root_causes: List[RootCause]) -> List[RootCause]:
        """Deduplicate and merge similar root causes"""
        if not root_causes:
            return []
        
        # Group by category and similar titles
        grouped = defaultdict(list)
        for rc in root_causes:
            key = (rc.category, rc.title[:30])  # Use first 30 chars of title as key
            grouped[key].append(rc)
        
        merged = []
        for group in grouped.values():
            if len(group) == 1:
                merged.append(group[0])
            else:
                # Merge multiple root causes
                primary = group[0]
                for rc in group[1:]:
                    # Merge evidence
                    primary.evidence.extend(rc.evidence)
                    primary.affected_services.extend(rc.affected_services)
                    primary.affected_hosts.extend(rc.affected_hosts)
                    primary.contributing_factors.extend(rc.contributing_factors)
                    # Update confidence (average)
                    primary.confidence = (primary.confidence + rc.confidence) / 2
                
                # Deduplicate
                primary.evidence = list(set(primary.evidence))[:10]
                primary.affected_services = list(set(primary.affected_services))
                primary.affected_hosts = list(set(primary.affected_hosts))
                merged.append(primary)
        
        return merged

