"""
Correlation Engine Module
Correlates events across distributed systems using trace IDs, time windows, and dependencies
"""

from typing import List, Dict, Any, Optional, Set, Tuple
from dataclasses import dataclass
from datetime import datetime, timedelta
from collections import defaultdict

from .log_parser import ParsedLogEntry
from .anomaly_detector import Anomaly


@dataclass
class CorrelationGroup:
    """Represents a group of correlated log entries"""
    correlation_id: Optional[str]
    trace_id: Optional[str]
    service: Optional[str]
    log_entries: List[ParsedLogEntry]
    time_span: Tuple[Optional[datetime], Optional[datetime]]
    related_anomalies: List[Anomaly]


@dataclass
class ServiceDependency:
    """Represents a dependency relationship between services"""
    source_service: str
    target_service: str
    dependency_type: str  # "database", "api", "message_queue", etc.
    evidence_count: int
    failure_correlation: float  # 0.0 to 1.0


class CorrelationEngine:
    """Correlates logs across distributed systems"""
    
    def __init__(self, time_window_seconds: int = 60):
        """
        Initialize correlation engine
        
        Args:
            time_window_seconds: Time window for correlating events
        """
        self.time_window_seconds = time_window_seconds
    
    def correlate(self, logs: List[ParsedLogEntry], anomalies: List[Anomaly]) -> Dict[str, Any]:
        """
        Correlate logs and anomalies to identify relationships
        
        Args:
            logs: List of parsed log entries
            anomalies: List of detected anomalies
            
        Returns:
            Dictionary with correlation results
        """
        # Correlate by trace ID
        trace_groups = self._correlate_by_trace_id(logs, anomalies)
        
        # Correlate by time window
        time_groups = self._correlate_by_time_window(logs, anomalies)
        
        # Identify service dependencies
        dependencies = self._identify_dependencies(logs, anomalies)
        
        # Identify cascading failures
        cascading_failures = self._detect_cascading_failures(anomalies, dependencies)
        
        return {
            'trace_correlations': trace_groups,
            'time_correlations': time_groups,
            'dependencies': dependencies,
            'cascading_failures': cascading_failures,
            'impact_analysis': self._analyze_impact(logs, anomalies, dependencies)
        }
    
    def _correlate_by_trace_id(self, logs: List[ParsedLogEntry], anomalies: List[Anomaly]) -> List[CorrelationGroup]:
        """Correlate logs by trace ID or correlation ID"""
        trace_groups = defaultdict(list)
        
        # Group logs by trace ID
        for log in logs:
            trace_id = log.trace_id or log.correlation_id
            if trace_id:
                trace_groups[trace_id].append(log)
        
        # Create correlation groups
        groups = []
        for trace_id, trace_logs in trace_groups.items():
            if len(trace_logs) > 1:  # Only groups with multiple entries
                timestamps = [log.timestamp for log in trace_logs if log.timestamp]
                related_anomalies = [
                    anomaly for anomaly in anomalies
                    if any(log in anomaly.log_entries for log in trace_logs)
                ]
                
                groups.append(CorrelationGroup(
                    correlation_id=None,
                    trace_id=trace_id,
                    service=None,
                    log_entries=trace_logs,
                    time_span=(
                        min(timestamps) if timestamps else None,
                        max(timestamps) if timestamps else None
                    ),
                    related_anomalies=related_anomalies
                ))
        
        return groups
    
    def _correlate_by_time_window(self, logs: List[ParsedLogEntry], anomalies: List[Anomaly]) -> List[CorrelationGroup]:
        """Correlate logs within time windows"""
        if not logs:
            return []
        
        # Sort logs by timestamp
        sorted_logs = sorted(
            [log for log in logs if log.timestamp],
            key=lambda x: x.timestamp
        )
        
        if not sorted_logs:
            return []
        
        groups = []
        current_group = [sorted_logs[0]]
        window_start = sorted_logs[0].timestamp
        
        for log in sorted_logs[1:]:
            if log.timestamp and (log.timestamp - window_start).total_seconds() <= self.time_window_seconds:
                current_group.append(log)
            else:
                # Start new group
                if len(current_group) > 1:
                    related_anomalies = [
                        anomaly for anomaly in anomalies
                        if any(l in anomaly.log_entries for l in current_group)
                    ]
                    groups.append(CorrelationGroup(
                        correlation_id=None,
                        trace_id=None,
                        service=None,
                        log_entries=current_group,
                        time_span=(current_group[0].timestamp, current_group[-1].timestamp),
                        related_anomalies=related_anomalies
                    ))
                current_group = [log]
                window_start = log.timestamp
        
        # Add last group
        if len(current_group) > 1:
            related_anomalies = [
                anomaly for anomaly in anomalies
                if any(l in anomaly.log_entries for l in current_group)
            ]
            groups.append(CorrelationGroup(
                correlation_id=None,
                trace_id=None,
                service=None,
                log_entries=current_group,
                time_span=(current_group[0].timestamp, current_group[-1].timestamp),
                related_anomalies=related_anomalies
            ))
        
        return groups
    
    def _identify_dependencies(self, logs: List[ParsedLogEntry], anomalies: List[Anomaly]) -> List[ServiceDependency]:
        """Identify service dependencies from logs"""
        dependencies = []
        dependency_evidence = defaultdict(lambda: defaultdict(int))
        
        # Look for service-to-service calls in logs
        for log in logs:
            if log.service:
                # Look for references to other services in messages
                message = log.message.lower()
                
                # Database dependencies
                if any(db in message for db in ['database', 'mysql', 'postgresql', 'mongodb', 'oracle', 'redis']):
                    db_name = self._extract_database_name(message)
                    if db_name:
                        dependency_evidence[log.service][f"db:{db_name}"] += 1
                
                # API/HTTP dependencies
                if 'http' in message or 'api' in message or 'service' in message:
                    target_service = self._extract_service_name(message)
                    if target_service and target_service != log.service:
                        dependency_evidence[log.service][f"api:{target_service}"] += 1
                
                # Message queue dependencies
                if any(mq in message for mq in ['kafka', 'rabbitmq', 'activemq', 'queue']):
                    mq_name = self._extract_mq_name(message)
                    if mq_name:
                        dependency_evidence[log.service][f"mq:{mq_name}"] += 1
        
        # Convert evidence to ServiceDependency objects
        for source, targets in dependency_evidence.items():
            for target_key, count in targets.items():
                dep_type, target = target_key.split(':', 1)
                dependencies.append(ServiceDependency(
                    source_service=source,
                    target_service=target,
                    dependency_type=dep_type,
                    evidence_count=count,
                    failure_correlation=self._calculate_failure_correlation(
                        source, target, anomalies
                    )
                ))
        
        return dependencies
    
    def _detect_cascading_failures(self, anomalies: List[Anomaly], dependencies: List[ServiceDependency]) -> List[Dict[str, Any]]:
        """Identify cascading failures based on dependencies"""
        cascading_failures = []
        
        # Build dependency graph
        dep_graph = defaultdict(list)
        for dep in dependencies:
            dep_graph[dep.source_service].append(dep.target_service)
        
        # Find anomalies that might have cascaded
        for anomaly in anomalies:
            if not anomaly.affected_services:
                continue
            
            # Check if this anomaly might have caused failures in dependent services
            for service in anomaly.affected_services:
                if service in dep_graph:
                    dependent_services = dep_graph[service]
                    # Check if any dependent services also have anomalies
                    dependent_anomalies = [
                        a for a in anomalies
                        if a != anomaly and any(
                            ds in a.affected_services for ds in dependent_services
                        )
                    ]
                    
                    if dependent_anomalies:
                        cascading_failures.append({
                            'root_service': service,
                            'root_anomaly': anomaly.anomaly_type.value,
                            'affected_dependencies': dependent_services,
                            'dependent_anomalies': [a.anomaly_type.value for a in dependent_anomalies],
                            'confidence': 0.7
                        })
        
        return cascading_failures
    
    def _analyze_impact(self, logs: List[ParsedLogEntry], anomalies: List[Anomaly], 
                       dependencies: List[ServiceDependency]) -> Dict[str, Any]:
        """Analyze the impact of anomalies"""
        # Count affected services
        all_affected_services = set()
        all_affected_hosts = set()
        
        for anomaly in anomalies:
            all_affected_services.update(anomaly.affected_services)
            all_affected_hosts.update(anomaly.affected_hosts)
        
        # Calculate impact score
        impact_score = len(all_affected_services) * 10 + len(all_affected_hosts) * 5
        
        # Identify upstream and downstream impact
        upstream_services = set()
        downstream_services = set()
        
        for dep in dependencies:
            if dep.source_service in all_affected_services:
                downstream_services.add(dep.target_service)
            if dep.target_service in all_affected_services:
                upstream_services.add(dep.source_service)
        
        return {
            'affected_services': list(all_affected_services),
            'affected_hosts': list(all_affected_hosts),
            'impact_score': impact_score,
            'upstream_services': list(upstream_services),
            'downstream_services': list(downstream_services),
            'total_anomalies': len(anomalies),
            'critical_anomalies': len([a for a in anomalies if a.severity == 'critical'])
        }
    
    def _extract_database_name(self, message: str) -> Optional[str]:
        """Extract database name from log message"""
        import re
        patterns = [
            r'(?:database|db|database server)[:\s]+([a-zA-Z0-9_]+)',
            r'(mysql|postgresql|mongodb|oracle|redis|mssql)',
        ]
        for pattern in patterns:
            match = re.search(pattern, message, re.IGNORECASE)
            if match:
                return match.group(1)
        return None
    
    def _extract_service_name(self, message: str) -> Optional[str]:
        """Extract service name from log message"""
        import re
        patterns = [
            r'(?:calling|called|service|api)[:\s]+([a-zA-Z0-9\-_]+)',
            r'https?://([a-zA-Z0-9\-_]+)',
        ]
        for pattern in patterns:
            match = re.search(pattern, message, re.IGNORECASE)
            if match:
                return match.group(1)
        return None
    
    def _extract_mq_name(self, message: str) -> Optional[str]:
        """Extract message queue name from log message"""
        import re
        patterns = [
            r'(kafka|rabbitmq|activemq|sqs)',
            r'(?:queue|topic)[:\s]+([a-zA-Z0-9\-_]+)',
        ]
        for pattern in patterns:
            match = re.search(pattern, message, re.IGNORECASE)
            if match:
                return match.group(1) if match.groups() else match.group(0)
        return None
    
    def _calculate_failure_correlation(self, source: str, target: str, anomalies: List[Anomaly]) -> float:
        """Calculate correlation between failures in source and target services"""
        source_anomalies = [a for a in anomalies if source in a.affected_services]
        target_anomalies = [a for a in anomalies if target in a.affected_services]
        
        if not source_anomalies or not target_anomalies:
            return 0.0
        
        # Check if failures occurred in similar time windows
        source_times = [
            a.start_time for a in source_anomalies if a.start_time
        ]
        target_times = [
            a.start_time for a in target_anomalies if a.start_time
        ]
        
        if not source_times or not target_times:
            return 0.3  # Low correlation if no timestamps
        
        # Calculate temporal correlation
        correlated_count = 0
        for st in source_times:
            for tt in target_times:
                if abs((st - tt).total_seconds()) <= self.time_window_seconds:
                    correlated_count += 1
                    break
        
        return min(correlated_count / len(source_anomalies), 1.0)

