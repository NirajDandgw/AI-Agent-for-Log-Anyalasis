"""
Anomaly Detection Module
Detects errors, exceptions, timeouts, resource exhaustion, and performance issues
"""

import re
from typing import List, Dict, Any, Optional
from dataclasses import dataclass
from datetime import datetime, timedelta
from collections import defaultdict, Counter
from enum import Enum

from .log_parser import ParsedLogEntry, LogLevel


class AnomalyType(Enum):
    """Types of anomalies that can be detected"""
    EXCEPTION = "Exception"
    REPEATED_FAILURE = "Repeated Failure"
    TIMEOUT = "Timeout"
    RESOURCE_EXHAUSTION = "Resource Exhaustion"
    ERROR_SPIKE = "Error Spike"
    PERFORMANCE_DEGRADATION = "Performance Degradation"
    CONNECTION_FAILURE = "Connection Failure"
    DATABASE_ERROR = "Database Error"
    NETWORK_ERROR = "Network Error"
    MEMORY_LEAK = "Memory Leak"
    DISK_SPACE = "Disk Space Issue"
    CONFIGURATION_ERROR = "Configuration Error"


@dataclass
class Anomaly:
    """Represents a detected anomaly"""
    anomaly_type: AnomalyType
    severity: str  # "low", "medium", "high", "critical"
    description: str
    affected_services: List[str]
    affected_hosts: List[str]
    start_time: Optional[datetime]
    end_time: Optional[datetime]
    log_entries: List[ParsedLogEntry]
    metrics: Dict[str, Any]
    confidence: float  # 0.0 to 1.0


class AnomalyDetector:
    """Detects anomalies, errors, and patterns in log data"""
    
    # Error patterns
    ERROR_KEYWORDS = [
        'exception', 'error', 'failed', 'failure', 'fatal', 'critical',
        'timeout', 'timed out', 'connection refused', 'connection reset',
        'out of memory', 'oom', 'disk full', 'no space left',
        'database error', 'sql error', 'connection pool',
        'deadlock', 'lock timeout', 'circuit breaker', 'fallback'
    ]
    
    # Timeout patterns
    TIMEOUT_PATTERNS = [
        'timeout', 'timed out', 'request timeout', 'connection timeout',
        'read timeout', 'write timeout', 'execution timeout'
    ]
    
    # Resource exhaustion patterns
    RESOURCE_PATTERNS = {
        'memory': ['out of memory', 'oom', 'memory limit', 'heap space', 'gc overhead'],
        'disk': ['disk full', 'no space left', 'disk quota', 'storage full'],
        'connection': ['connection pool', 'too many connections', 'max connections'],
        'thread': ['thread pool', 'thread limit', 'too many threads']
    }
    
    def __init__(self, time_window_minutes: int = 15):
        """
        Initialize anomaly detector
        
        Args:
            time_window_minutes: Time window for detecting spikes and patterns
        """
        self.time_window_minutes = time_window_minutes
    
    def detect(self, logs: List[ParsedLogEntry]) -> List[Anomaly]:
        """
        Detect all anomalies in the log set
        
        Args:
            logs: List of parsed log entries
            
        Returns:
            List of detected anomalies
        """
        anomalies = []
        
        if not logs:
            return anomalies
        
        # Filter error-level logs
        error_logs = [log for log in logs if log.level in [LogLevel.ERROR, LogLevel.FATAL, LogLevel.WARN]]
        
        # Detect different types of anomalies
        anomalies.extend(self._detect_exceptions(error_logs))
        anomalies.extend(self._detect_repeated_failures(error_logs))
        anomalies.extend(self._detect_timeouts(error_logs))
        anomalies.extend(self._detect_resource_exhaustion(error_logs))
        anomalies.extend(self._detect_error_spikes(logs))
        anomalies.extend(self._detect_connection_failures(error_logs))
        anomalies.extend(self._detect_database_errors(error_logs))
        anomalies.extend(self._detect_performance_degradation(logs))
        
        # Sort by severity and confidence
        anomalies.sort(key=lambda x: (
            self._severity_weight(x.severity),
            -x.confidence
        ), reverse=True)
        
        return anomalies
    
    def _detect_exceptions(self, logs: List[ParsedLogEntry]) -> List[Anomaly]:
        """Detect exceptions and stack traces"""
        anomalies = []
        exception_logs = []
        
        for log in logs:
            if log.stack_trace or any(keyword in log.message.lower() for keyword in ['exception', 'throw', 'thrown']):
                exception_logs.append(log)
        
        if exception_logs:
            # Group by exception type
            exception_types = defaultdict(list)
            for log in exception_logs:
                exc_type = self._extract_exception_type(log)
                exception_types[exc_type].append(log)
            
            for exc_type, exc_logs in exception_types.items():
                severity = self._calculate_severity(exc_logs)
                affected_services = list(set(log.service for log in exc_logs if log.service))
                affected_hosts = list(set(log.host for log in exc_logs if log.host))
                
                anomalies.append(Anomaly(
                    anomaly_type=AnomalyType.EXCEPTION,
                    severity=severity,
                    description=f"{exc_type} exception detected ({len(exc_logs)} occurrences)",
                    affected_services=affected_services,
                    affected_hosts=affected_hosts,
                    start_time=min((log.timestamp for log in exc_logs if log.timestamp), default=None),
                    end_time=max((log.timestamp for log in exc_logs if log.timestamp), default=None),
                    log_entries=exc_logs,
                    metrics={'count': len(exc_logs), 'exception_type': exc_type},
                    confidence=0.9 if len(exc_logs) > 1 else 0.7
                ))
        
        return anomalies
    
    def _detect_repeated_failures(self, logs: List[ParsedLogEntry]) -> List[Anomaly]:
        """Detect repeated failures of the same type"""
        anomalies = []
        
        # Group by service and error message pattern
        failure_groups = defaultdict(list)
        for log in logs:
            if log.service and log.level in [LogLevel.ERROR, LogLevel.FATAL]:
                key = (log.service, self._normalize_error_message(log.message))
                failure_groups[key].append(log)
        
        for (service, error_pattern), failure_logs in failure_groups.items():
            if len(failure_logs) >= 3:  # Threshold for repeated failures
                severity = "high" if len(failure_logs) >= 10 else "medium"
                
                anomalies.append(Anomaly(
                    anomaly_type=AnomalyType.REPEATED_FAILURE,
                    severity=severity,
                    description=f"Repeated failures in {service}: {error_pattern[:50]}... ({len(failure_logs)} occurrences)",
                    affected_services=[service],
                    affected_hosts=list(set(log.host for log in failure_logs if log.host)),
                    start_time=min((log.timestamp for log in failure_logs if log.timestamp), default=None),
                    end_time=max((log.timestamp for log in failure_logs if log.timestamp), default=None),
                    log_entries=failure_logs,
                    metrics={'count': len(failure_logs), 'error_pattern': error_pattern},
                    confidence=0.85
                ))
        
        return anomalies
    
    def _detect_timeouts(self, logs: List[ParsedLogEntry]) -> List[Anomaly]:
        """Detect timeout-related errors"""
        anomalies = []
        timeout_logs = []
        
        for log in logs:
            if any(pattern in log.message.lower() for pattern in self.TIMEOUT_PATTERNS):
                timeout_logs.append(log)
        
        if timeout_logs:
            affected_services = list(set(log.service for log in timeout_logs if log.service))
            
            anomalies.append(Anomaly(
                anomaly_type=AnomalyType.TIMEOUT,
                severity="high" if len(timeout_logs) >= 5 else "medium",
                description=f"Timeout errors detected ({len(timeout_logs)} occurrences)",
                affected_services=affected_services,
                affected_hosts=list(set(log.host for log in timeout_logs if log.host)),
                start_time=min((log.timestamp for log in timeout_logs if log.timestamp), default=None),
                end_time=max((log.timestamp for log in timeout_logs if log.timestamp), default=None),
                log_entries=timeout_logs,
                metrics={'count': len(timeout_logs)},
                confidence=0.8
            ))
        
        return anomalies
    
    def _detect_resource_exhaustion(self, logs: List[ParsedLogEntry]) -> List[Anomaly]:
        """Detect resource exhaustion issues"""
        anomalies = []
        
        for resource_type, patterns in self.RESOURCE_PATTERNS.items():
            resource_logs = []
            for log in logs:
                if any(pattern in log.message.lower() for pattern in patterns):
                    resource_logs.append(log)
            
            if resource_logs:
                anomalies.append(Anomaly(
                    anomaly_type=AnomalyType.RESOURCE_EXHAUSTION,
                    severity="critical" if resource_type in ['memory', 'disk'] else "high",
                    description=f"{resource_type.capitalize()} exhaustion detected ({len(resource_logs)} occurrences)",
                    affected_services=list(set(log.service for log in resource_logs if log.service)),
                    affected_hosts=list(set(log.host for log in resource_logs if log.host)),
                    start_time=min((log.timestamp for log in resource_logs if log.timestamp), default=None),
                    end_time=max((log.timestamp for log in resource_logs if log.timestamp), default=None),
                    log_entries=resource_logs,
                    metrics={'count': len(resource_logs), 'resource_type': resource_type},
                    confidence=0.9
                ))
        
        return anomalies
    
    def _detect_error_spikes(self, logs: List[ParsedLogEntry]) -> List[Anomaly]:
        """Detect sudden spikes in error rates"""
        anomalies = []
        
        if not logs or len(logs) < 10:
            return anomalies
        
        # Group errors by time window
        error_logs = [log for log in logs if log.level in [LogLevel.ERROR, LogLevel.FATAL]]
        if not error_logs:
            return anomalies
        
        # Calculate error rate over time windows
        time_windows = defaultdict(int)
        for log in error_logs:
            if log.timestamp:
                window_key = log.timestamp.replace(second=0, microsecond=0)
                time_windows[window_key] += 1
        
        if not time_windows:
            return anomalies
        
        # Find spikes (windows with significantly more errors)
        avg_errors = sum(time_windows.values()) / len(time_windows)
        threshold = avg_errors * 3  # 3x average is considered a spike
        
        spike_windows = {k: v for k, v in time_windows.items() if v >= threshold}
        
        if spike_windows:
            max_spike = max(spike_windows.items(), key=lambda x: x[1])
            spike_logs = [log for log in error_logs 
                         if log.timestamp and log.timestamp.replace(second=0, microsecond=0) in spike_windows]
            
            anomalies.append(Anomaly(
                anomaly_type=AnomalyType.ERROR_SPIKE,
                severity="high" if max_spike[1] >= 20 else "medium",
                description=f"Error spike detected: {max_spike[1]} errors at {max_spike[0]} (avg: {avg_errors:.1f})",
                affected_services=list(set(log.service for log in spike_logs if log.service)),
                affected_hosts=list(set(log.host for log in spike_logs if log.host)),
                start_time=min(spike_windows.keys()),
                end_time=max(spike_windows.keys()),
                log_entries=spike_logs,
                metrics={'spike_count': max_spike[1], 'average': avg_errors, 'spike_windows': len(spike_windows)},
                confidence=0.75
            ))
        
        return anomalies
    
    def _detect_connection_failures(self, logs: List[ParsedLogEntry]) -> List[Anomaly]:
        """Detect connection-related failures"""
        anomalies = []
        connection_logs = []
        
        connection_keywords = [
            'connection refused', 'connection reset', 'connection timeout',
            'connection pool', 'cannot connect', 'failed to connect',
            'connection closed', 'broken pipe'
        ]
        
        for log in logs:
            if any(keyword in log.message.lower() for keyword in connection_keywords):
                connection_logs.append(log)
        
        if connection_logs:
            anomalies.append(Anomaly(
                anomaly_type=AnomalyType.CONNECTION_FAILURE,
                severity="high" if len(connection_logs) >= 5 else "medium",
                description=f"Connection failures detected ({len(connection_logs)} occurrences)",
                affected_services=list(set(log.service for log in connection_logs if log.service)),
                affected_hosts=list(set(log.host for log in connection_logs if log.host)),
                start_time=min((log.timestamp for log in connection_logs if log.timestamp), default=None),
                end_time=max((log.timestamp for log in connection_logs if log.timestamp), default=None),
                log_entries=connection_logs,
                metrics={'count': len(connection_logs)},
                confidence=0.8
            ))
        
        return anomalies
    
    def _detect_database_errors(self, logs: List[ParsedLogEntry]) -> List[Anomaly]:
        """Detect database-related errors"""
        anomalies = []
        db_logs = []
        
        db_keywords = [
            'database error', 'sql error', 'query failed', 'deadlock',
            'lock timeout', 'transaction failed', 'connection pool',
            'database connection', 'sql exception'
        ]
        
        for log in logs:
            if any(keyword in log.message.lower() for keyword in db_keywords):
                db_logs.append(log)
        
        if db_logs:
            anomalies.append(Anomaly(
                anomaly_type=AnomalyType.DATABASE_ERROR,
                severity="high",
                description=f"Database errors detected ({len(db_logs)} occurrences)",
                affected_services=list(set(log.service for log in db_logs if log.service)),
                affected_hosts=list(set(log.host for log in db_logs if log.host)),
                start_time=min((log.timestamp for log in db_logs if log.timestamp), default=None),
                end_time=max((log.timestamp for log in db_logs if log.timestamp), default=None),
                log_entries=db_logs,
                metrics={'count': len(db_logs)},
                confidence=0.85
            ))
        
        return anomalies
    
    def _detect_performance_degradation(self, logs: List[ParsedLogEntry]) -> List[Anomaly]:
        """Detect performance degradation patterns"""
        # This is a simplified version - in production, would analyze response times, latency metrics
        anomalies = []
        
        # Look for slow query warnings, high latency messages
        perf_keywords = ['slow query', 'high latency', 'performance degradation', 'response time']
        perf_logs = [log for log in logs if any(kw in log.message.lower() for kw in perf_keywords)]
        
        if perf_logs:
            anomalies.append(Anomaly(
                anomaly_type=AnomalyType.PERFORMANCE_DEGRADATION,
                severity="medium",
                description=f"Performance degradation indicators detected ({len(perf_logs)} occurrences)",
                affected_services=list(set(log.service for log in perf_logs if log.service)),
                affected_hosts=list(set(log.host for log in perf_logs if log.host)),
                start_time=min((log.timestamp for log in perf_logs if log.timestamp), default=None),
                end_time=max((log.timestamp for log in perf_logs if log.timestamp), default=None),
                log_entries=perf_logs,
                metrics={'count': len(perf_logs)},
                confidence=0.6
            ))
        
        return anomalies
    
    def _extract_exception_type(self, log: ParsedLogEntry) -> str:
        """Extract exception type from log"""
        if log.stack_trace:
            lines = log.stack_trace.split('\n')
            for line in lines:
                if 'Exception' in line or 'Error' in line:
                    # Extract class name
                    match = re.search(r'([A-Z][a-zA-Z0-9_]*Exception|[A-Z][a-zA-Z0-9_]*Error)', line)
                    if match:
                        return match.group(1)
        
        # Fallback to message analysis
        message = log.message
        match = re.search(r'([A-Z][a-zA-Z0-9_]*Exception|[A-Z][a-zA-Z0-9_]*Error)', message)
        if match:
            return match.group(1)
        
        return "UnknownException"
    
    def _normalize_error_message(self, message: str) -> str:
        """Normalize error message for grouping"""
        # Remove variable parts (numbers, IDs, etc.)
        normalized = re.sub(r'\d+', 'N', message)
        normalized = re.sub(r'[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}', 'UUID', normalized)
        return normalized[:100]  # Limit length
    
    def _calculate_severity(self, logs: List[ParsedLogEntry]) -> str:
        """Calculate severity based on log levels and count"""
        if not logs:
            return "low"
        
        fatal_count = sum(1 for log in logs if log.level == LogLevel.FATAL)
        error_count = sum(1 for log in logs if log.level == LogLevel.ERROR)
        
        if fatal_count > 0 or error_count >= 20:
            return "critical"
        elif error_count >= 10:
            return "high"
        elif error_count >= 5:
            return "medium"
        else:
            return "low"
    
    def _severity_weight(self, severity: str) -> int:
        """Convert severity to weight for sorting"""
        weights = {"critical": 4, "high": 3, "medium": 2, "low": 1}
        return weights.get(severity, 0)

