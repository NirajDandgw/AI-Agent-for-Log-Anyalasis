"""
Log Parser and Normalization Module
Handles multiple log formats and extracts key fields
"""

import re
import json
from datetime import datetime
from typing import List, Dict, Any, Optional, Union
from dataclasses import dataclass
from enum import Enum


class LogLevel(Enum):
    """Standard log levels"""
    DEBUG = "DEBUG"
    INFO = "INFO"
    WARN = "WARN"
    ERROR = "ERROR"
    FATAL = "FATAL"
    CRITICAL = "CRITICAL"


@dataclass
class ParsedLogEntry:
    """Normalized log entry structure"""
    timestamp: Optional[datetime]
    level: Optional[LogLevel]
    host: Optional[str]
    pod_id: Optional[str]
    container_id: Optional[str]
    service: Optional[str]
    trace_id: Optional[str]
    correlation_id: Optional[str]
    message: str
    stack_trace: Optional[str]
    error_code: Optional[str]
    raw_log: str
    metadata: Dict[str, Any]


class LogParser:
    """Parses and normalizes logs from multiple sources and formats"""
    
    # Common timestamp patterns
    TIMESTAMP_PATTERNS = [
        r'\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?',  # ISO 8601
        r'\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?',  # YYYY/MM/DD HH:MM:SS
        r'\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?)\]',  # [YYYY-MM-DD HH:MM:SS]
    ]
    
    # Log level patterns
    LEVEL_PATTERNS = {
        LogLevel.DEBUG: re.compile(r'\b(DEBUG|debug|Debug)\b', re.IGNORECASE),
        LogLevel.INFO: re.compile(r'\b(INFO|info|Information|INFORMATION)\b', re.IGNORECASE),
        LogLevel.WARN: re.compile(r'\b(WARN|WARNING|warning|warn)\b', re.IGNORECASE),
        LogLevel.ERROR: re.compile(r'\b(ERROR|error|Error|ERR|err)\b', re.IGNORECASE),
        LogLevel.FATAL: re.compile(r'\b(FATAL|fatal|Fatal|CRITICAL|critical|Critical)\b', re.IGNORECASE),
    }
    
    def __init__(self):
        self.parsed_count = 0
        self.failed_count = 0
    
    def parse(self, log_input: Union[str, List[str], Dict]) -> List[ParsedLogEntry]:
        """
        Parse logs from various input formats
        
        Args:
            log_input: Can be a string, list of strings, or JSON object
            
        Returns:
            List of normalized ParsedLogEntry objects
        """
        parsed_logs = []
        
        if isinstance(log_input, dict):
            # JSON object or structured data
            parsed_logs = self._parse_json(log_input)
        elif isinstance(log_input, list):
            # List of log entries
            for entry in log_input:
                if isinstance(entry, dict):
                    parsed_logs.extend(self._parse_json(entry))
                elif isinstance(entry, str):
                    parsed_logs.append(self._parse_text(entry))
        elif isinstance(log_input, str):
            # Single log entry or multiline
            if log_input.strip().startswith('{') or log_input.strip().startswith('['):
                try:
                    json_data = json.loads(log_input)
                    parsed_logs = self._parse_json(json_data)
                except json.JSONDecodeError:
                    parsed_logs = [self._parse_text(log_input)]
            else:
                # Split by newlines if multiline
                lines = log_input.split('\n')
                for line in lines:
                    if line.strip():
                        parsed_logs.append(self._parse_text(line))
        
        self.parsed_count += len(parsed_logs)
        return parsed_logs
    
    def _parse_json(self, json_data: Union[Dict, List]) -> List[ParsedLogEntry]:
        """Parse JSON-structured logs"""
        parsed_logs = []
        
        if isinstance(json_data, list):
            for item in json_data:
                parsed_logs.append(self._parse_json_entry(item))
        else:
            parsed_logs.append(self._parse_json_entry(json_data))
        
        return parsed_logs
    
    def _parse_json_entry(self, entry: Dict) -> ParsedLogEntry:
        """Parse a single JSON log entry"""
        # Extract common fields
        timestamp = self._extract_timestamp(entry.get('timestamp') or entry.get('time') or entry.get('@timestamp'))
        level = self._extract_level(entry.get('level') or entry.get('severity') or entry.get('log_level'))
        message = entry.get('message') or entry.get('msg') or entry.get('log') or str(entry)
        
        return ParsedLogEntry(
            timestamp=timestamp,
            level=level,
            host=entry.get('host') or entry.get('hostname') or entry.get('server'),
            pod_id=entry.get('pod') or entry.get('pod_id') or entry.get('podName'),
            container_id=entry.get('container') or entry.get('container_id') or entry.get('containerId'),
            service=entry.get('service') or entry.get('app') or entry.get('application') or entry.get('service_name'),
            trace_id=entry.get('trace_id') or entry.get('traceId') or entry.get('traceID') or entry.get('requestId'),
            correlation_id=entry.get('correlation_id') or entry.get('correlationId') or entry.get('correlationID'),
            message=message,
            stack_trace=entry.get('stack_trace') or entry.get('stackTrace') or entry.get('exception'),
            error_code=entry.get('error_code') or entry.get('errorCode') or entry.get('code'),
            raw_log=json.dumps(entry),
            metadata={k: v for k, v in entry.items() if k not in [
                'timestamp', 'time', '@timestamp', 'level', 'severity', 'log_level',
                'message', 'msg', 'log', 'host', 'hostname', 'server', 'pod', 'pod_id',
                'podName', 'container', 'container_id', 'containerId', 'service', 'app',
                'application', 'service_name', 'trace_id', 'traceId', 'traceID', 'requestId',
                'correlation_id', 'correlationId', 'correlationID', 'stack_trace',
                'stackTrace', 'exception', 'error_code', 'errorCode', 'code'
            ]}
        )
    
    def _parse_text(self, log_line: str) -> ParsedLogEntry:
        """Parse plain text log entry"""
        # Try to extract timestamp
        timestamp = None
        for pattern in self.TIMESTAMP_PATTERNS:
            match = re.search(pattern, log_line)
            if match:
                try:
                    ts_str = match.group(1) if match.groups() else match.group(0)
                    timestamp = self._parse_timestamp(ts_str)
                    break
                except:
                    continue
        
        # Extract log level
        level = self._extract_level_from_text(log_line)
        
        # Extract trace/correlation IDs
        trace_id = self._extract_id(log_line, ['trace', 'request', 'transaction'])
        correlation_id = self._extract_id(log_line, ['correlation', 'corr'])
        
        # Extract host/pod/container
        host = self._extract_host(log_line)
        pod_id = self._extract_id(log_line, ['pod', 'podid'])
        container_id = self._extract_id(log_line, ['container', 'containerid'])
        
        # Extract service name
        service = self._extract_service(log_line)
        
        # Extract error code
        error_code = self._extract_error_code(log_line)
        
        # Extract stack trace (if present)
        stack_trace = self._extract_stack_trace(log_line)
        
        return ParsedLogEntry(
            timestamp=timestamp,
            level=level,
            host=host,
            pod_id=pod_id,
            container_id=container_id,
            service=service,
            trace_id=trace_id,
            correlation_id=correlation_id,
            message=log_line,
            stack_trace=stack_trace,
            error_code=error_code,
            raw_log=log_line,
            metadata={}
        )
    
    def _extract_timestamp(self, ts_value: Any) -> Optional[datetime]:
        """Extract and parse timestamp from various formats"""
        if not ts_value:
            return None
        
        if isinstance(ts_value, datetime):
            return ts_value
        
        if isinstance(ts_value, (int, float)):
            # Unix timestamp
            try:
                return datetime.fromtimestamp(ts_value / 1000 if ts_value > 1e10 else ts_value)
            except:
                return None
        
        return self._parse_timestamp(str(ts_value))
    
    def _parse_timestamp(self, ts_str: str) -> Optional[datetime]:
        """Parse timestamp string"""
        formats = [
            '%Y-%m-%dT%H:%M:%S.%fZ',
            '%Y-%m-%dT%H:%M:%SZ',
            '%Y-%m-%d %H:%M:%S.%f',
            '%Y-%m-%d %H:%M:%S',
            '%Y/%m/%d %H:%M:%S.%f',
            '%Y/%m/%d %H:%M:%S',
        ]
        
        for fmt in formats:
            try:
                return datetime.strptime(ts_str[:len(fmt.replace('.%f', '').replace('Z', ''))], fmt.replace('.%f', '').replace('Z', ''))
            except:
                continue
        
        return None
    
    def _extract_level(self, level_value: Any) -> Optional[LogLevel]:
        """Extract log level from value"""
        if not level_value:
            return None
        
        level_str = str(level_value).upper()
        for level in LogLevel:
            if level.value == level_str or level_str.startswith(level.value):
                return level
        
        return None
    
    def _extract_level_from_text(self, text: str) -> Optional[LogLevel]:
        """Extract log level from text"""
        for level, pattern in self.LEVEL_PATTERNS.items():
            if pattern.search(text):
                return level
        return None
    
    def _extract_id(self, text: str, keywords: List[str]) -> Optional[str]:
        """Extract ID (trace, correlation, etc.) from text"""
        for keyword in keywords:
            patterns = [
                rf'{keyword}[_-]?id[:\s=]+([a-zA-Z0-9\-]+)',
                rf'{keyword}[:\s=]+([a-zA-Z0-9\-]+)',
            ]
            for pattern in patterns:
                match = re.search(pattern, text, re.IGNORECASE)
                if match:
                    return match.group(1)
        return None
    
    def _extract_host(self, text: str) -> Optional[str]:
        """Extract hostname from log"""
        patterns = [
            r'host[:\s=]+([a-zA-Z0-9\-\.]+)',
            r'\[([a-zA-Z0-9\-\.]+)\]',  # [hostname]
        ]
        for pattern in patterns:
            match = re.search(pattern, text, re.IGNORECASE)
            if match:
                return match.group(1)
        return None
    
    def _extract_service(self, text: str) -> Optional[str]:
        """Extract service/application name"""
        patterns = [
            r'service[:\s=]+([a-zA-Z0-9\-_]+)',
            r'app[:\s=]+([a-zA-Z0-9\-_]+)',
            r'application[:\s=]+([a-zA-Z0-9\-_]+)',
        ]
        for pattern in patterns:
            match = re.search(pattern, text, re.IGNORECASE)
            if match:
                return match.group(1)
        return None
    
    def _extract_error_code(self, text: str) -> Optional[str]:
        """Extract error code"""
        patterns = [
            r'error[_-]?code[:\s=]+([A-Z0-9\-_]+)',
            r'code[:\s=]+([A-Z0-9\-_]+)',
            r'HTTP[:\s]+(\d{3})',
        ]
        for pattern in patterns:
            match = re.search(pattern, text, re.IGNORECASE)
            if match:
                return match.group(1)
        return None
    
    def _extract_stack_trace(self, text: str) -> Optional[str]:
        """Extract stack trace if present"""
        if 'Exception' in text or 'Traceback' in text or 'at ' in text:
            # Simple heuristic - in production, use more sophisticated parsing
            lines = text.split('\n')
            stack_start = None
            for i, line in enumerate(lines):
                if any(keyword in line for keyword in ['Exception', 'Traceback', 'at ', 'Caused by']):
                    stack_start = i
                    break
            
            if stack_start is not None:
                return '\n'.join(lines[stack_start:])
        
        return None

