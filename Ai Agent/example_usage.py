"""
Example Usage of AI Log Analysis Agent
Demonstrates various use cases and log formats
"""

from log_analyzer import LogAnalysisAgent


def example_1_simple_text_logs():
    """Example 1: Simple text log analysis"""
    print("=" * 80)
    print("Example 1: Simple Text Logs")
    print("=" * 80)
    print()
    
    agent = LogAnalysisAgent()
    
    logs = """
    2024-01-15 10:30:15 ERROR [service-a] Database connection failed: Connection timeout
    2024-01-15 10:30:16 ERROR [service-a] Database connection failed: Connection timeout
    2024-01-15 10:30:17 ERROR [service-a] Database connection failed: Connection timeout
    2024-01-15 10:30:18 FATAL [service-a] Service unavailable due to database connection issues
    2024-01-15 10:30:20 ERROR [service-b] Failed to connect to service-a: Connection refused
    2024-01-15 10:30:21 ERROR [service-b] Failed to connect to service-a: Connection refused
    """
    
    result = agent.analyze(logs, environment="production")
    print(result["report"])
    print()


def example_2_json_logs():
    """Example 2: JSON structured logs"""
    print("=" * 80)
    print("Example 2: JSON Structured Logs")
    print("=" * 80)
    print()
    
    agent = LogAnalysisAgent()
    
    logs = [
        {
            "timestamp": "2024-01-15T10:30:15Z",
            "level": "ERROR",
            "service": "payment-service",
            "host": "payment-pod-1",
            "trace_id": "abc123",
            "message": "Payment processing failed: OutOfMemoryError",
            "stack_trace": "java.lang.OutOfMemoryError: Java heap space\n  at com.payment.Processor.process()"
        },
        {
            "timestamp": "2024-01-15T10:30:16Z",
            "level": "ERROR",
            "service": "payment-service",
            "host": "payment-pod-1",
            "trace_id": "abc123",
            "message": "Payment processing failed: OutOfMemoryError"
        },
        {
            "timestamp": "2024-01-15T10:30:20Z",
            "level": "ERROR",
            "service": "order-service",
            "host": "order-pod-1",
            "trace_id": "def456",
            "message": "Failed to process order: Payment service unavailable"
        }
    ]
    
    result = agent.analyze(logs, environment="production")
    print(result["report"])
    print()


def example_3_mixed_formats():
    """Example 3: Mixed log formats"""
    print("=" * 80)
    print("Example 3: Mixed Log Formats")
    print("=" * 80)
    print()
    
    agent = LogAnalysisAgent()
    
    logs = """
    2024-01-15 10:30:15 [INFO] [web-server-1] Request received: GET /api/users
    2024-01-15 10:30:16 [ERROR] [web-server-1] Database query timeout after 30 seconds
    2024-01-15 10:30:17 [ERROR] [web-server-1] Database query timeout after 30 seconds
    2024-01-15 10:30:18 [WARN] [web-server-1] High response time: 5000ms
    2024-01-15 10:30:19 [ERROR] [web-server-1] Database connection pool exhausted
    2024-01-15 10:30:20 [FATAL] [web-server-1] Service shutting down due to resource exhaustion
    """
    
    result = agent.analyze(logs, environment="staging")
    print(result["report"])
    print()


def example_4_error_spike():
    """Example 4: Error spike detection"""
    print("=" * 80)
    print("Example 4: Error Spike Detection")
    print("=" * 80)
    print()
    
    agent = LogAnalysisAgent()
    
    # Generate logs with error spike
    logs = []
    base_time = "2024-01-15 10:30:00"
    
    # Normal logs
    for i in range(5):
        logs.append(f"{base_time} [INFO] [app-service] Request processed successfully")
    
    # Error spike
    for i in range(25):
        logs.append(f"2024-01-15 10:31:{i%60:02d} [ERROR] [app-service] NullPointerException: Cannot process request")
    
    # More normal logs
    for i in range(5):
        logs.append(f"2024-01-15 10:32:{i:02d} [INFO] [app-service] Request processed successfully")
    
    result = agent.analyze("\n".join(logs), environment="production")
    print(result["report"])
    print()


def example_5_json_output():
    """Example 5: JSON output format"""
    print("=" * 80)
    print("Example 5: JSON Output Format")
    print("=" * 80)
    print()
    
    agent = LogAnalysisAgent()
    
    logs = """
    2024-01-15 10:30:15 ERROR [service-a] Exception: java.lang.NullPointerException
    2024-01-15 10:30:16 ERROR [service-a] Exception: java.lang.NullPointerException
    2024-01-15 10:30:17 ERROR [service-a] Exception: java.lang.NullPointerException
    """
    
    result = agent.analyze(logs, environment="production", output_format="json")
    
    import json
    print(json.dumps(result["report"], indent=2))
    print()


def example_6_file_analysis():
    """Example 6: Analyze logs from file"""
    print("=" * 80)
    print("Example 6: File Analysis")
    print("=" * 80)
    print()
    
    # Create a sample log file
    sample_logs = """
    2024-01-15 10:30:15 ERROR [database-service] Connection pool exhausted: 100/100 connections in use
    2024-01-15 10:30:16 ERROR [database-service] Connection pool exhausted: 100/100 connections in use
    2024-01-15 10:30:17 ERROR [api-service] Database query timeout: 30 seconds exceeded
    2024-01-15 10:30:18 ERROR [api-service] Database query timeout: 30 seconds exceeded
    2024-01-15 10:30:19 FATAL [api-service] Service unavailable: Cannot process requests
    """
    
    with open("sample_logs.txt", "w") as f:
        f.write(sample_logs)
    
    agent = LogAnalysisAgent()
    result = agent.analyze_file("sample_logs.txt", environment="production")
    
    print(result["report"])
    print()


def example_7_cascading_failure():
    """Example 7: Cascading failure detection"""
    print("=" * 80)
    print("Example 7: Cascading Failure Detection")
    print("=" * 80)
    print()
    
    agent = LogAnalysisAgent()
    
    logs = """
    2024-01-15 10:30:15 ERROR [database-service] Disk space exhausted: 0 bytes available
    2024-01-15 10:30:16 FATAL [database-service] Service shutting down: Cannot write to disk
    2024-01-15 10:30:17 ERROR [user-service] Database connection failed: Connection refused
    2024-01-15 10:30:18 ERROR [user-service] Database connection failed: Connection refused
    2024-01-15 10:30:19 ERROR [order-service] Failed to call user-service: Connection timeout
    2024-01-15 10:30:20 ERROR [order-service] Failed to call user-service: Connection timeout
    2024-01-15 10:30:21 ERROR [payment-service] Failed to call order-service: Service unavailable
    """
    
    result = agent.analyze(logs, environment="production")
    print(result["report"])
    print()


if __name__ == "__main__":
    print("\n" + "=" * 80)
    print("AI Log Analysis Agent - Example Usage")
    print("=" * 80)
    print()
    
    # Run examples
    example_1_simple_text_logs()
    example_2_json_logs()
    example_3_mixed_formats()
    example_4_error_spike()
    example_5_json_output()
    example_6_file_analysis()
    example_7_cascading_failure()
    
    print("\n" + "=" * 80)
    print("All examples completed!")
    print("=" * 80)

