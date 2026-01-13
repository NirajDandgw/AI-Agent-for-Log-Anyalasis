"""
Quick test script to verify the agent works correctly
"""

from log_analyzer import LogAnalysisAgent

def test_basic_functionality():
    """Test basic agent functionality"""
    print("Testing AI Log Analysis Agent...")
    print("-" * 80)
    
    agent = LogAnalysisAgent()
    
    # Simple test case
    test_logs = """
    2024-01-15 10:30:15 ERROR [user-service] Database connection timeout
    2024-01-15 10:30:16 ERROR [user-service] Database connection timeout
    2024-01-15 10:30:17 ERROR [user-service] Database connection timeout
    2024-01-15 10:30:18 FATAL [user-service] Service unavailable
    """
    
    print("Analyzing test logs...")
    result = agent.analyze(test_logs, environment="test")
    
    print("\nAnalysis Results:")
    print("=" * 80)
    print(f"Parsed Logs: {len(result['parsed_logs'])}")
    print(f"Anomalies Detected: {len(result['anomalies'])}")
    print(f"Root Causes Identified: {len(result['root_causes'])}")
    print(f"Remediation Plans: {len(result['remediation_plans'])}")
    
    if result['anomalies']:
        print("\nTop Anomaly:")
        anomaly = result['anomalies'][0]
        print(f"  Type: {anomaly.anomaly_type.value}")
        print(f"  Severity: {anomaly.severity}")
        print(f"  Description: {anomaly.description}")
    
    if result['root_causes']:
        print("\nTop Root Cause:")
        rc = result['root_causes'][0]
        print(f"  Category: {rc.category.value}")
        print(f"  Title: {rc.title}")
        print(f"  Confidence: {int(rc.confidence * 100)}%")
    
    print("\n" + "=" * 80)
    print("Test completed successfully!")
    print("=" * 80)
    
    return result

if __name__ == "__main__":
    test_basic_functionality()

