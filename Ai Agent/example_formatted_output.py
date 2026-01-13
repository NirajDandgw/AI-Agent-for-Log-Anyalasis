"""
Example demonstrating formatted output options
"""

from log_analyzer import LogAnalysisAgent


def example_formatted_output():
    """Example: Formatted output with colors and Unicode"""
    print("\n" + "=" * 80)
    print("Example: Formatted Output (with colors and Unicode)")
    print("=" * 80 + "\n")
    
    agent = LogAnalysisAgent()
    
    logs = """
    2024-01-15 10:30:15 ERROR [user-service] Database connection timeout after 30 seconds
    2024-01-15 10:30:16 ERROR [user-service] Database connection timeout after 30 seconds
    2024-01-15 10:30:17 ERROR [user-service] Database connection timeout after 30 seconds
    2024-01-15 10:30:18 ERROR [user-service] Database connection pool exhausted: 100/100 connections
    2024-01-15 10:30:19 FATAL [user-service] Service unavailable: Cannot process requests
    2024-01-15 10:30:20 ERROR [order-service] Failed to call user-service: Connection timeout
    2024-01-15 10:30:21 ERROR [order-service] Failed to call user-service: Connection timeout
    """
    
    # Formatted output with colors
    result = agent.analyze(logs, environment="production", output_format="formatted")
    print(result["report"])
    print()


def example_html_output():
    """Example: HTML output"""
    print("\n" + "=" * 80)
    print("Example: HTML Output")
    print("=" * 80 + "\n")
    
    agent = LogAnalysisAgent()
    
    logs = """
    2024-01-15 10:30:15 ERROR [payment-service] OutOfMemoryError: Java heap space
    2024-01-15 10:30:16 ERROR [payment-service] OutOfMemoryError: Java heap space
    2024-01-15 10:30:17 FATAL [payment-service] Service shutting down due to memory exhaustion
    """
    
    # HTML output
    result = agent.analyze(logs, environment="production", output_format="html")
    
    # Save to file
    with open("analysis_report.html", "w", encoding="utf-8") as f:
        f.write(result["report"])
    
    print("HTML report saved to: analysis_report.html")
    print("Open the file in a web browser to view the formatted report.")
    print()


def example_comparison():
    """Example: Compare different output formats"""
    print("\n" + "=" * 80)
    print("Example: Output Format Comparison")
    print("=" * 80 + "\n")
    
    agent = LogAnalysisAgent()
    
    logs = """
    2024-01-15 10:30:15 ERROR [api-service] Database query timeout
    2024-01-15 10:30:16 ERROR [api-service] Database query timeout
    2024-01-15 10:30:17 ERROR [api-service] Database query timeout
    """
    
    print("1. Standard Text Output:")
    print("-" * 80)
    result_text = agent.analyze(logs, environment="production", output_format="text")
    print(result_text["report"][:500] + "...\n")
    
    print("2. Formatted Output (with colors):")
    print("-" * 80)
    result_formatted = agent.analyze(logs, environment="production", output_format="formatted")
    print(result_formatted["report"][:500] + "...\n")
    
    print("3. JSON Output:")
    print("-" * 80)
    result_json = agent.analyze(logs, environment="production", output_format="json")
    import json
    print(json.dumps(result_json["report"], indent=2)[:500] + "...\n")


if __name__ == "__main__":
    print("\n" + "=" * 80)
    print("Formatted Output Examples")
    print("=" * 80)
    
    # Run examples
    example_formatted_output()
    example_html_output()
    example_comparison()
    
    print("\n" + "=" * 80)
    print("All formatted output examples completed!")
    print("=" * 80)
    print("\nNote: Formatted output works best in terminals that support ANSI colors.")
    print("For HTML output, open the generated HTML file in a web browser.")

