import unittest
from unittest.mock import patch, MagicMock
import json
import os
from smiths import MCP_Hacker_Agent

class TestMCPHackerAgent(unittest.TestCase):

    def setUp(self):
        # Create a dummy config file
        self.config = {
            "mcp_server": "localhost",
            "mcp_port": 5000,
            "venice_api_key": "test_api_key",
            "venice_base_url": "https://api.venice.ai/api",
            "llm_suspicious_score": 25,
            "tools": ["nmap", "nikto"]
        }
        with open("config.json", "w") as f:
            json.dump(self.config, f)

        # Create a dummy mission file
        self.mission = {
            "mission_id": "test_mission_001",
            "mission_type": "analyze_web_vulnerability",
            "mission_details": {
                "target": "http://testserver.com"
            }
        }
        with open("test_mission.json", "w") as f:
            json.dump(self.mission, f)

    def tearDown(self):
        # Clean up created files
        os.remove("config.json")
        os.remove("test_mission.json")
        report_file = "informe_test_mission_001.md"
        if os.path.exists(report_file):
            os.remove(report_file)

    @patch('smiths.pymcp.MCPClient')
    @patch('smiths.LLMAnalyzer')
    @patch('smiths.NmapTool')
    @patch('smiths.NiktoTool')
    @patch('smiths.PhishingEmailAnalyzer')
    def test_interpret_mission(self, MockPhishingEmailAnalyzer, MockNiktoTool, MockNmapTool, MockLLMAnalyzer, MockMCPClient):
        # Mock instances
        mock_mcp_client = MockMCPClient.return_value
        mock_llm_analyzer = MockLLMAnalyzer.return_value
        mock_nmap_tool = MockNmapTool.return_value
        mock_nikto_tool = MockNiktoTool.return_value

        # Mock LLM plan generation
        mock_llm_analyzer.generate_text.return_value = json.dumps({
            "steps": [
                {"tool": "nmap", "args": ["testserver.com"]},
                {"tool": "nikto", "args": ["testserver.com"]}
            ]
        })

        # Mock tool execution
        mock_nmap_tool.execute.return_value = ("Nmap scan result", None)
        mock_nikto_tool.execute.return_value = ("Nikto scan result", None)

        # Mock LLM analysis summary
        mock_llm_analyzer.summarize_text.return_value = "This is a test summary."

        # Initialize agent and run mission
        agent = MCP_Hacker_Agent(config_path="config.json")
        agent.interpret_mission(self.mission)

        # Assertions
        mock_llm_analyzer.generate_text.assert_called_once()
        mock_nmap_tool.execute.assert_called_once_with("testserver.com")
        mock_nikto_tool.execute.assert_called_once_with("testserver.com")
        mock_llm_analyzer.summarize_text.assert_called_once()
        mock_mcp_client.send_result.assert_called_once()

        # Verify report generation
        self.assertTrue(os.path.exists("informe_test_mission_001.md"))
        with open("informe_test_mission_001.md", "r") as f:
            content = f.read()
            self.assertIn("# Informe de Misión: analyze_web_vulnerability", content)
            self.assertIn("**Objetivo:** {'target': 'http://testserver.com'}", content)
            self.assertIn("This is a test summary.", content)
            self.assertIn("Nmap scan result", content)
            self.assertIn("Nikto scan result", content)

if __name__ == '__main__':
    unittest.main()