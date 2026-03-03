import requests
import json

class LLMAnalyzer:
    """Analyzes email content for phishing indicators using the Venice API."""

    def __init__(self, api_key, base_url, llm_score):
        self.api_key = api_key
        self.base_url = base_url
        self.llm_score = llm_score

    def analyze_content(self, email_body):
        """Analyzes the email body with the Venice API and returns a score and reason."""
        score = 0
        reasons = []

        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json"
        }
        data = {
            "model": "venice-uncensored",
            "messages": [
                {
                    "role": "user",
                    "content": f"Analyze the following email body for phishing indicators. Respond with a JSON object containing two keys: 'classification' (with a value of 'phishing' or 'not_phishing') and 'reason' (with a brief explanation of your analysis, in spanish, max 20 words). Email body: {email_body}"
                }
            ]
        }

        try:
            response = requests.post(f"{self.base_url}/v1/chat/completions", headers=headers, json=data)
            response.raise_for_status()  # Raise an exception for bad status codes
            result = response.json()
            
            # Extract the response from the API
            api_response_str = result.get('choices', [{}])[0].get('message', {}).get('content', '{}')

            try:
                # Clean the response string before parsing
                # It may come with markdown backticks
                if api_response_str.startswith("```json"):
                    api_response_str = api_response_str[7:-4]

                api_response = json.loads(api_response_str)
                
                if api_response.get('classification') == "phishing":
                    score = self.llm_score
                    reason_text = api_response.get('reason', 'No specific reason provided.')
                    reasons.append(f"El LLM de Venice ha detectado un alto riesgo de phishing: '{reason_text}' (+{score} puntos).")

            except json.JSONDecodeError:
                reasons.append(f"Error decoding JSON from LLM response: {api_response_str}")

        except requests.exceptions.RequestException as e:
            reasons.append(f"Error during Venice API call: {e}")
        
        return score, reasons

    def generate_text(self, prompt, max_tokens=500):
        """Generates text using the Venice API with a custom prompt."""
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json"
        }
        data = {
            "model": "venice-uncensored",
            "messages": [
                {
                    "role": "user",
                    "content": prompt
                }
            ],
            "max_tokens": max_tokens
        }

        try:
            response = requests.post(f"{self.base_url}/v1/chat/completions", headers=headers, json=data)
            response.raise_for_status()
            result = response.json()
            generated_text = result.get('choices', [{}])[0].get('message', {}).get('content', '')
            return generated_text
        except requests.exceptions.RequestException as e:
            print(f"Error during Venice API call: {e}")
            return ""

    def summarize_text(self, text, prompt):
        """Summarizes the given text using the Venice API with a custom prompt."""
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json"
        }
        data = {
            "model": "venice-uncensored",
            "messages": [
                {
                    "role": "user",
                    "content": f"{prompt}: {text}"
                }
            ]
        }

        try:
            response = requests.post(f"{self.base_url}/v1/chat/completions", headers=headers, json=data)
            response.raise_for_status()
            result = response.json()
            summary = result.get('choices', [{}])[0].get('message', {}).get('content', 'No summary available.')
            return summary
        except requests.exceptions.RequestException as e:
            print(f"Error during Venice API call: {e}")
            return "Error generating summary."