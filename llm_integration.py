"""
LLM Integration Module

This module handles integration with various Large Language Models
for generating cybersecurity attack vectors.
"""

import json
import re
from typing import List, Dict, Optional
import openai
from groq import Groq



class LLMIntegrator:
    """Handles integration with various LLM providers"""
    
    def __init__(self, provider: str, api_key: Optional[str] = None):
        """
        Initialize LLM integrator
        
        Args:
            provider: LLM provider ("OpenAI GPT-4", "Groq (Free)", "Ollama (Local)")
            api_key: API key for external providers
        """
        self.provider = provider
        self.api_key = api_key
        self._setup_client()
    
    def _setup_client(self):
        """Setup the appropriate LLM client"""
        if "OpenAI" in self.provider:
            openai.api_key = self.api_key
            self.client = openai
            self.model = "gpt-4"
        elif "Groq" in self.provider:
            self.client = Groq(api_key=self.api_key)
            self.model = "llama3-8b-8192"  # Changed to a generally available model
        else:  # Ollama local
            # For now, we'll implement a fallback
            self.client = None
            self.model = "llama2"
    
    def generate_attack_vectors(self, attack_goal: str, max_vectors: int = 8) -> List[Dict]:
        """
        Generate attack vectors for a given goal
        
        Args:
            attack_goal: The high-level attack objective
            max_vectors: Maximum number of vectors to generate
            
        Returns:
            List of attack vector dictionaries
        """
        
        # Craft the prompt for generating attack vectors
        prompt = self._create_attack_prompt(attack_goal, max_vectors)
        
        try:
            if "OpenAI" in self.provider:
                response = self._call_openai(prompt)
            elif "Groq" in self.provider:
                response = self._call_groq(prompt)
            else:
                response = self._call_local_fallback(attack_goal, max_vectors)
            
            # Parse the response to extract attack vectors
            attack_vectors = self._parse_attack_response(response)
            return attack_vectors[:max_vectors]  # Ensure we don't exceed limit
            
        except Exception as e:
            print(f"Error generating attack vectors: {e}")
            return self._get_fallback_vectors(attack_goal)
    
    def _create_attack_prompt(self, attack_goal: str, max_vectors: int) -> str:
        """Create a detailed prompt for attack vector generation"""
        
        prompt = f"""You are a cybersecurity expert specializing in threat modeling and penetration testing. 
Your task is to generate a comprehensive list of attack vectors for the following objective:

ATTACK GOAL: "{attack_goal}"

Please provide {max_vectors} distinct attack vectors that could be used to achieve this goal. 
For each attack vector, provide the following information in JSON format:

{{
  "attack_vectors": [
    {{
      "name": "Brief descriptive name for the attack",
      "description": "Detailed description of how this attack works",
      "difficulty": "Low/Medium/High",
      "prerequisites": "What the attacker needs before executing this attack",
      "potential_impact": "What damage this attack could cause",
      "detection_difficulty": "Easy/Medium/Hard"
    }}
  ]
}}

Focus on realistic, practical attack methods that could actually be used in the real world.
Include both technical and non-technical approaches where applicable.
Consider different attack phases: reconnaissance, initial access, persistence, privilege escalation, etc.

Make sure each attack vector is distinct and covers different approaches or technologies.

IMPORTANT: Return ONLY valid JSON, no additional text or explanations."""
        
        return prompt
    
    def _call_openai(self, prompt: str) -> str:
        """Call OpenAI API"""
        response = openai.chat.completions.create(
            model=self.model,
            messages=[
                {"role": "system", "content": "You are a cybersecurity expert. Always respond with valid JSON."},
                {"role": "user", "content": prompt}
            ],
            temperature=0.7,
            max_tokens=2000
        )
        return response.choices[0].message.content
    
    def _call_groq(self, prompt: str) -> str:
        """Call Groq API"""
        response = self.client.chat.completions.create(
            model=self.model,
            messages=[
                {"role": "system", "content": "You are a cybersecurity expert. Always respond with valid JSON."},
                {"role": "user", "content": prompt}
            ],
            temperature=0.7,
            max_tokens=2000
        )
        return response.choices[0].message.content
    
    def _call_local_fallback(self, attack_goal: str, max_vectors: int) -> str:
        """Fallback for local/offline mode"""
        # For demo purposes, return a structured response
        # In a real implementation, this would call a local model like Ollama
        
        fallback_vectors = {
            "attack_vectors": [
                {
                    "name": "Social Engineering",
                    "description": f"Use social engineering techniques to manipulate humans into providing access or information related to {attack_goal}",
                    "difficulty": "Medium",
                    "prerequisites": "Research on target individuals and organization",
                    "potential_impact": "Direct access to credentials or physical locations",
                    "detection_difficulty": "Medium"
                },
                {
                    "name": "Network Reconnaissance",
                    "description": f"Perform network scanning and enumeration to identify vulnerabilities that could lead to {attack_goal}",
                    "difficulty": "Low",
                    "prerequisites": "Network access or internet connection to target",
                    "potential_impact": "Discovery of vulnerable services and entry points",
                    "detection_difficulty": "Easy"
                },
                {
                    "name": "Password Attack",
                    "description": f"Attempt to crack or guess passwords for accounts that could provide access to achieve {attack_goal}",
                    "difficulty": "Low",
                    "prerequisites": "List of usernames or email addresses",
                    "potential_impact": "Unauthorized account access",
                    "detection_difficulty": "Medium"
                }
            ]
        }
        
        return json.dumps(fallback_vectors, indent=2)
    
    def _parse_attack_response(self, response: str) -> List[Dict]:
        """Parse LLM response to extract attack vectors"""
        try:
            # Clean the response - sometimes LLMs add extra text
            response = response.strip()
            
            # Find JSON content (look for { ... })
            json_match = re.search(r'\{.*\}', response, re.DOTALL)
            if json_match:
                json_str = json_match.group(0)
                data = json.loads(json_str)
                
                if "attack_vectors" in data:
                    attack_vectors = data["attack_vectors"]
                else:
                    # Sometimes the response is just an array
                    if isinstance(data, list):
                        attack_vectors = data
                    else:
                        attack_vectors = [data]  # Single attack vector

                return attack_vectors
            else:
                # Try to parse as direct JSON
                data = json.loads(response)
                if "attack_vectors" in data:
                    return data["attack_vectors"]
                return data if isinstance(data, list) else [data]
                
        except json.JSONDecodeError as e:
            print(f"JSON parsing error: {e}")
            print(f"Response was: {response[:200]}...")
            return self._extract_fallback_from_text(response)
        except Exception as e:
            print(f"Parsing error: {e}")
            return []
    def _extract_fallback_from_text(self, response: str) -> List[Dict]:
        """Extract attack vectors from plain text response"""
        # Simple text parsing as fallback
        vectors = []
        lines = response.split('\n')
        
        current_vector = {}
        for line in lines:
            line = line.strip()
            if line.startswith(('1.', '2.', '3.', '4.', '5.', '6.', '7.', '8.')) or line.startswith('-'):
                if current_vector:
                    vectors.append(current_vector)
                current_vector = {
                    "name": line.split('.', 1)[-1].strip().replace('-', '').strip(),
                    "description": "",
                    "difficulty": "Medium",
                    "prerequisites": "Unknown",
                    "potential_impact": "Various impacts",
                    "detection_difficulty": "Medium"
                }
            elif current_vector and line:
                if not current_vector["description"]:
                    current_vector["description"] = line
                else:
                    current_vector["description"] += " " + line
        
        if current_vector:
            vectors.append(current_vector)
        
        return vectors[:8]  # Limit to 8 vectors
    
    def _get_fallback_vectors(self, attack_goal: str) -> List[Dict]:
        """Provide fallback vectors when AI fails"""
        return [
            {
                "name": "Credential Stuffing",
                "description": f"Use previously breached credentials to attempt access for {attack_goal}",
                "difficulty": "Low",
                "prerequisites": "Access to credential dumps",
                "potential_impact": "Unauthorized access if credentials are reused",
                "detection_difficulty": "Medium"
            },
            {
                "name": "Phishing Attack",
                "description": f"Send deceptive emails to trick users into providing credentials or access related to {attack_goal}",
                "difficulty": "Medium",
                "prerequisites": "Email addresses of target users",
                "potential_impact": "Credential theft and initial access",
                "detection_difficulty": "Medium"
            },
            {
                "name": "Vulnerability Exploitation",
                "description": f"Identify and exploit known vulnerabilities in systems related to {attack_goal}",
                "difficulty": "High",
                "prerequisites": "Vulnerability scanning results",
                "potential_impact": "System compromise and privilege escalation",
                "detection_difficulty": "Easy"
            }
        ]
    
    def validate_api_key(self) -> bool:
        """Test if the API key is valid"""
        try:
            if "OpenAI" in self.provider:
                response = openai.chat.completions.create(
                    model="gpt-3.5-turbo",
                    messages=[{"role": "user", "content": "Test"}],
                    max_tokens=5
                )
                return True
            elif "Groq" in self.provider:
                response = self.client.chat.completions.create(
                    model="llama3.1-8b-8192",
                    messages=[{"role": "user", "content": "Test"}],
                    max_tokens=5
                )
                return True
            return True  # Local models don't need validation
        except Exception:
            return False