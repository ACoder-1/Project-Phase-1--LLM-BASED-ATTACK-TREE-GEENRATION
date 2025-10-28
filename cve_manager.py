import os
import requests
import json
from dotenv import load_dotenv
import time
from typing import Optional
import re
import hashlib

# Load environment variables from .env file
load_dotenv()

NVD_API_KEY = os.getenv("NVD_API_KEY")
NVD_BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# Define cache directories
CVE_CACHE_DIR = os.path.join(os.path.dirname(__file__), '..', 'data', 'cve_data')
CAPEC_DATA_PATH = os.path.join(os.path.dirname(__file__), '..', 'data', 'capec_data', 'stix-capec.json')

os.makedirs(CVE_CACHE_DIR, exist_ok=True)

class CVEManager:
    def __init__(self):
        self.capec_to_cwe_mapping = self._load_capec_cwe_mapping()
        self.last_request_time = 0
        # Rate limiting: Without API key = 10 seconds, With API key = 0.6 seconds
        self.request_delay = 0.6 if NVD_API_KEY else 10.0
    
    def _wait_for_rate_limit(self):
        """Enforce rate limiting between API calls"""
        current_time = time.time()
        time_since_last = current_time - self.last_request_time
        
        if time_since_last < self.request_delay:
            sleep_time = self.request_delay - time_since_last
            print(f"Rate limiting: waiting {sleep_time:.1f} seconds...")
            time.sleep(sleep_time)
        
        self.last_request_time = time.time()

    def _load_capec_cwe_mapping(self):
        """
        Loads the CAPEC to CWE mapping from the stix-capec.json file.
        """
        mapping = {}
        try:
            with open(CAPEC_DATA_PATH, 'r', encoding='utf-8') as f:
                data = json.load(f)
            
            for obj in data.get('objects', []):
                if obj.get('type') == 'attack-pattern':
                    capec_id_full = None
                    cwe_ids = []
                    
                    # Extract CAPEC ID
                    for ref in obj.get('external_references', []):
                        if ref.get('source_name') == 'capec':
                            capec_id_full = ref.get('external_id')
                            break
                    
                    # Extract CWE IDs
                    for ref in obj.get('external_references', []):
                        if ref.get('source_name') == 'cwe':
                            cwe_ids.append(ref.get('external_id'))
                    
                    if capec_id_full and cwe_ids:
                        # Extract numeric CAPEC ID using regex
                        match = re.search(r'CAPEC-(\d+)', capec_id_full)
                        if match:
                            capec_numeric_id = match.group(1)
                            mapping[capec_numeric_id] = cwe_ids
        except FileNotFoundError:
            print(f"Error: CAPEC data file not found at {CAPEC_DATA_PATH}")
        except json.JSONDecodeError:
            print(f"Error: Could not decode JSON from {CAPEC_DATA_PATH}")
        return mapping

    def _extract_key_terms(self, text: str, max_terms: int = 5) -> str:
        """Extract key technical terms from text for more focused search"""
        if not text or len(text.strip()) == 0:
            return ""
        
        # Remove common words and extract key technical terms
        common_words = {
            'the', 'and', 'or', 'but', 'in', 'on', 'at', 'to', 'for', 'of', 'with', 'by', 
            'this', 'that', 'an', 'a', 'is', 'are', 'was', 'were', 'be', 'been', 'have', 
            'has', 'had', 'do', 'does', 'did', 'will', 'would', 'could', 'should', 'can',
            'may', 'might', 'must', 'shall', 'from', 'up', 'about', 'into', 'through',
            'during', 'before', 'after', 'above', 'below', 'between', 'among'
        }
        
        # Important cybersecurity terms to prioritize
        priority_terms = {
            'sql', 'injection', 'xss', 'csrf', 'ssrf', 'rce', 'lfi', 'rfi', 'xxe',
            'authentication', 'authorization', 'privilege', 'escalation', 'buffer',
            'overflow', 'underflow', 'heap', 'stack', 'memory', 'corruption',
            'vulnerability', 'exploit', 'attack', 'malware', 'trojan', 'virus',
            'phishing', 'spoofing', 'hijacking', 'mitm', 'dos', 'ddos', 'brute',
            'force', 'dictionary', 'rainbow', 'table', 'hash', 'collision',
            'encryption', 'decryption', 'cipher', 'crypto', 'ssl', 'tls',
            'certificate', 'pki', 'key', 'signature', 'validation', 'verification'
        }
        
        # Split into words and filter
        words = re.findall(r'\b[a-zA-Z]+\b', text.lower())
        key_terms = []
        
        # First pass: add priority terms
        for word in words:
            if word in priority_terms and word not in key_terms:
                key_terms.append(word)
                if len(key_terms) >= max_terms:
                    break
        
        # Second pass: add other meaningful terms if we have room
        if len(key_terms) < max_terms:
            for word in words:
                if (len(word) > 3 and 
                    word not in common_words and 
                    word not in key_terms and
                    word not in priority_terms):
                    key_terms.append(word)
                    if len(key_terms) >= max_terms:
                        break
        
        return ' '.join(key_terms[:max_terms])

    def _normalize_cwe_id(self, cwe_id: str) -> str:
        """Normalize CWE ID format to ensure consistency"""
        if not cwe_id:
            return ""
        
        # Remove any existing CWE- prefix and clean the ID
        clean_id = re.sub(r'^CWE-?', '', cwe_id.strip())
        
        # Return in proper format
        return f"CWE-{clean_id}"

    def get_cve_details(self, cve_id: str) -> dict:
        """
        Fetches CVE details from NVD API or cache.
        """
        cache_file = os.path.join(CVE_CACHE_DIR, f"{cve_id}.json")

        # Check cache first
        if os.path.exists(cache_file):
            with open(cache_file, 'r') as f:
                return json.load(f)

        # Prepare headers with correct API key format
        headers = {"User-Agent": "CVE-Manager/1.0"}
        if NVD_API_KEY:
            headers["x-api-key"] = NVD_API_KEY  # Correct header name for NVD

        params = {"cveId": cve_id}

        try:
            self._wait_for_rate_limit()
            response = requests.get(NVD_BASE_URL, headers=headers, params=params, timeout=30)
            response.raise_for_status()

            data = response.json()
            if data and data.get('vulnerabilities'):
                cve_data = data['vulnerabilities'][0]['cve']
                # Save to cache
                with open(cache_file, 'w') as f:
                    json.dump(cve_data, f, indent=4)
                return cve_data
            else:
                print(f"No data found for CVE ID: {cve_id}")
                return {}
        except requests.exceptions.RequestException as e:
            print(f"Error fetching CVE details for {cve_id}: {e}")
            return {}

    def search_cves_by_cwe(self, cwe_id: str, keywords: Optional[str] = None, limit: int = 5) -> list:
        """
        Searches for CVEs associated with a given CWE ID using the NVD API.
        Caches results.
        """
        # Normalize CWE ID
        normalized_cwe = self._normalize_cwe_id(cwe_id)
        
        # Extract key terms from keywords to avoid URL length issues
        processed_keywords = ""
        if keywords:
            processed_keywords = self._extract_key_terms(keywords, max_terms=3)
        
        # Create cache key
        cache_components = [normalized_cwe]
        if processed_keywords:
            # Create a short hash of keywords to avoid file system issues
            keyword_hash = hashlib.md5(processed_keywords.encode()).hexdigest()[:8]
            cache_components.append(keyword_hash)
        
        cache_key = "_".join(cache_components)
        cwe_cache_file = os.path.join(CVE_CACHE_DIR, f"{cache_key}_cves.json")

        # Check cache first
        if os.path.exists(cwe_cache_file):
            print(f"Loading cached results for {normalized_cwe}")
            with open(cwe_cache_file, 'r') as f:
                return json.load(f)

        # Prepare headers
        headers = {"User-Agent": "CVE-Manager/1.0"}
        if NVD_API_KEY:
            headers["x-api-key"] = NVD_API_KEY

        # Build parameters
        params = {
            "cweId": normalized_cwe,
            "resultsPerPage": min(limit, 20)  # API limit is 2000, but we'll be conservative
        }
        
        # Only add keyword search if we have meaningful terms
        if processed_keywords:
            params["keywordSearch"] = processed_keywords
            print(f"Searching with keywords: '{processed_keywords}'")

        found_cves = []
        try:
            print(f"Searching NVD for CVEs related to {normalized_cwe}...")
            
            self._wait_for_rate_limit()
            response = requests.get(NVD_BASE_URL, headers=headers, params=params, timeout=30)
            response.raise_for_status()
            
            data = response.json()

            if data and data.get('vulnerabilities'):
                for item in data['vulnerabilities']:
                    cve_entry = item.get('cve', {})
                    cve_id = cve_entry.get('id')
                    
                    # Get description
                    description = "No description available."
                    for desc in cve_entry.get('descriptions', []):
                        if desc.get('lang') == 'en':
                            description = desc.get('value')
                            break
                    
                    # Extract CVSS scores (try v3.1, then v3.0, then v2)
                    cvss_score = None
                    cvss_severity = None
                    metrics = cve_entry.get('metrics', {})
                    
                    # Try CVSS v3.1 first
                    if 'cvssMetricV31' in metrics and metrics['cvssMetricV31']:
                        cvss_data = metrics['cvssMetricV31'][0].get('cvssData', {})
                        cvss_score = cvss_data.get('baseScore')
                        cvss_severity = cvss_data.get('baseSeverity')
                    # Try CVSS v3.0
                    elif 'cvssMetricV30' in metrics and metrics['cvssMetricV30']:
                        cvss_data = metrics['cvssMetricV30'][0].get('cvssData', {})
                        cvss_score = cvss_data.get('baseScore')
                        cvss_severity = cvss_data.get('baseSeverity')
                    # Fall back to CVSS v2
                    elif 'cvssMetricV2' in metrics and metrics['cvssMetricV2']:
                        cvss_data = metrics['cvssMetricV2'][0].get('cvssData', {})
                        cvss_score = cvss_data.get('baseScore')
                        cvss_severity = metrics['cvssMetricV2'][0].get('baseSeverity')

                    found_cves.append({
                        'id': cve_id,
                        'description': description,
                        'cvss_score': cvss_score,
                        'cvss_severity': cvss_severity,
                        'published': cve_entry.get('published'),
                        'lastModified': cve_entry.get('lastModified')
                    })
                
                print(f"Found {len(found_cves)} CVEs for {normalized_cwe}")
                
                # Save to cache
                with open(cwe_cache_file, 'w') as f:
                    json.dump(found_cves, f, indent=4)
            else:
                print(f"No CVEs found for {normalized_cwe}")

        except requests.exceptions.RequestException as e:
            print(f"Error searching CVEs for {normalized_cwe}: {e}")
        except Exception as e:
            print(f"An unexpected error occurred during CWE to CVE search: {e}")
        
        return found_cves[:limit]

    def find_cves_for_capec(self, capec_id: str, capec_name: str = "", capec_description: str = "", limit_per_cwe: int = 3) -> list:
        """
        Finds relevant CVEs for a given CAPEC ID by first mapping to CWEs
        and then searching the NVD, optionally using keywords from CAPEC name/description.
        """
        cwe_ids = self.capec_to_cwe_mapping.get(capec_id)
        if not cwe_ids:
            print(f"No CWEs found for CAPEC ID: {capec_id}")
            return []

        all_found_cves = []
        
        # Create focused keywords from CAPEC name and description
        keyword_text = f"{capec_name} {capec_description}".strip()
        keywords = self._extract_key_terms(keyword_text, max_terms=3) if keyword_text else None
        
        if keywords:
            print(f"Using extracted keywords: '{keywords}'")

        for cwe_id in cwe_ids:
            print(f"\nAttempting to find CVEs for CAPEC-{capec_id} via {cwe_id}...")
            
            try:
                cves = self.search_cves_by_cwe(cwe_id, keywords=keywords, limit=limit_per_cwe)
                
                # Add CAPEC context to each CVE
                for cve in cves:
                    cve['capec_id'] = capec_id
                    cve['related_cwe'] = cwe_id
                
                all_found_cves.extend(cves)
                print(f"Found {len(cves)} CVEs for {cwe_id}")
                
            except Exception as e:
                print(f"Error searching {cwe_id}: {e}")
                continue

        # Remove duplicates based on CVE ID
        unique_cves = {cve['id']: cve for cve in all_found_cves}.values()
        unique_list = list(unique_cves)
        
        print(f"\nTotal unique CVEs found for CAPEC-{capec_id}: {len(unique_list)}")
        return unique_list

    def get_cwe_mapping_stats(self):
        """Get statistics about the CAPEC to CWE mapping"""
        total_capecs = len(self.capec_to_cwe_mapping)
        cwe_counts = {}
        
        for capec_id, cwe_list in self.capec_to_cwe_mapping.items():
            for cwe in cwe_list:
                cwe_counts[cwe] = cwe_counts.get(cwe, 0) + 1
        
        print(f"Loaded mapping for {total_capecs} CAPEC attack patterns")
        print(f"Most common CWEs:")
        
        # Sort CWEs by frequency
        sorted_cwes = sorted(cwe_counts.items(), key=lambda x: x[1], reverse=True)
        for cwe, count in sorted_cwes[:10]:  # Top 10
            print(f"  {cwe}: {count} CAPEC patterns")

if __name__ == "__main__":
    manager = CVEManager()

    # Show mapping statistics
    print("=== CAPEC to CWE Mapping Statistics ===")
    manager.get_cwe_mapping_stats()

    # Test CAPEC to CWE mapping
    print("\n=== Testing CAPEC to CWE Mapping ===")
    test_capec_id = "66"  # SQL Injection
    cwe_map = manager.capec_to_cwe_mapping.get(test_capec_id)
    print(f"CWEs for CAPEC-{test_capec_id}: {cwe_map}")

    test_capec_id_2 = "164"  # Mobile Phishing
    cwe_map_2 = manager.capec_to_cwe_mapping.get(test_capec_id_2)
    print(f"CWEs for CAPEC-{test_capec_id_2}: {cwe_map_2}")

    # Test finding CVEs for a CAPEC
    print(f"\n=== Testing find_cves_for_capec for CAPEC-{test_capec_id} ===")
    found_cves = manager.find_cves_for_capec(
        test_capec_id, 
        capec_name="SQL Injection",
        capec_description="This attack exploits target software that constructs SQL statements based on user input",
        limit_per_cwe=2
    )
    
    if found_cves:
        print(f"\nFound {len(found_cves)} CVEs for CAPEC-{test_capec_id}:")
        for cve in found_cves:
            severity = cve.get('cvss_severity', 'Unknown')
            score = cve.get('cvss_score', 'N/A')
            print(f"  - {cve.get('id')}: {severity} ({score})")
            print(f"    Related CWE: {cve.get('related_cwe')}")
            print(f"    Description: {cve.get('description', '')[:100]}...")
    else:
        print(f"No CVEs found for CAPEC-{test_capec_id}.")

    # Test direct CVE details fetch
    print(f"\n=== Testing get_cve_details (direct fetch) ===")
    example_cve_id = "CVE-2021-44228"  # Log4Shell CVE
    cve_details = manager.get_cve_details(example_cve_id)
    if cve_details:
        print(f"Successfully retrieved details for {example_cve_id}")
        descriptions = cve_details.get('descriptions', [])
        if descriptions:
            desc = next((d['value'] for d in descriptions if d.get('lang') == 'en'), 'No description')
            print(f"Description: {desc[:200]}...")
    else:
        print(f"Could not retrieve details for {example_cve_id}")
