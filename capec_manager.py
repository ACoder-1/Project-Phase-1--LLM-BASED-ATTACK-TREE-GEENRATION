"""
CAPEC Integration Module

This module handles the download, parsing, and searching of the
MITRE Common Attack Pattern Enumeration and Classification (CAPEC) database.

It uses a hybrid approach for mapping attack vectors to CAPEC entries:
1.  **Semantic Search:** Uses sentence transformers to find entries with similar meaning.
2.  **Fuzzy Matching:** Refines the search by comparing names.
"""

import os
import json
import requests
import numpy as np
import torch
from typing import List, Dict, Optional, Any

from sentence_transformers import SentenceTransformer, util
from fuzzywuzzy import fuzz

# --- Constants ---
CAPEC_JSON_URL = "https://raw.githubusercontent.com/mitre/cti/master/capec/2.1/stix-capec.json"
DATA_DIR = os.path.join(os.path.dirname(__file__), '..', 'data', 'capec_data')
CAPEC_FILE_PATH = os.path.join(DATA_DIR, 'stix-capec.json')
EMBEDDINGS_FILE_PATH = os.path.join(DATA_DIR, 'capec_embeddings.npy')

# Use a well-regarded model for semantic search
MODEL_NAME = 'all-MiniLM-L6-v2'


class CapecManager:
    """Manages the CAPEC database, including searching and mapping."""

    def __init__(self, force_recache=False):
        """
        Initialize the manager, load data, and prepare embeddings.
        
        Args:
            force_recache: If True, re-downloads data and re-computes embeddings.
        """
        if force_recache and os.path.exists(DATA_DIR):
            import shutil
            shutil.rmtree(DATA_DIR)
            
        self._ensure_data_exists()
        self.capec_data = self._load_capec_data()
        self.capec_index = self._build_index()
        
        # Load the sentence transformer model
        print("Loading sentence transformer model...")
        self.model = SentenceTransformer(MODEL_NAME)
        
        # Compute or load embeddings
        self.capec_embeddings = self._get_or_create_embeddings()

    def _ensure_data_exists(self):
        """Ensure the CAPEC JSON file is downloaded."""
        if not os.path.exists(CAPEC_FILE_PATH):
            print("CAPEC data not found. Downloading from source...")
            os.makedirs(DATA_DIR, exist_ok=True)
            try:
                response = requests.get(CAPEC_JSON_URL, stream=True)
                response.raise_for_status()
                with open(CAPEC_FILE_PATH, 'wb') as f:
                    for chunk in response.iter_content(chunk_size=8192):
                        f.write(chunk)
                print(f"Successfully downloaded CAPEC data to {CAPEC_FILE_PATH}")
            except requests.exceptions.RequestException as e:
                print(f"Error downloading CAPEC data: {e}")
                raise

    def _load_capec_data(self) -> List[Dict[str, Any]]:
        """Load CAPEC data from the JSON file."""
        try:
            with open(CAPEC_FILE_PATH, 'r', encoding='utf-8') as f:
                stix_bundle = json.load(f)
            return [
                obj for obj in stix_bundle.get("objects", [])
                if obj.get("type") == "attack-pattern" and "CAPEC" in obj.get("external_references", [{}])[0].get("external_id", "")
            ]
        except (json.JSONDecodeError, IOError) as e:
            print(f"Error loading or parsing CAPEC data: {e}")
            return []

    def _build_index(self) -> Dict[str, Dict[str, Any]]:
        """Build an index for fast lookup of CAPEC entries by ID."""
        index = {}
        for entry in self.capec_data:
            capec_id = entry.get("external_references", [{}])[0].get("external_id")
            if capec_id:
                index[capec_id] = entry
        return index

    def _get_or_create_embeddings(self) -> np.ndarray:
        """Load CAPEC embeddings from cache or create them if they don't exist."""
        if os.path.exists(EMBEDDINGS_FILE_PATH):
            print(f"Loading cached embeddings from {EMBEDDINGS_FILE_PATH}")
            return np.load(EMBEDDINGS_FILE_PATH)
        else:
            print("No cached embeddings found. Computing and caching now...")
            descriptions = [p.get('description', '') for p in self.capec_data]
            embeddings = self.model.encode(descriptions, convert_to_tensor=True, show_progress_bar=True)
            np.save(EMBEDDINGS_FILE_PATH, embeddings.cpu().numpy())
            print(f"Saved new embeddings to {EMBEDDINGS_FILE_PATH}")
            return embeddings

    def find_best_match(self, attack_name: str, attack_description: str, top_k: int = 5) -> Optional[Dict[str, Any]]:
        """
        Find the best CAPEC match for a given attack using a hybrid approach.

        Args:
            attack_name: The name of the attack vector.
            attack_description: The detailed description of the attack.
            top_k: The number of semantic search candidates to consider.

        Returns:
            A dictionary containing the best match and metadata, or None.
        """
        if not attack_description:
            return None

        # 1. Semantic Search (Description)
        query_embedding = self.model.encode(attack_description, convert_to_tensor=True)
        semantic_scores = util.pytorch_cos_sim(query_embedding, self.capec_embeddings)[0]
        top_results = torch.topk(semantic_scores, k=min(top_k, len(self.capec_data)))

        best_match = None
        highest_score = -1.0

        # 2. Fuzzy Matching (Name) and Hybrid Scoring
        for i in range(top_results.values.size(0)):
            idx = top_results.indices[i].item()
            semantic_score = top_results.values[i].item()
            
            capec_pattern = self.capec_data[idx]
            capec_name = capec_pattern.get('name', '')
            
            # Use fuzzy matching on the name to refine the score
            name_similarity = fuzz.token_set_ratio(attack_name, capec_name) / 100.0
            
            # Hybrid score (weighted average)
            # Give more weight to semantic similarity of the description
            hybrid_score = (0.7 * semantic_score) + (0.3 * name_similarity)
            
            if hybrid_score > highest_score:
                highest_score = hybrid_score
                best_match = capec_pattern

        if best_match:
            capec_id = best_match.get("external_references", [{}])[0].get("external_id")
            return {
                "id": capec_id,
                "name": best_match.get("name"),
                "description": best_match.get("description"),
                "confidence": highest_score
            }
        
        return None

# --- Example Usage (for testing) ---
if __name__ == "__main__":
    import torch

    print("Initializing CAPEC Manager for testing...")
    # Set force_recache=True to re-download and re-compute everything
    manager = CapecManager(force_recache=False)
    
    print(f"\nLoaded {len(manager.get_all_patterns())} CAPEC attack patterns.")
    
    # --- Test Case 1: SQL Injection ---
    print("\n--- Testing: SQL Injection ---")
    attack_name_1 = "SQL Injection"
    attack_desc_1 = "The attacker inserts a malicious SQL query into an input field, which is then executed by the backend database, potentially exposing sensitive data."
    
    match_1 = manager.find_best_match(attack_name_1, attack_desc_1)
    
    if match_1:
        print(f"Best Match: {match_1['id']} - {match_1['name']}")
        print(f"Confidence: {match_1['confidence']:.2f}")
        assert match_1['id'] == "CAPEC-66"
    else:
        print("No match found.")

    # --- Test Case 2: Phishing ---
    print("\n--- Testing: Phishing ---")
    attack_name_2 = "Phishing Attack"
    attack_desc_2 = "An attacker sends a fraudulent email disguised as a legitimate one to trick the user into revealing personal information like passwords or credit card numbers."
    
    match_2 = manager.find_best_match(attack_name_2, attack_desc_2)
    
    if match_2:
        print(f"Best Match: {match_2['id']} - {match_2['name']}")
        print(f"Confidence: {match_2['confidence']:.2f}")
        assert "phishing" in match_2['name'].lower()
    else:
        print("No match found.")

    print("\nTesting complete.")