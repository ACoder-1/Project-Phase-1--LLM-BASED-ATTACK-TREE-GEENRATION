"""
Attack Tree Data Structure Module

This module defines the core data structures for representing
cybersecurity attack trees and their components.
"""

from typing import List, Dict, Optional, Any
from dataclasses import dataclass, field
from datetime import datetime
import json
import copy


@dataclass
class AttackVector:
    """Represents a single attack vector in the attack tree"""
    
    name: str
    description: str
    difficulty: str = "Medium"  # Low, Medium, High
    prerequisites: str = "None specified"
    potential_impact: str = "Unknown impact"
    detection_difficulty: str = "Medium"  # Easy, Medium, Hard
    
    # CAPEC information
    capec_id: Optional[str] = None
    capec_name: Optional[str] = None
    capec_description: Optional[str] = None
    
    # CVE information
    cve_details: List[Dict[str, Any]] = field(default_factory=list)
    
    # Risk Scoring
    risk_score: float = 0.0
    
    # Metadata
    confidence: float = 0.0
    created_at: datetime = field(default_factory=datetime.now)

    def calculate_risk_score(self):
        """Calculates the risk score for the attack vector."""
        score = 0.0

        # Difficulty contribution
        difficulty_map = {"Low": 1, "Medium": 2, "High": 3}
        score += difficulty_map.get(self.difficulty, 1) * 2

        # Potential Impact contribution
        impact_map = {"Unknown impact": 1, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}
        score += impact_map.get(self.potential_impact, 1) * 1.5

        # CVE CVSS Score contribution
        if self.cve_details:
            max_cvss = 0.0
            for cve in self.cve_details:
                if cve.get("cvss_v31_score"):
                    max_cvss = max(max_cvss, float(cve["cvss_v31_score"]))
            score += max_cvss

        self.risk_score = round(score, 2)

    def add_capec_mapping(self, capec_id: str, capec_name: str, 
                         capec_description: str, confidence: float):
        """Add CAPEC mapping information"""
        self.capec_id = capec_id
        self.capec_name = capec_name
        self.capec_description = capec_description
        self.confidence = confidence
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for serialization"""
        return {
            "name": self.name,
            "description": self.description,
            "difficulty": self.difficulty,
            "prerequisites": self.prerequisites,
            "potential_impact": self.potential_impact,
            "detection_difficulty": self.detection_difficulty,
            "capec_id": self.capec_id,
            "capec_name": self.capec_name,
            "capec_description": self.capec_description,
            "confidence": self.confidence,
            "cve_details": self.cve_details,
            "risk_score": self.risk_score,
            "created_at": self.created_at.isoformat()
        }


class AttackTree:
    """Main attack tree structure containing multiple attack vectors"""
    
    def __init__(self, goal: str, description: str = ""):
        self.goal = goal
        self.description = description
        self.attack_vectors: List[AttackVector] = []
        self.created_at = datetime.now()
        self.last_modified = datetime.now()
        
        self.total_vectors = 0
        self.capec_mapped_count = 0
    
    def add_attack_vector(self, vector_data: Dict[str, Any]) -> AttackVector:
        vector = AttackVector(
            name=vector_data.get("name", "Unnamed Attack"),
            description=vector_data.get("description", "No description provided"),
            difficulty=vector_data.get("difficulty", "Medium"),
            prerequisites=vector_data.get("prerequisites", "None specified"),
            potential_impact=vector_data.get("potential_impact", "Unknown impact"),
            detection_difficulty=vector_data.get("detection_difficulty", "Medium")
        )
        self.attack_vectors.append(vector)
        self._update_statistics()
        return vector
    
    def get_attack_vector(self, name: str) -> Optional[AttackVector]:
        for vector in self.attack_vectors:
            if vector.name.lower() == name.lower():
                return vector
        return None
    
    def remove_attack_vector(self, name: str) -> bool:
        for i, vector in enumerate(self.attack_vectors):
            if vector.name.lower() == name.lower():
                del self.attack_vectors[i]
                self._update_statistics()
                return True
        return False
    
    def get_vectors_by_difficulty(self, difficulty: str) -> List[AttackVector]:
        return [v for v in self.attack_vectors if v.difficulty.lower() == difficulty.lower()]
    
    def get_high_confidence_vectors(self, min_confidence: float = 0.7) -> List[AttackVector]:
        return [v for v in self.attack_vectors if v.confidence >= min_confidence]
    
    def _update_statistics(self):
        self.total_vectors = len(self.attack_vectors)
        self.capec_mapped_count = sum(1 for v in self.attack_vectors if v.capec_id)
        self.last_modified = datetime.now()
    
    def get_statistics(self) -> Dict[str, Any]:
        return {
            "goal": self.goal,
            "total_vectors": self.total_vectors,
            "capec_mapped_count": self.capec_mapped_count,
            "mapping_percentage": (self.capec_mapped_count / max(self.total_vectors, 1)) * 100,
            "created_at": self.created_at.isoformat(),
            "last_modified": self.last_modified.isoformat()
        }
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "goal": self.goal,
            "description": self.description,
            "attack_vectors": [v.to_dict() for v in self.attack_vectors],
            "statistics": self.get_statistics()
        }
    
    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, default=str)
    
    def save_to_file(self, filename: str):
        with open(filename, "w") as f:
            f.write(self.to_json())
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AttackTree":
        tree = cls(data["goal"], data.get("description", ""))
        for vector_data in data.get("attack_vectors", []):
            vector = AttackVector(
                name=vector_data["name"],
                description=vector_data["description"],
                difficulty=vector_data.get("difficulty", "Medium"),
                prerequisites=vector_data.get("prerequisites", "None specified"),
                potential_impact=vector_data.get("potential_impact", "Unknown impact"),
                detection_difficulty=vector_data.get("detection_difficulty", "Medium")
            )
            if vector_data.get("capec_id"):
                vector.capec_id = vector_data["capec_id"]
                vector.capec_name = vector_data.get("capec_name")
                vector.capec_description = vector_data.get("capec_description")
                vector.confidence = vector_data.get("confidence", 0.0)
            if vector_data.get("cve_details"):
                vector.cve_details = vector_data.get("cve_details")
            vector.calculate_risk_score()
            tree.attack_vectors.append(vector)
        tree._update_statistics()
        return tree
    
    def get_overall_risk_score(self) -> float:
        if not self.attack_vectors:
            return 0.0
        total_risk = sum(v.risk_score for v in self.attack_vectors)
        return round(total_risk / len(self.attack_vectors), 2)
    
    @classmethod
    def from_json_file(cls, filename: str) -> "AttackTree":
        with open(filename, "r") as f:
            data = json.load(f)
        return cls.from_dict(data)
    
    def filter_vectors(self, difficulties: List[str] = None, min_confidence: float = 0.0) -> List[AttackVector]:
        filtered = self.attack_vectors.copy()
        if difficulties:
            filtered = [v for v in filtered if v.difficulty.lower() in [d.lower() for d in difficulties]]
        if min_confidence > 0:
            filtered = [v for v in filtered if v.confidence >= min_confidence]
        return filtered
    
    def export_summary(self) -> str:
        """Generate a text summary of the attack tree with CVEs and CAPEC data."""
        summary = f"""
# ATTACK TREE ANALYSIS REPORT

## Goal: {self.goal}

**Description:** {self.description or 'No description provided'}

**Generated On:** {self.created_at.strftime("%Y-%m-%d %H:%M:%S")}
**Last Modified:** {self.last_modified.strftime("%Y-%m-%d %H:%M:%S")}

## Summary Statistics

- **Total Attack Vectors:** {self.total_vectors}
- **CAPEC Mapped:** {self.capec_mapped_count} ({(self.capec_mapped_count/max(self.total_vectors,1)*100):.1f}%)
- **Overall Risk Score (Average):** {self.get_overall_risk_score():.2f}

## Attack Vector Details
"""
        summary += generate_summary(self.attack_vectors)
        return summary


def generate_summary(vectors: List[AttackVector]) -> str:
    """Generate CAPEC and CVE summaries for a list of attack vectors."""
    summary = ""
    for vector in vectors:
        summary += f"\n### {vector.name}\n"
        summary += f"- **Description:** {vector.description}\n"
        summary += f"- **Difficulty:** {vector.difficulty}\n"
        summary += f"- **Prerequisites:** {vector.prerequisites}\n"
        summary += f"- **Potential Impact:** {vector.potential_impact}\n"
        summary += f"- **Detection Difficulty:** {vector.detection_difficulty}\n"
        summary += f"- **Risk Score:** {vector.risk_score:.2f}\n"

        summary += "\n#### CAPEC Information\n"
        if vector.capec_id:
            capec_url = f"https://capec.mitre.org/data/definitions/{vector.capec_id.split('-')[-1]}.html"
            summary += f"- **ID:** [{vector.capec_id}]({capec_url})\n"
            summary += f"- **Name:** {vector.capec_name}\n"
            summary += f"- **Description:** {vector.capec_description or 'N/A'}\n"
            summary += f"- **Mapping Confidence:** {vector.confidence:.2%}\n"
        else:
            summary += "- No relevant CAPEC pattern found.\n"

        summary += "\n#### CVE Information\n"
        if vector.cve_details:
            for cve_data in vector.cve_details:
                cve_url = f"https://nvd.nist.gov/vuln/detail/{cve_data.get('id')}"
                summary += f"- **ID:** [{cve_data.get('id')}]({cve_url})\n"
                summary += f"  - **Description:** {cve_data.get('description')}\n"
                if cve_data.get("cvss_v31_severity"):
                    summary += f"  - **CVSS v3.1 Severity:** {cve_data.get('cvss_v31_severity')}\n"
                    summary += f"  - **CVSS v3.1 Score:** {cve_data.get('cvss_v31_score')}\n"
                else:
                    summary += "  - CVSS v3.1 data not available.\n"
        else:
            summary += "- No relevant CVE found.\n"

        summary += "\n"
    return summary


def merge_attack_trees(trees: List[AttackTree], new_goal: str) -> AttackTree:
    merged = AttackTree(new_goal, f"Merged from {len(trees)} attack trees")
    for tree in trees:
        for vector in tree.attack_vectors:
            merged.attack_vectors.append(copy.deepcopy(vector))
    merged._update_statistics()
    return merged


def compare_attack_trees(tree1: AttackTree, tree2: AttackTree) -> Dict[str, Any]:
    comparison = {
        "tree1_goal": tree1.goal,
        "tree2_goal": tree2.goal,
        "tree1_vectors": tree1.total_vectors,
        "tree2_vectors": tree2.total_vectors,
        "common_vector_names": [],
        "unique_to_tree1": [],
        "unique_to_tree2": []
    }
    tree1_names = {v.name for v in tree1.attack_vectors}
    tree2_names = {v.name for v in tree2.attack_vectors}
    tree1_lower = {name.lower() for name in tree1_names}
    tree2_lower = {name.lower() for name in tree2_names}
    comparison["common_vector_names"] = [name for name in tree1_names if name.lower() in tree2_lower]
    comparison["unique_to_tree1"] = [name for name in tree1_names if name.lower() not in tree2_lower]
    comparison["unique_to_tree2"] = [name for name in tree2_names if name.lower() not in tree1_lower]
    return comparison
