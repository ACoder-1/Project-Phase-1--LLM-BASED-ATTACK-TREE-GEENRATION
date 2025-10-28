"""
Utility Functions Module

This module contains helper functions and utilities used throughout
the attack tree generation system.
"""

import os
import json
import hashlib
import re
from typing import List, Dict, Any, Optional, Tuple
from datetime import datetime, timedelta
import requests
from pathlib import Path
import logging

# Setup logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class CacheManager:
    """Manages caching of API responses and processed data"""
    
    def __init__(self, cache_dir: str = "data/cache"):
        """Initialize cache manager"""
        self.cache_dir = Path(cache_dir)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.default_expiry_hours = 24
    
    def _get_cache_key(self, data: str) -> str:
        """Generate cache key from data"""
        return hashlib.md5(data.encode()).hexdigest()
    
    def _get_cache_path(self, cache_key: str) -> Path:
        """Get full path to cache file"""
        return self.cache_dir / f"{cache_key}.json"
    
    def get(self, key: str, expiry_hours: Optional[int] = None) -> Optional[Any]:
        """Get item from cache"""
        cache_key = self._get_cache_key(key)
        cache_path = self._get_cache_path(cache_key)
        
        if not cache_path.exists():
            return None
        
        try:
            with open(cache_path, 'r') as f:
                cached_data = json.load(f)
            
            # Check expiry
            expiry_hours = expiry_hours or self.default_expiry_hours
            cached_time = datetime.fromisoformat(cached_data['timestamp'])
            expiry_time = cached_time + timedelta(hours=expiry_hours)
            
            if datetime.now() > expiry_time:
                cache_path.unlink()  # Delete expired cache
                return None
            
            return cached_data['data']
            
        except (json.JSONDecodeError, KeyError, ValueError) as e:
            logger.warning(f"Invalid cache file {cache_path}: {e}")
            cache_path.unlink()  # Delete corrupted cache
            return None
    
    def set(self, key: str, data: Any) -> None:
        """Set item in cache"""
        cache_key = self._get_cache_key(key)
        cache_path = self._get_cache_path(cache_key)
        
        cached_data = {
            'timestamp': datetime.now().isoformat(),
            'data': data
        }
        
        try:
            with open(cache_path, 'w') as f:
                json.dump(cached_data, f, indent=2, default=str)
        except Exception as e:
            logger.error(f"Failed to cache data: {e}")
    
    def clear(self) -> None:
        """Clear all cached data"""
        for cache_file in self.cache_dir.glob("*.json"):
            cache_file.unlink()
        logger.info("Cache cleared")
    
    def get_cache_stats(self) -> Dict[str, Any]:
        """Get cache statistics"""
        cache_files = list(self.cache_dir.glob("*.json"))
        total_size = sum(f.stat().st_size for f in cache_files)
        
        return {
            "total_files": len(cache_files),
            "total_size_mb": total_size / (1024 * 1024),
            "cache_dir": str(self.cache_dir)
        }


class TextProcessor:
    """Text processing utilities for NLP tasks"""
    
    @staticmethod
    def clean_text(text: str) -> str:
        """Clean and normalize text"""
        if not text:
            return ""
        
        # Remove extra whitespace
        text = re.sub(r'\s+', ' ', text.strip())
        
        # Remove special characters but keep basic punctuation
        text = re.sub(r'[^\w\s\.\,\!\?\-\(\)]', '', text)
        
        return text
    
    @staticmethod
    def extract_keywords(text: str, min_length: int = 3) -> List[str]:
        """Extract keywords from text"""
        # Simple keyword extraction - can be improved with spaCy
        words = re.findall(r'\b[a-zA-Z]{' + str(min_length) + ',}\b', text.lower())
        
        # Remove common stop words
        stop_words = {'the', 'and', 'or', 'but', 'in', 'on', 'at', 'to', 'for', 
                     'of', 'with', 'by', 'from', 'up', 'about', 'into', 'through',
                     'during', 'before', 'after', 'above', 'below', 'between'}
        
        keywords = [word for word in words if word not in stop_words]
        return list(set(keywords))  # Remove duplicates
    
    @staticmethod
    def calculate_similarity(text1: str, text2: str) -> float:
        """Calculate simple text similarity using Jaccard index"""
        if not text1 or not text2:
            return 0.0
        
        words1 = set(TextProcessor.extract_keywords(text1))
        words2 = set(TextProcessor.extract_keywords(text2))
        
        if not words1 or not words2:
            return 0.0
        
        intersection = len(words1.intersection(words2))
        union = len(words1.union(words2))
        
        return intersection / union if union > 0 else 0.0
    
    @staticmethod
    def truncate_text(text: str, max_length: int, suffix: str = "...") -> str:
        """Truncate text to specified length"""
        if not text or len(text) <= max_length:
            return text
        
        truncated = text[:max_length - len(suffix)]
        return truncated + suffix


class APIHelper:
    """Helper functions for API interactions"""
    
    @staticmethod
    def make_request(url: str, params: Dict = None, headers: Dict = None, 
                    timeout: int = 30, max_retries: int = 3) -> Optional[Dict]:
        """Make HTTP request with retries and error handling"""
        
        for attempt in range(max_retries):
            try:
                response = requests.get(url, params=params, headers=headers, timeout=timeout)
                
                if response.status_code == 200:
                    return response.json()
                elif response.status_code == 429:  # Rate limited
                    wait_time = 2 ** attempt  # Exponential backoff
                    logger.warning(f"Rate limited. Waiting {wait_time} seconds...")
                    time.sleep(wait_time)
                    continue
                else:
                    logger.error(f"HTTP {response.status_code}: {response.text}")
                    return None
                    
            except requests.exceptions.Timeout:
                logger.warning(f"Request timeout (attempt {attempt + 1})")
                if attempt < max_retries - 1:
                    time.sleep(1)
                    continue
            except requests.exceptions.RequestException as e:
                logger.error(f"Request error: {e}")
                return None
        
        logger.error(f"Failed to complete request after {max_retries} attempts")
        return None
    
    @staticmethod
    def validate_api_response(response: Dict, required_fields: List[str]) -> bool:
        """Validate API response has required fields"""
        if not response:
            return False
        
        for field in required_fields:
            if field not in response:
                logger.warning(f"Missing required field: {field}")
                return False
        
        return True


class FileManager:
    """File management utilities"""
    
    @staticmethod
    def ensure_directory(path: str) -> Path:
        """Ensure directory exists, create if it doesn't"""
        dir_path = Path(path)
        dir_path.mkdir(parents=True, exist_ok=True)
        return dir_path
    
    @staticmethod
    def save_json(data: Any, filepath: str, indent: int = 2) -> bool:
        """Save data to JSON file"""
        try:
            path = Path(filepath)
            path.parent.mkdir(parents=True, exist_ok=True)
            
            with open(path, 'w') as f:
                json.dump(data, f, indent=indent, default=str)
            return True
        except Exception as e:
            logger.error(f"Failed to save JSON to {filepath}: {e}")
            return False
    
    @staticmethod
    def load_json(filepath: str) -> Optional[Any]:
        """Load data from JSON file"""
        try:
            with open(filepath, 'r') as f:
                return json.load(f)
        except FileNotFoundError:
            logger.warning(f"File not found: {filepath}")
            return None
        except json.JSONDecodeError as e:
            logger.error(f"Invalid JSON in {filepath}: {e}")
            return None
    
    @staticmethod
    def get_file_info(filepath: str) -> Dict[str, Any]:
        """Get file information"""
        path = Path(filepath)
        
        if not path.exists():
            return {"exists": False}
        
        stat = path.stat()
        return {
            "exists": True,
            "size_bytes": stat.st_size,
            "size_mb": stat.st_size / (1024 * 1024),
            "modified": datetime.fromtimestamp(stat.st_mtime).isoformat(),
            "created": datetime.fromtimestamp(stat.st_ctime).isoformat()
        }


class ValidationHelper:
    """Data validation utilities"""
    
    @staticmethod
    def validate_attack_goal(goal: str) -> Tuple[bool, str]:
        """Validate attack goal input"""
        if not goal or not goal.strip():
            return False, "Attack goal cannot be empty"
        
        goal = goal.strip()
        
        if len(goal) < 5:
            return False, "Attack goal too short (minimum 5 characters)"
        
        if len(goal) > 500:
            return False, "Attack goal too long (maximum 500 characters)"
        
        # Check for potentially harmful content
        harmful_patterns = [
            r'\b(kill|murder|bomb|terrorist|illegal)\b',
            r'\b(child|minor|school)\b.*\b(harm|attack)\b'
        ]
        
        for pattern in harmful_patterns:
            if re.search(pattern, goal.lower()):
                return False, "Attack goal contains inappropriate content"
        
        return True, "Valid attack goal"
    
    @staticmethod
    def validate_cvss_score(score: float) -> bool:
        """Validate CVSS score is in valid range"""
        return 0.0 <= score <= 10.0
    
    @staticmethod
    def validate_risk_level(risk_level: str) -> bool:
        """Validate risk level is one of the allowed values"""
        valid_levels = {"Low", "Medium", "High", "Critical", "Unknown"}
        return risk_level in valid_levels
    
    @staticmethod
    def validate_difficulty(difficulty: str) -> bool:
        """Validate difficulty level"""
        valid_difficulties = {"Low", "Medium", "High"}
        return difficulty in valid_difficulties


class DataFormatter:
    """Data formatting utilities"""
    
    @staticmethod
    def format_cvss_score(score: Optional[float]) -> str:
        """Format CVSS score for display"""
        if score is None or score == 0:
            return "N/A"
        return f"{score:.1f}"
    
    @staticmethod
    def format_percentage(value: float, total: float) -> str:
        """Format percentage for display"""
        if total == 0:
            return "0.0%"
        return f"{(value/total*100):.1f}%"
    
    @staticmethod
    def format_risk_badge(risk_level: str) -> str:
        """Format risk level as colored badge (for Streamlit)"""
        colors = {
            "Critical": "🔴",
            "High": "🟠", 
            "Medium": "🟡",
            "Low": "🟢",
            "Unknown": "⚪"
        }
        
        emoji = colors.get(risk_level, "⚪")
        return f"{emoji} {risk_level}"
    
    @staticmethod
    def format_timestamp(timestamp: str) -> str:
        """Format ISO timestamp for display"""
        try:
            dt = datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
            return dt.strftime("%Y-%m-%d %H:%M:%S")
        except:
            return timestamp


class ConfigManager:
    """Configuration management"""
    
    def __init__(self, config_file: str = ".env"):
        """Initialize config manager"""
        self.config_file = config_file
        self.config = {}
        self.load_config()
    
    def load_config(self):
        """Load configuration from file"""
        if os.path.exists(self.config_file):
            try:
                with open(self.config_file, 'r') as f:
                    for line in f:
                        line = line.strip()
                        if line and not line.startswith('#') and '=' in line:
                            key, value = line.split('=', 1)
                            self.config[key.strip()] = value.strip()
            except Exception as e:
                logger.error(f"Error loading config: {e}")
    
    def get(self, key: str, default: Any = None) -> Any:
        """Get configuration value"""
        return self.config.get(key, os.environ.get(key, default))
    
    def set(self, key: str, value: str):
        """Set configuration value"""
        self.config[key] = value
    
    def save_config(self):
        """Save configuration to file"""
        try:
            with open(self.config_file, 'w') as f:
                f.write("# Cybersecurity Attack Tree Generator Configuration\n")
                for key, value in self.config.items():
                    f.write(f"{key}={value}\n")
        except Exception as e:
            logger.error(f"Error saving config: {e}")


class ProgressTracker:
    """Track progress of long-running operations"""
    
    def __init__(self, total_steps: int, description: str = "Processing"):
        """Initialize progress tracker"""
        self.total_steps = total_steps
        self.current_step = 0
        self.description = description
        self.start_time = datetime.now()
        self.step_times = []
    
    def update(self, step_description: str = ""):
        """Update progress"""
        self.current_step += 1
        self.step_times.append(datetime.now())
        
        # Calculate progress percentage
        progress = (self.current_step / self.total_steps) * 100
        
        # Estimate remaining time
        if len(self.step_times) > 1:
            avg_step_time = sum(
                (self.step_times[i] - self.step_times[i-1]).total_seconds()
                for i in range(1, len(self.step_times))
            ) / (len(self.step_times) - 1)
            
            remaining_steps = self.total_steps - self.current_step
            estimated_remaining = remaining_steps * avg_step_time
            
            logger.info(f"{self.description}: {progress:.1f}% "
                       f"({self.current_step}/{self.total_steps}) - "
                       f"{step_description} - "
                       f"ETA: {estimated_remaining:.1f}s")
        else:
            logger.info(f"{self.description}: {progress:.1f}% "
                       f"({self.current_step}/{self.total_steps}) - "
                       f"{step_description}")
    
    def complete(self):
        """Mark progress as complete"""
        total_time = (datetime.now() - self.start_time).total_seconds()
        logger.info(f"{self.description} completed in {total_time:.1f}s")


# Utility functions
def sanitize_filename(filename: str) -> str:
    """Sanitize filename for cross-platform compatibility"""
    # Remove/replace invalid characters
    invalid_chars = '<>:"/\\|?*'
    for char in invalid_chars:
        filename = filename.replace(char, '_')
    
    # Remove extra spaces and dots
    filename = re.sub(r'\s+', '_', filename.strip())
    filename = re.sub(r'\.+', '.', filename)
    
    # Limit length
    if len(filename) > 200:
        name, ext = os.path.splitext(filename)
        filename = name[:200-len(ext)] + ext
    
    return filename


def calculate_confidence_score(similarity: float, exact_match: bool = False) -> float:
    """Calculate confidence score for mappings"""
    if exact_match:
        return 1.0
    
    # Adjust similarity score with thresholds
    if similarity >= 0.8:
        return 0.9
    elif similarity >= 0.6:
        return 0.7
    elif similarity >= 0.4:
        return 0.5
    elif similarity >= 0.2:
        return 0.3
    else:
        return 0.1


def generate_report_id() -> str:
    """Generate unique report ID"""
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    random_suffix = hashlib.md5(str(datetime.now()).encode()).hexdigest()[:8]
    return f"attack_tree_{timestamp}_{random_suffix}"


# Import time module for sleep functionality
import time