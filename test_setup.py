"""
Basic setup test to verify all components are working
Run this before starting the main application
"""

import sys
import os
from pathlib import Path
import pytest # Added for pytest.fail()

# Add src to path
sys.path.append(os.path.join(os.path.dirname(__file__)))

def test_imports():
    """Test that all modules can be imported"""
    print("Testing imports...")
    
    try:
        from src.llm_integration import LLMIntegrator
        print("✅ LLM Integration module imported successfully")
    except ImportError as e:
        print(f"❌ Failed to import LLM Integration: {e}")
        pytest.fail(f"Failed to import LLM Integration: {e}")
    
    try:
        from src.attack_tree import AttackTree, AttackVector
        print("✅ Attack Tree module imported successfully")
    except ImportError as e:
        print(f"❌ Failed to import Attack Tree: {e}")
        pytest.fail(f"Failed to import Attack Tree: {e}")
    
    try:
        from src.visualization import TreeVisualizer
        print("✅ Visualization module imported successfully")
    except ImportError as e:
        print(f"❌ Failed to import Visualization: {e}")
        pytest.fail(f"Failed to import Visualization: {e}")
    
    try:
        from src.utils import CacheManager, TextProcessor
        print("✅ Utils module imported successfully")
    except ImportError as e:
        print(f"❌ Failed to import Utils: {e}")
        pytest.fail(f"Failed to import Utils: {e}")
    
    pass

def test_directories():
    """Test that required directories exist"""
    print("\nTesting directory structure...")
    
    required_dirs = [
        'src',
        'data',
        'data/capec_data',
        'data/cache',
        'data/sample_trees'
    ]
    
    all_good = True
    for dir_path in required_dirs:
        path = Path(dir_path)
        if path.exists():
            print(f"✅ Directory exists: {dir_path}")
        else:
            print(f"❌ Directory missing: {dir_path}")
            try:
                path.mkdir(parents=True, exist_ok=True)
                print(f"✅ Created directory: {dir_path}")
            except Exception as e:
                print(f"❌ Failed to create directory {dir_path}: {e}")
                all_good = False
    
    if not all_good:
        pytest.fail("One or more required directories were missing or could not be created.")
    pass

def test_basic_functionality():
    """Test basic functionality of core components"""
    print("\nTesting basic functionality...")
    
    try:
        # Test AttackTree creation
        from src.attack_tree import AttackTree
        tree = AttackTree("Test Attack Goal", "Test description")
        
        # Test adding attack vector
        vector_data = {
            "name": "Test Attack",
            "description": "Test attack description",
            "difficulty": "Medium",
            "prerequisites": "Test prerequisites"
        }
        
        tree.add_attack_vector(vector_data)
        
        if tree.total_vectors == 1:
            print("✅ Attack Tree creation and vector addition working")
        else:
            print("❌ Attack Tree functionality failed")
            pytest.fail("Attack Tree functionality failed")
        
        # Test TreeVisualizer
        from src.visualization import TreeVisualizer
        visualizer = TreeVisualizer()
        
        # This should not raise an exception
        stats = tree.get_statistics()
        if stats['total_vectors'] == 1:
            print("✅ Tree statistics working")
        else:
            print("❌ Tree statistics failed")
            pytest.fail("Tree statistics failed")
        
        # Test cache manager
        from src.utils import CacheManager
        cache = CacheManager("test_cache")
        cache.set("test_key", {"test": "data"})
        cached_data = cache.get("test_key")
        
        if cached_data and cached_data.get("test") == "data":
            print("✅ Cache manager working")
            # Clean up test cache
            cache.clear()
        else:
            print("❌ Cache manager failed")
            pytest.fail("Cache manager failed")
        
        pass
        
    except Exception as e:
        print(f"❌ Functionality test failed: {e}")
        pytest.fail(f"Functionality test failed: {e}")

def test_streamlit_dependencies():
    """Test Streamlit and visualization dependencies"""
    print("\nTesting Streamlit dependencies...")
    
    try:
        import streamlit as st
        print("✅ Streamlit imported successfully")
    except ImportError:
        print("❌ Streamlit not installed. Run: pip install streamlit")
        pytest.fail("Streamlit not installed.")
    
    try:
        import plotly.graph_objects as go
        print("✅ Plotly imported successfully")
    except ImportError:
        print("❌ Plotly not installed. Run: pip install plotly")
        pytest.fail("Plotly not installed.")
    
    try:
        import networkx as nx
        print("✅ NetworkX imported successfully")
    except ImportError:
        print("❌ NetworkX not installed. Run: pip install networkx")
        pytest.fail("NetworkX not installed.")
    
    pass

def main():
    """Run all tests"""
    print("=== Cybersecurity Attack Tree Generator Setup Test ===\n")
    
    all_tests_passed = True
    
    # Test imports
    if not test_imports():
        all_tests_passed = False
    
    # Test directories
    if not test_directories():
        all_tests_passed = False
    
    # Test basic functionality
    if not test_basic_functionality():
        all_tests_passed = False
    
    # Test Streamlit dependencies
    if not test_streamlit_dependencies():
        all_tests_passed = False
    
    print("\n" + "="*50)
    
    if all_tests_passed:
        print("🎉 ALL TESTS PASSED! Your setup is ready.")
        print("\nNext steps:")
        print("1. Copy .env.example to .env and add your API keys")
        print("2. Run the application with: streamlit run app.py")
        print("3. Open your browser to the provided URL")
    else:
        print("❌ Some tests failed. Please fix the issues above.")
        print("\nTroubleshooting:")
        print("1. Make sure you installed all requirements: pip install -r requirements.txt")
        print("2. Check that you're in the correct directory")
        print("3. Verify Python version is 3.8 or higher")
    
    return all_tests_passed

if __name__ == "__main__":
    success = main()
    # pytest handles exit code, no need for sys.exit here when run by pytest
    # sys.exit(0 if success else 1)