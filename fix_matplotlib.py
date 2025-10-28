import os
import sys

# Add this BEFORE any matplotlib imports
try:
    libs_dir = os.path.join(os.path.dirname(__file__), '.matplotlib_libs')
    if not os.path.exists(libs_dir):
        os.makedirs(libs_dir, exist_ok=True)
except Exception:
    pass

# Now import matplotlib AFTER the directory setup
import matplotlib
matplotlib.use('Agg')  # Use non-interactive backend

import matplotlib.pyplot as plt