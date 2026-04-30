"""
L1 Path Setup
==============

Import this at the top of any L1 module that needs to import from
the shared data/ or classifiers/ directories.

    from _paths import setup_paths
    setup_paths()

This works regardless of where the project root is, because it
calculates paths relative to this file's own location.

Directory layout assumed:
    phishing_detector/
        data/              ← brand_database.py, email_service_database.py etc.
        classifiers/       ← actionable_keyword_classifier.py
        l1/                ← this file lives here
            _paths.py
            engine.py
            ...
        feature_extractors/ ← mime_structure_extractor.py etc.
"""

import os
import sys


def setup_paths() -> None:
    """
    Add shared directories to sys.path so that all L1 modules can import
    brand_database, email_service_database, homograph_detector, safe_domains,
    and actionable_keyword_classifier without knowing the project root.

    Safe to call multiple times — paths are only added once.
    """
    # l1/_paths.py → l1/ → project root
    l1_dir      = os.path.dirname(os.path.abspath(__file__))
    project_root = os.path.dirname(l1_dir)

    candidates = [
        os.path.join(project_root, "data"),
        os.path.join(project_root, "classifiers"),
        os.path.join(project_root, "feature_extractors"),
        l1_dir,   # so l1 sub-modules can import each other
    ]

    for path in candidates:
        if os.path.isdir(path) and path not in sys.path:
            sys.path.insert(0, path)


# Auto-setup when this module is imported
setup_paths()
