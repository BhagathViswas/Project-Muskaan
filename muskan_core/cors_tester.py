# Compatibility wrapper: re-export cors/csp tests from cors_csp_tester
from .cors_csp_tester import run_cors_tests

__all__ = ["run_cors_tests"]
