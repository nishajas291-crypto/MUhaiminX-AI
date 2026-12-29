import os
# Tests must never call live Gemini: fast, free, deterministic.
os.environ["GEMINI_API_KEY"] = ""
os.environ["GOOGLE_API_KEY"] = ""
