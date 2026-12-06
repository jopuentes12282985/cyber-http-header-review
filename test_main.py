from main import *

assert len(analyze({"headers":{}})["missing"])==4
assert "strict-transport-security" not in analyze({"headers":{},"https":False})["missing"]
assert analyze({"headers":{"X-Content-Type-Options":"invalid"}})["warnings"]

print("PASS: cyber-http-header-review")
