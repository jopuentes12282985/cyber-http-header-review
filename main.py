"""Review security headers from captured HTTP responses."""

def analyze(data):
    headers={k.lower():str(v).strip() for k,v in data["headers"].items()}
    required={"content-security-policy","x-content-type-options","referrer-policy"}
    if data.get("https",True): required.add("strict-transport-security")
    missing=sorted(k for k in required if not headers.get(k))
    warnings=[]
    if headers.get("x-content-type-options","").lower()!="nosniff" and "x-content-type-options" not in missing: warnings.append("X-Content-Type-Options should be nosniff")
    return {"missing":missing,"warnings":warnings}

def main():
    import argparse
    import json
    import sys
    from pathlib import Path
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", nargs="?", help="JSON input file; omit to read stdin")
    args = parser.parse_args()
    try:
        data = json.loads(Path(args.input).read_text(encoding="utf-8")) if args.input else json.load(sys.stdin)
        print(json.dumps(analyze(data), ensure_ascii=False, indent=2))
    except (ValueError, KeyError, TypeError, OSError, OverflowError) as exc:
        parser.exit(2, f"Invalid input: {exc}\n")

if __name__ == "__main__":
    main()

