
import requests
import json

def test_ai_endpoint():
    url = "http://127.0.0.1:8000/verify-ai"
    payload = {
        "title": "SQL Injection",
        "details": {"param": "id", "payload": "' OR 1=1--"}
    }
    
    print(f"Testing {url}...")
    try:
        resp = requests.post(url, json=payload, timeout=5)
        print(f"Status: {resp.status_code}")
        print(f"Response: {resp.text}")
        
        if resp.status_code == 500 and "OPENAI_API_KEY not set" in resp.text:
            print("PASS: Endpoint reachable, correctly flagging missing key.")
        elif resp.status_code == 200:
             print("PASS: AI Verification successful.")
        else:
             print("FAIL: Unexpected response.")
             
    except Exception as e:
        print(f"Error: {e}")

if __name__ == "__main__":
    test_ai_endpoint()
