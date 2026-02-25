# app/frontend/streamlit_app.py
import sys, os
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import streamlit as st
import requests
import pandas as pd
import time

API_BASE = st.secrets.get("API_BASE") if "API_BASE" in st.secrets else "http://localhost:8000"

st.set_page_config(page_title="CyberSploit — UI", layout="wide")
st.title("CyberSploit — Streamlit UI (calls Flask API)")

with st.sidebar:
    st.header("Scan settings")
    target = st.text_input("Target (include scheme)", "https://example.com")
    max_pages = st.slider("Max pages", 1, 100, 20)
    st.markdown("---")
    st.write("API base:", API_BASE)
    if st.button("Get enabled plugins"):
        try:
            resp = requests.get(f"{API_BASE}/plugins", timeout=6)
            st.json(resp.json())
        except Exception as e:
            st.error(f"Error contacting API: {e}")

if st.button("Start scan"):
    if not target.startswith("http"):
        st.error("Include scheme (http/https).")
    else:
        with st.spinner("Requesting scan..."):
            try:
                r = requests.post(f"{API_BASE}/scan", json={"url": target, "max_pages": max_pages}, timeout=600)
                r.raise_for_status()
                data = r.json()
                results = data.get("results", [])
            except Exception as e:
                st.error(f"Scan failed: {e}")
                results = []
        st.success(f"Scan finished — {len(results)} pages processed.")
        # Flatten for table
        rows = []
        for p in results:
            url = p["url"]
            status = p["meta"].get("status")
            for plug in p["plugins"]:
                rows.append({
                    "page": url,
                    "status": status,
                    "plugin_id": plug.get("id"),
                    "title": plug.get("title"),
                    "severity": plug.get("severity"),
                    "details": str(plug.get("details"))
                })
        if rows:
            df = pd.DataFrame(rows)
            st.subheader("Findings")
            st.dataframe(df)
            # severity counts
            counts = df["severity"].fillna("info").value_counts()
            st.subheader("Severity counts")
            st.bar_chart(counts)
            # Export buttons
            col1, col2 = st.columns(2)
            with col1:
                if st.button("Export JSON"):
                    try:
                        resp = requests.get(f"{API_BASE}/export?format=json")
                        st.download_button("Download JSON", data=resp.content, file_name="scan_results.json", mime="application/json")
                    except Exception as e:
                        st.error(str(e))
            with col2:
                if st.button("Export CSV"):
                    try:
                        resp = requests.get(f"{API_BASE}/export?format=csv")
                        st.download_button("Download CSV", data=resp.content, file_name="scan_results.csv", mime="text/csv")
                    except Exception as e:
                        st.error(str(e))
        else:
            st.write("No findings returned.")
