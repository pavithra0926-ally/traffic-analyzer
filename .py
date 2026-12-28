import streamlit as st
import pandas as pd
import random
from datetime import datetime, timedelta
import matplotlib.pyplot as plt

st.set_page_config(page_title="Network Traffic Analyzer", layout="wide")
st.title("🛡️ Network Traffic Analyzer")
st.markdown("Monitor | Analyze | Detect Suspicious Activity | Report")

# Sidebar
st.sidebar.header("⚙️ Controls")
num_packets = st.sidebar.slider("Packets to Generate", 50, 500, 200)

# Packet Capture - Simulated
def generate_ip():
    if random.random() < 0.15:
        return f"{random.randint(1,223)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(0,255)}"
    return f"192.168.1.{random.randint(2,50)}"

def capture_packets(n):
    data = []
    protocols = ["TCP", "UDP", "ICMP", "HTTP", "HTTPS", "DNS"]
    for i in range(n):
        src = generate_ip()
        dst = generate_ip()
        proto = random.choice(protocols)
        size = random.randint(64, 1500)
        if i % 37 == 0:
            src = "45.155.204.11"
            size = 1400
        data.append({
            "Time": datetime.now() - timedelta(seconds=random.randint(0, 3600)),
            "Source IP": src,
            "Destination IP": dst,
            "Protocol": proto,
            "Packet Size (Bytes)": size,
            "Status": "Normal"
        })
    return pd.DataFrame(data)

df = capture_packets(num_packets)

# Suspicious Detection
suspicious_ips = df["Source IP"].value_counts()
repeated_ips = suspicious_ips[suspicious_ips > 10].index.tolist()

def detect(row):
    reasons = []
    if row["Packet Size (Bytes)"] > 1300:
        reasons.append("High Traffic Spike")
    if not row["Source IP"].startswith("192.168.1."):
        reasons.append("Unknown IP")
    if row["Source IP"] in repeated_ips:
        reasons.append("Repeated Access")
    if reasons:
        return "SUSPICIOUS - " + ", ".join(reasons)
    return "Normal"

df["Status"] = df.apply(detect, axis=1)
suspicious_df = df[df["Status"] != "Normal"]

# Dashboard
col1, col2, col3, col4 = st.columns(4)
col1.metric("Total Packets", len(df))
col2.metric("Total Data (KB)", round(df["Packet Size (Bytes)"].sum()/1024, 2))
col3.metric("Active IPs", df["Source IP"].nunique())
col4.metric("🚨 Suspicious", len(suspicious_df))

st.divider()

col_left, col_right = st.columns(2)
with col_left:
    st.subheader("📊 Protocol Distribution")
    proto_counts = df["Protocol"].value_counts()
    fig1, ax1 = plt.subplots()
    ax1.pie(proto_counts.values, labels=proto_counts.index, autopct='%1.1f%%', startangle=90)
    ax1.axis('equal')
    st.pyplot(fig1)

with col_right:
    st.subheader("📈 Traffic Over Time")
    df_sorted = df.sort_values("Time")
    fig2, ax2 = plt.subplots()
    ax2.plot(df_sorted["Time"], df_sorted["Packet Size (Bytes)"], marker='o', markersize=2, linewidth=1)
    ax2.set_xlabel("Time")
    ax2.set_ylabel("Packet Size")
    plt.xticks(rotation=30)
    st.pyplot(fig2)

st.subheader("🚨 Suspicious Activity Log")
if len(suspicious_df) > 0:
    st.dataframe(suspicious_df, use_container_width=True)
else:
    st.success("No suspicious activity found! Network is safe.")

st.subheader("📋 All Captured Packets")
st.dataframe(df, use_container_width=True)

st.divider()
st.subheader("📄 Generate Report")
if st.button("Download Traffic Report (CSV)"):
    csv = df.to_csv(index=False).encode('utf-8')
    st.download_button(
        label="Click Here to Download CSV",
        data=csv,
        file_name="traffic_report.csv",
        mime="text/csv"
    )

st.caption("Project by: Your Name | Network Traffic Analyzer | Safe Educational Monitoring System")