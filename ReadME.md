# EDR: From Sequence Models to Provenance Graphs

This project is a **Proof of Concept (PoC)** for an Endpoint Detection and Response (EDR) system. It encompasses real-time kernel-level data collection, asynchronous data ingestion, and advanced behavioral analysis using **Machine Learning** and **Graph Theory**.

The project documents the architectural evolution from standard sequential deep learning to state-of-the-art topological graph analysis to handle real-world operating system noise.

---

## System Architecture

### Kernel Telemetry (C# / ETW)

A low-level tracer utilizing **Event Tracing for Windows (ETW)** to capture critical system events in real-time. It monitors:

- Process creation  
- Network connections  
- File I/O  
- Registry modifications  
- Image/DLL loads  

The telemetry is batched and streamed in **JSON format** over a **Named Pipe**.

---

### Ingestion Engine (Python)

An asynchronous data pipeline (using `asyncio` and `win32file`) that:

- Reads the Named Pipe  
- Normalizes raw JSON telemetry  
- Feeds it into detection engines **in real-time**

---

### Detection Engineering & Research

During development, two distinct behavioral analysis architectures were implemented and evaluated against simulated fileless malware and real-world system noise.

---

#### Approach 1: Sequential Deep Learning (LSTM + NLP)

**Location:** `02_Sequence_Detection_LSTM`

**Mechanism:**  

- Telemetry stream is analyzed as a chronological time-series  
- An NLP feature extractor calculates **Shannon entropy** of command lines and file paths to identify obfuscation (e.g., Base64 encoded payloads)  
- Features are fed into a **Long Short-Term Memory (LSTM)** neural network  

**Challenges Identified:**  

- Highly accurate on synthetic data, but struggled with real-world OS dynamics  
- **Log Exhaustion:** benign bursts of activity push malicious events out of the memory window  
- **Guilt by Association:** system tasks (e.g., Windows Defender) being flagged because they scanned files concurrently with an attack  

**Mitigations:**  

- Implemented a **Threat Memory state**  
- Targeted **cooldown timers**  
- Strict **process whitelisting** to stabilize alerts

---

#### Approach 2: Provenance Graphs (Topological Analysis)

**Location:** `03_Graph_Provenance_EDR`

**Mechanism:**  

- Telemetry is modeled as a **Directed Graph** using **NetworkX**  
- **Nodes:** processes, files, network sockets, registry keys  
- **Edges:** system actions (`spawned`, `touched_file`, `connected_to`)  

**Results:**  

- Detects **Topological Anomalies** instead of relying on sequence order  
- Example: Dropper malware identified by a **Star Topology** (a single process node spawning a network connection node and multiple file nodes simultaneously)  
- Eliminates false positives caused by linear time-series analysis  
- Serves as the foundational data structure for a **Graph Neural Network (GNN)**

---

## Repository Structure

- **01_Data_Collection**  
  Contains the C# ETW Kernel Tracer

- **02_Sequence_Detection_LSTM**  
  Contains:
  - NLP feature extractor
  - LSTM model manager
  - Sequential real-time monitor

- **03_Graph_Provenance_EDR**  
  Contains:
  - Real-time graph builder
  - Topological anomaly detection engine

- **Shared_Utils**  
  Contains:
  - Shared configurations
  - Structured logging utilities
