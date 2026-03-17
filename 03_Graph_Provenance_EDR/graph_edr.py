import pandas as pd
import json
import asyncio
import sys
import time
from collections import deque
import networkx as nx 

# Fix Windows console encoding
if sys.platform == 'win32':
    try:
        sys.stdout.reconfigure(encoding='utf-8') # type: ignore
    except AttributeError:
        import io
        sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8')

class AdvancedTelemetryReceiver:
    """
    Asynchronous telemetry receiver.
    Connects to a C# kernel tracer pipe and reads JSON telemetry events.
    """
    def __init__(self, pipe_name=r'\\.\pipe\KernelTracingPipe'):
        self.pipe_name = pipe_name
        self.is_connected = False

    async def connect(self, timeout=30):
        """
        Attempts to connect to the named pipe with a timeout.
        """
        import win32file
        print(f"Connecting to pipe: {self.pipe_name}")
        start_time = time.time()

        while time.time() - start_time < timeout:
            try:
                self.pipe = win32file.CreateFile(
                    self.pipe_name, win32file.GENERIC_READ, 0, None,
                    win32file.OPEN_EXISTING, 0, None
                )
                self.is_connected = True
                print("Connected to kernel tracer")
                return True
            except Exception:
                await asyncio.sleep(0.5)

        print("Connection timed out.")
        return False

    async def read_events(self, callback=None):
        """
        Continuously reads events from the pipe and parses them as JSON.
        Each event can be passed to a callback function for processing.
        """
        import win32file
        if not self.is_connected: return
        print("Reading telemetry data for graph construction...\n")
        
        line_buffer = ""
        try:
            while True:
                result, data = win32file.ReadFile(self.pipe, 65536)
                if data:
                    line_buffer += data.decode('utf-8', errors='ignore')
                    while '\n' in line_buffer:
                        line, line_buffer = line_buffer.split('\n', 1)
                        line = line.strip()
                        if line:
                            try:
                                events = json.loads(line)
                                for evt in events:
                                    evt['parsed_at'] = pd.Timestamp.now()
                                    if callback: callback(evt)
                            except json.JSONDecodeError:
                                continue
        except KeyboardInterrupt:
            print("\nTelemetry receiver stopped.")


class GraphEDRMonitor:
    """
    Converts a stream of events into a dynamic provenance graph.
    Detects suspicious activity heuristically based on graph topology.
    """
    def __init__(self, window_size=200):
        self.event_buffer = deque(maxlen=window_size)
        self.event_count = 0
        
        # Directed graph to represent processes, files, registry, and network
        self.graph = nx.DiGraph()

    def on_event(self, event):
        """
        Handles each incoming event:
        - Adds it to the event buffer
        - Periodically updates the graph and performs analysis
        """
        self.event_buffer.append(event)
        self.event_count += 1

        etype = event.get('EventType', '')
        if etype in ['ProcessStart', 'NetworkConnect']:
            ts = event['parsed_at'].strftime('%H:%M:%S')
            name = event.get('Name', 'Unknown')
            pid = event.get('PID', 'N/A')
            print(f"[{ts}] Event: {etype} | {name} (PID:{pid})")

        # Build and analyze graph every 50 events
        if self.event_count % 50 == 0:
            self._build_and_analyze_graph()

    def _build_and_analyze_graph(self):
        """
        Constructs a graph from the recent events buffer.
        Adds nodes and edges for processes, files, network connections, and registry keys.
        Performs simple anomaly detection based on graph topology.
        """
        self.graph.clear()  # Clear previous graph for the new window

        for evt in self.event_buffer:
            etype = evt.get('EventType')
            pid = evt.get('PID')
            proc_name = evt.get('Name', 'Unknown')
            
            # Unique node identifier for the process
            proc_node = f"PROC_{pid}_{proc_name}"
            
            self.graph.add_node(proc_node, type='Process', name=proc_name, pid=pid)

            if etype == 'ProcessStart':
                parent_pid = evt.get('ParentPID')
                if parent_pid and parent_pid != 0:
                    parent_node = f"PROC_{parent_pid}"
                    self.graph.add_node(parent_node, type='Process', pid=parent_pid)
                    self.graph.add_edge(parent_node, proc_node, relation='spawned')

            elif etype in ['FileCreate', 'ImageLoad']:
                file_path = evt.get('FileName', evt.get('CommandLine', 'Unknown'))
                file_node = f"FILE_{file_path}"
                self.graph.add_node(file_node, type='File', path=file_path)
                self.graph.add_edge(proc_node, file_node, relation='touched_file')

            elif etype == 'NetworkConnect':
                ip = evt.get('DestIP', 'Unknown')
                port = evt.get('DestPort', '')
                net_node = f"NET_{ip}:{port}"
                self.graph.add_node(net_node, type='Network', ip=ip)
                self.graph.add_edge(proc_node, net_node, relation='connected_to')
                
            elif etype.startswith('Registry'):
                key = evt.get('Key', 'Unknown')
                reg_node = f"REG_{key}"
                self.graph.add_node(reg_node, type='Registry', key=key)
                self.graph.add_edge(proc_node, reg_node, relation='modified_registry')

        # Perform basic topological anomaly detection
        self._detect_anomalies()

    def _detect_anomalies(self):
        """
        Detects potential anomalies using simple heuristics:
        - Processes with network connections and extensive file activity
        - Extracts basic graph features (degree, neighbors)
        """
        print("\n" + "="*60)
        print(f"Graph Analysis (Nodes: {self.graph.number_of_nodes()}, Edges: {self.graph.number_of_edges()})")
        print("="*60)

        process_nodes = [
            n for n, attr in self.graph.nodes(data=True) 
            if attr is not None and attr.get('type') == 'Process'
        ]
        
        for proc in process_nodes:
            deg = self.graph.degree[proc]
            
            neighbors = list(self.graph.successors(proc))
            
            network_conns = [n for n in neighbors if str(n).startswith('NET_')]
            file_conns = [n for n in neighbors if str(n).startswith('FILE_')]
            
            # Simple heuristic: processes with both network activity and many file modifications
            if len(network_conns) > 0 and len(file_conns) > 5:
                print(f"Anomalous process detected: {proc}")
                print(f"   ├─ Total degree: {deg}")
                print(f"   ├─ Network connections: {len(network_conns)} (example: {network_conns[0]})")
                print(f"   └─ Modified files: {len(file_conns)}")


async def main():
    print("="*80)
    print("GRAPH-BASED EDR MONITOR INITIALIZED")
    print("="*80)
    
    receiver = AdvancedTelemetryReceiver()
    monitor = GraphEDRMonitor(window_size=300)

    if await receiver.connect():
        try:
            await receiver.read_events(callback=monitor.on_event)
        except KeyboardInterrupt:
            pass

if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\nEDR shutdown cleanly by user.")