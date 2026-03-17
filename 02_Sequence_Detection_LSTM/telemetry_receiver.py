import pandas as pd
from collections import deque
import json
import asyncio
import sys
from improved_detector import ImprovedDeepLearningDetector

# Fix Windows console encoding
if sys.platform == 'win32':
    try:
        sys.stdout.reconfigure(encoding='utf-8')  # type: ignore
    except AttributeError:
        import io
        sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8')


class AdvancedTelemetryReceiver:
    """
    Receives telemetry from C# named pipe and parses batched JSON events.
    """
    def __init__(self, pipe_name=r'\\.\pipe\KernelTracingPipe', buffer_size=1000):
        self.pipe_name = pipe_name
        self.buffer = deque(maxlen=buffer_size)
        self.stats = {}
        self.is_connected = False

    async def connect(self, timeout=30):
        import win32file
        import time

        print(f"Connecting to pipe: {self.pipe_name}")
        start_time = time.time()

        while time.time() - start_time < timeout:
            try:
                self.pipe = win32file.CreateFile(
                    self.pipe_name, win32file.GENERIC_READ, 0, None,
                    win32file.OPEN_EXISTING, 0, None
                )
                self.is_connected = True
                print("Connected to kernel tracer!")
                return True
            except Exception:
                await asyncio.sleep(1)

        print("Connection timeout.")
        return False

    async def read_events(self, callback=None):
        """
        Reads batched JSON events from the pipe asynchronously.
        Each line can contain a batch of events.
        """
        import win32file

        if not self.is_connected:
            return

        print("Reading JSON telemetry...\n")
        line_buffer = ""

        try:
            while True:
                result, data = win32file.ReadFile(self.pipe, 65536)  # Read large chunks
                if data:
                    line_buffer += data.decode('utf-8', errors='ignore')

                    while '\n' in line_buffer:
                        line, line_buffer = line_buffer.split('\n', 1)
                        line = line.strip()
                        if not line:
                            continue

                        try:
                            events = json.loads(line)
                            for evt in events:
                                evt['parsed_at'] = pd.to_datetime(evt['Timestamp'])
                                self.buffer.append(evt)

                                # Update statistics
                                event_type = evt.get('EventType', 'Unknown')
                                self.stats[event_type] = self.stats.get(event_type, 0) + 1

                                # Pass to callback
                                if callback:
                                    callback(evt)
                        except json.JSONDecodeError:
                            continue

        except KeyboardInterrupt:
            print("\nStopped. Stats:", self.stats)

class RealTimeEDR:
    """
    Real-time EDR monitor using sliding window + ImprovedDeepLearningDetector.
    """
    def __init__(self, detector: ImprovedDeepLearningDetector, window_size=20, check_interval=5):
        self.detector = detector
        self.window_size = window_size
        self.check_interval = check_interval
        self.event_buffer = deque(maxlen=window_size)
        self.event_count = 0
        self.threat_count = 0
        self.whitelist_count = 0

    def on_event(self, event):
        self.event_buffer.append(event)
        self.event_count += 1

        # Extract event info
        etype = event.get('EventType', 'Unknown')
        ts = event.get('Timestamp', '')[:23]
        pid = event.get('PID', 'N/A')
        name = event.get('Name', 'Unknown')

        # Print summary based on event type
        if etype == 'ProcessStart':
            print(f"[{ts}] PROCESS  | PID:{pid:<5} | {name:<20} | Cmd: {str(event.get('CommandLine'))[:40]}")
        elif etype == 'NetworkConnect':
            print(f"[{ts}] NETWORK  | PID:{pid:<5} | {name:<20} | IP: {event.get('DestIP')}:{event.get('DestPort')}")
        elif etype.startswith('File'):
            print(f"[{ts}] FILE IO  | PID:{pid:<5} | {name:<20} | File: {str(event.get('FileName',''))[-40:]}")
        elif etype.startswith('Registry'):
            key = event.get('Key', event.get('KeyName', ''))
            print(f"[{ts}] REGISTRY | PID:{pid:<5} | {name:<20} | Key: {key}")
        elif etype == 'ImageLoad':
            print(f"[{ts}] IMAGE   | PID:{pid:<5} | {name:<20} | {event.get('FileName')}")
        else:
            print(f"[{ts}] {etype:<8} | PID:{pid:<5} | {name:<20}")

        # Analyze window every N events
        if self.event_count % self.check_interval == 0 and len(self.event_buffer) >= (self.window_size // 2):
            self._analyze_window()

    def _analyze_window(self):
        sequence_df = pd.DataFrame(list(self.event_buffer))
        try:
            result = self.detector.predict(sequence_df)

            if result.get('whitelisted', False):
                self.whitelist_count += 1
                print(f"\nTimeline Whitelisted: {result['explanation'][0]}\n")

            elif result['is_malicious']:
                self.threat_count += 1
                self._alert(result, sequence_df)

            else:
                prob = result['malicious_probability']
                if prob > 0.6:
                    print(f"\nSuspicious Timeline: {prob:.1%} confidence\n")

        except Exception as e:
            print(f"Detection error: {e}")

    def _alert(self, result, df):
        print("\n" + "!"*80)
        print("🚨 THREAT DETECTED 🚨")
        print("!"*80)
        print(f"Confidence: {result['malicious_probability']:.2%}")
        print("Reasons:")
        for reason in result['explanation']:
            print(f"  ► {reason}")

        print("\nRecent Events:")
        for _, event in df.tail(10).iterrows():
            line = str(event.get('CommandLine', event.get('FileName','')))[:50]
            print(f"  [{event['parsed_at'].strftime('%H:%M:%S')}] {event.get('EventType'):<14} | {event.get('Name')} | {line}")

        print("!"*80 + "\n")

async def main():
    print("="*80)
    print("Real-Time Python EDR")
    print("="*80)

    # Initialize detector
    detector = ImprovedDeepLearningDetector(window_size=20)
    print("[+] Training synthetic LSTM...")
    
    
    from improved_detector import main as train_demo
    train_demo()  # trains underlying LSTM quickly

    # Setup telemetry
    receiver = AdvancedTelemetryReceiver(buffer_size=2000)
    monitor = RealTimeEDR(detector=detector, window_size=20, check_interval=5)

    if await receiver.connect():
        await receiver.read_events(callback=monitor.on_event)
    else:
        print("Could not connect to tracer!")


if __name__ == "__main__":
    asyncio.run(main())