"""
Unified Real-Time EDR Monitor
Combines pipe reading, analysis, alerting, and threat memory.
"""
import asyncio
import json
from collections import deque
from typing import Dict, Any
import pandas as pd
import win32file
import time

from Shared_Utils.config import config
from Shared_Utils.logger import logger
from model_manager import model_mgr


class UnifiedMonitor:
    def __init__(self):
        import keras
        keras.backend.clear_session()

        self.detector = model_mgr.ensure_trained()
        self.event_buffer = deque(maxlen=config.WINDOW_SIZE)
        self.event_count = 0
        self.threats = 0
        self.whitelists = 0

        # Threat memory
        self.pid_memory = {}
        self.alerted_pids = set()

        self.pipe = None
        self.is_connected = False

    async def connect(self, timeout=30):
        """Connect to the C# tracer pipe."""
        logger.info(f"Connecting to {config.PIPE_NAME}")
        start = time.time()

        while time.time() - start < timeout:
            try:
                self.pipe = win32file.CreateFile(
                    config.PIPE_NAME,
                    win32file.GENERIC_READ, 0, None,
                    win32file.OPEN_EXISTING, 0, None
                )
                self.is_connected = True
                logger.info("Pipe connected successfully")
                return True
            except:
                await asyncio.sleep(0.5)

        logger.error("Pipe connection timeout")
        return False

    async def run(self):
        """Main loop for reading and processing events."""
        if not await self.connect():
            return

        logger.info("Starting event processing")
        buffer = ""

        try:
            while True:
                result, data = win32file.ReadFile(self.pipe, 65536)
                if data:
                    buffer += data.decode('utf-8', errors='ignore')
                    while '\n' in buffer:
                        line, buffer = buffer.split('\n', 1)
                        line = line.strip()
                        if line:
                            await self._process_batch(line)

        except KeyboardInterrupt:
            logger.info("Stopping monitor")
        finally:
            await self._print_stats()

    async def _process_batch(self, json_line: str):
        """Process a batch of JSON events."""
        try:
            events = json.loads(json_line)
            for event in events:
                # Normalize event fields
                event.setdefault('Name', event.get('name', 'Unknown'))
                event.setdefault('CommandLine', event.get('cmdline', ''))
                event.setdefault('parsed_at', pd.Timestamp.now())

                self.event_buffer.append(event)
                self.event_count += 1

                self._print_event(event)

                # Run detection periodically
                if (self.event_count % config.CHECK_INTERVAL == 0 and
                        len(self.event_buffer) >= config.WINDOW_SIZE // 2):
                    await self._analyze()

        except json.JSONDecodeError:
            pass

    def _print_event(self, event: Dict[str, Any]):
        """Print ProcessStart and NetworkConnect events only."""
        etype = event['EventType']
        if etype not in ['ProcessStart', 'NetworkConnect']:
            return

        ts = event['parsed_at'].strftime('%H:%M:%S')
        pid = event.get('PID', 'N/A')
        name = event['Name'][:20]
        detail = (event.get('CommandLine') or event.get('DestIP') or '')[:40]

        icon_map = {
            'ProcessStart': 'PROCESS',
            'NetworkConnect': 'NETWORK',
        }
        print(f"[{ts}] {icon_map.get(etype, ''):<8} PID:{pid:<5} | {name:<20} | {detail}")

    async def _analyze(self):
        """Run detection on the current window and apply threat memory logic."""
        df = pd.DataFrame(self.event_buffer)
        try:
            result = self.detector.predict(df)

            # Get current PIDs
            if 'pid' in df.columns:
                current_pids = df['pid'].dropna().unique()
            else:
                current_pids = df['PID'].dropna().unique()

            current_prob = result['malicious_probability']

            # Update PID memory
            for pid in current_pids:
                if current_prob > self.pid_memory.get(pid, 0.0):
                    self.pid_memory[pid] = current_prob

            historical_max = max([self.pid_memory.get(pid, 0.0) for pid in current_pids], default=0.0)

            # Override non-malicious if historical max exceeds threshold
            if not result['is_malicious'] and historical_max >= config.ALERT_THRESHOLD:
                result['is_malicious'] = True
                result['malicious_probability'] = historical_max
                result['explanation'].insert(0, f"Historical threat memory: PID previously reached {historical_max:.1%} confidence")

            # Deduplicate alerts
            if result['is_malicious']:
                worst_pid = max(current_pids, key=lambda p: self.pid_memory.get(p, 0.0), default="Unknown")
                if worst_pid not in self.alerted_pids:
                    self.alerted_pids.add(worst_pid)
                    self.threats += 1
                    self._alert(result, df)

            elif result.get('whitelisted'):
                self.whitelists += 1

            elif result['malicious_probability'] > config.SUSPICIOUS_THRESHOLD:
                print(f"Suspicious activity detected with confidence {result['malicious_probability']:.1%}")

        except Exception as e:
            logger.error(f"Analysis error: {e}")

    def _alert(self, result, df):
        """Print detailed threat alert."""
        print("\n" + "="*60)
        print("LIVE THREAT DETECTED")
        print("="*60)
        print(f"Confidence: {result['malicious_probability']:.1%}")
        print("\nTriggers:")
        for r in result.get('explanation', []):
            print(f"  • {r}")

        print("\nTimeline (last 8 events):")
        for _, e in df.tail(8).iterrows():
            ts = e.get('parsed_at')
            ts_str = ts.strftime('%H:%M:%S') if pd.notna(ts) else '?'
            etype = e.get('EventType') or e.get('eventtype') or '?'
            name = e.get('Name') or e.get('name') or '?'
            detail = str(
                e.get('CommandLine') or e.get('cmdline') or e.get('FileName') or
                e.get('filename') or e.get('Key') or ''
            )[:50]
            print(f"  [{ts_str}] {etype:<12} | {name:<15} | {detail}")

        print("="*60 + "\n")

    async def _print_stats(self):
        """Print session summary."""
        print("\n" + "="*50)
        print("EDR SESSION SUMMARY")
        print("="*50)
        print(f"Events processed: {self.event_count:,}")
        print(f"Threats detected: {self.threats}")
        print(f"Whitelisted events: {self.whitelists}")
        print("="*50)