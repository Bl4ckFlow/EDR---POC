"""
Advanced Real-Time EDR - Clean Main Entrypoint
"""
import asyncio
from Shared_Utils.logger import logger
from monitor import UnifiedMonitor


async def main():
    logger.info("Starting EDR")
    print("EDR Ready")
    
    monitor = UnifiedMonitor()
    await monitor.run()

if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\nEDR shutdown cleanly by user.")
