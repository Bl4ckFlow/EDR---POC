using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Parsers.Kernel;
using Microsoft.Diagnostics.Tracing.Session;
using System;
using System.Collections.Concurrent;
using System.IO;
using System.IO.Pipes;
using System.Text.Json;
using System.Threading.Tasks;

class UltimateKernelTracer
{
    private static BlockingCollection<object> EventQueue = new BlockingCollection<object>(new ConcurrentQueue<object>());

    static async Task Main(string[] args)
    {
        Console.WriteLine("=== Ultimate Kernel Telemetry Tracer ===");
        Console.WriteLine("Run as ADMINISTRATOR!\n");

        try
        {
            using var pipeServer = new NamedPipeServerStream("KernelTracingPipe", PipeDirection.Out, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
            using var session = new TraceEventSession("UltimateKernelSession");

            Console.WriteLine("Waiting for Python to connect...");
            await pipeServer.WaitForConnectionAsync();
            Console.WriteLine("✓ Python connected! Streaming JSON events...\n");

            using var writer = new StreamWriter(pipeServer) { AutoFlush = true };
            _ = Task.Run(() => AsyncPipeWriter(writer)); // fire-and-forget

            // Enable kernel providers
            var keywords = KernelTraceEventParser.Keywords.Process |
                           KernelTraceEventParser.Keywords.NetworkTCPIP |
                           KernelTraceEventParser.Keywords.FileIOInit |
                           KernelTraceEventParser.Keywords.ImageLoad |
                           KernelTraceEventParser.Keywords.Registry;

            session.EnableKernelProvider(keywords);

            // Process events
            session.Source.Kernel.ProcessStart += data => EventQueue.Add(CreateProcessEvent("ProcessStart", data));
            session.Source.Kernel.ProcessStop += data => EventQueue.Add(CreateProcessEvent("ProcessExit", data));

            // Network events
            session.Source.Kernel.TcpIpConnect += data => EventQueue.Add(new
            {
                EventType = "NetworkConnect",
                Timestamp = data.TimeStamp.ToString("o"),
                PID = data.ProcessID,
                ParentPID = 0,
                Name = data.ProcessName,
                DestIP = data.daddr.ToString(),
                DestPort = data.dport,
                RiskScore = 1
            });

            // File events
            session.Source.Kernel.FileIOCreate += data => EventQueue.Add(new
            {
                EventType = "FileCreate",
                Timestamp = data.TimeStamp.ToString("o"),
                PID = data.ProcessID,
                ParentPID = 0,
                Name = data.ProcessName,
                FileName = data.FileName,
                RiskScore = 1
            });

            // Registry events
            session.Source.Kernel.RegistryCreate += data => EventQueue.Add(new
            {
                EventType = "RegistryCreate",
                Timestamp = data.TimeStamp.ToString("o"),
                PID = data.ProcessID,
                ParentPID = 0,
                Name = data.ProcessName,
                Key = data.KeyName,
                RiskScore = 1
            });
            session.Source.Kernel.RegistrySetValue += data => EventQueue.Add(new
            {
                EventType = "RegistrySetValue",
                Timestamp = data.TimeStamp.ToString("o"),
                PID = data.ProcessID,
                ParentPID = 0,
                Name = data.ProcessName,
                Key = data.KeyName,
                Value = data.ValueName,
                RiskScore = 1
            });

            // DLL/Image load
            session.Source.Kernel.ImageLoad += data => EventQueue.Add(new
            {
                EventType = "ImageLoad",
                Timestamp = data.TimeStamp.ToString("o"),
                PID = data.ProcessID,
                ParentPID = 0,
                Name = data.ProcessName,
                FileName = data.FileName,
                RiskScore = 1
            });

            Console.WriteLine("Monitoring telemetry... (Press Ctrl+C to stop)\n");
            session.Source.Process();
        }
        catch (Exception ex)
        {
            Console.WriteLine($"\n❌ Error: {ex.Message}");
        }
    }

    static object CreateProcessEvent(string type, ProcessTraceData data)
    {
        int risk = 0;
        string cmd = data.CommandLine?.ToLower() ?? "";
        if (cmd.Contains("-hidden") || cmd.Contains("-windowstyle hidden")) risk += 1;
        if (cmd.Contains("-enc") || cmd.Contains("encodedcommand")) risk += 2;

        return new
        {
            EventType = type,
            Timestamp = data.TimeStamp.ToString("o"),
            PID = data.ProcessID,
            ParentPID = data.ParentID,
            Name = data.ProcessName,
            CommandLine = data.CommandLine,
            RiskScore = risk
        };
    }

    static async Task AsyncPipeWriter(StreamWriter writer)
    {
        var batch = new System.Collections.Generic.List<object>();
        while (true)
        {
            if (EventQueue.TryTake(out var evt, 100))
            {
                batch.Add(evt);
            }

            if (batch.Count >= 10 || (batch.Count > 0 && EventQueue.Count == 0))
            {
                try
                {
                    string jsonBatch = JsonSerializer.Serialize(batch);
                    await writer.WriteLineAsync(jsonBatch);
                    batch.Clear();
                }
                catch { batch.Clear(); } // broken pipe
            }
        }
    }
}