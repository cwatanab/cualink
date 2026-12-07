using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Threading;

namespace CuaLink.Tests
{
    internal static class Program
    {
        private static int Main(string[] args)
        {
            // Helper child mode for ProcessJobTracker termination tests.
            if (args != null && args.Length > 0 && args[0] == "--sleep-child")
            {
                Thread.Sleep(30000);
                return 0;
            }

            string filter = (args != null && args.Length > 0) ? args[0] : null;

            var tests = new List<TestCase>();
            tests.AddRange(ConfigAndUtilTests.GetTests());
            tests.AddRange(HostAndCliTests.GetTests());
            tests.AddRange(TunnelTests.GetTests());
            tests.AddRange(DebugModeTests.GetTests());
            tests.AddRange(BootstrapTests.GetTests());

            if (!string.IsNullOrWhiteSpace(filter))
            {
                tests = tests
                    .Where(t => t.Name.IndexOf(filter, StringComparison.OrdinalIgnoreCase) >= 0)
                    .ToList();
                if (tests.Count == 0)
                {
                    Console.Error.WriteLine("No tests matched filter: " + filter);
                    return 1;
                }
            }

            int passed = 0;
            int failed = 0;
            var totalSw = Stopwatch.StartNew();

            foreach (var t in tests)
            {
                var sw = Stopwatch.StartNew();
                try
                {
                    var runTask = t.Run();
                    if (!runTask.Wait(TimeSpan.FromSeconds(15)))
                        throw new TimeoutException("Test timed out after 15s");
                    sw.Stop();
                    passed++;
                    Console.WriteLine("[PASS] " + t.Name + " (" + sw.ElapsedMilliseconds + "ms)");
                }
                catch (Exception ex)
                {
                    sw.Stop();
                    failed++;
                    var inner = ex is AggregateException ae && ae.InnerExceptions.Count == 1 ? ae.InnerExceptions[0] : ex;
                    Console.Error.WriteLine("[FAIL] " + t.Name + " (" + sw.ElapsedMilliseconds + "ms): " + inner.GetType().Name + " - " + inner.Message);
                    Console.Error.WriteLine(inner.StackTrace);
                }
            }

            totalSw.Stop();
            Console.WriteLine("Result: " + passed + " passed, " + failed + " failed (total " + tests.Count + ", " + totalSw.ElapsedMilliseconds + "ms)");
            return failed == 0 ? 0 : 1;
        }
    }
}
