using p2p_analytics;

string logs_dir = Path.Combine(Environment.CurrentDirectory, "experiment_logs");
string output_dir = Path.Combine(Environment.CurrentDirectory, "results");
int overhead_mb = 2;

for (int i = 0; i < args.Length; i++)
{
    if (args[i] == "--logs" && i + 1 < args.Length)
    {
        logs_dir = args[++i];
    }
    else if (args[i] == "--out" && i + 1 < args.Length)
    {
        output_dir = args[++i];
    }
    else if (args[i] == "--mb" && i + 1 < args.Length && int.TryParse(args[i + 1], out int parsed_mb))
    {
        overhead_mb = parsed_mb;
        i++;
    }
}

Directory.CreateDirectory(output_dir);

Console.WriteLine("[1/4] Benchmark Proof-of-Work (8..20 bitow)...");
var pow_points = benchmark_runner.run_pow_benchmark();
chart_exporter.export_pow_chart(pow_points, Path.Combine(output_dir, "01_pow_cost.png"));

Console.WriteLine($"[2/4] Benchmark narzutu wydajnosciowego (plik {overhead_mb} MB)...");
var overhead_points = await benchmark_runner.run_overhead_benchmark_async(overhead_mb);
chart_exporter.export_overhead_chart(overhead_points, Path.Combine(output_dir, "02_security_overhead.png"), overhead_mb);

Console.WriteLine("[3/4] Symulacja izolacji agresorow (10% / 20% / 30%)...");
var isolation_results = await benchmark_runner.run_isolation_scenarios_async();
chart_exporter.export_isolation_chart(isolation_results, Path.Combine(output_dir, "03_isolation_by_attacker_ratio.png"));

Console.WriteLine($"[4/4] Analiza logow CSV z klastra Docker ({logs_dir})...");
var docker_stats = docker_log_analyzer.analyze(logs_dir);
if (docker_stats.has_data)
{
    chart_exporter.export_docker_events_chart(docker_stats, Path.Combine(output_dir, "04_docker_cluster_events.png"));
}
else
{
    Console.WriteLine("UWAGA: Brak plikow CSV w experiment_logs/ — pominieto wykres 04_docker_cluster_events.png.");
}

string report_path = Path.Combine(output_dir, "summary_report.md");
chart_exporter.export_markdown_report(report_path, pow_points, overhead_points, isolation_results, docker_stats, overhead_mb);
chart_exporter.export_metrics_csv(Path.Combine(output_dir, "benchmark_metrics.csv"), pow_points, isolation_results);

Console.WriteLine();
Console.WriteLine("=== ZAKONCZONO ANALITYKE ===");
Console.WriteLine($"Wyniki zapisano w: {output_dir}");
Console.WriteLine(File.ReadAllText(report_path));