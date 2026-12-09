using System.Globalization;
using System.Text;
using ScottPlot;

namespace p2p_analytics;

public static class chart_exporter
{
    private static void save_png(Plot plt, string output_path)
    {
        plt.Font.Automatic();
        plt.SavePng(output_path, 1200, 700);
    }

    public static void export_pow_chart(IReadOnlyList<pow_benchmark_point> points, string output_path)
    {
        var plt = new Plot();

        double[] xs = points.Select(p => (double)p.difficulty_bits).ToArray();
        double[] ys = points.Select(p => Math.Max(0.01, p.avg_ms)).ToArray();

        var scatter = plt.Add.Scatter(xs, ys);
        scatter.LineWidth = 2.5f;
        scatter.MarkerSize = 8;
        scatter.Color = Colors.SteelBlue;

        plt.Axes.Bottom.TickGenerator = new ScottPlot.TickGenerators.NumericManual(
            xs,
            xs.Select(x => x.ToString("F0", CultureInfo.InvariantCulture)).ToArray()
        );

        plt.Title("Koszt obliczeniowy zagadki Proof-of-Work (SHA-256)");
        plt.XLabel("Trudność d [liczba wiodących bitów zerowych]");
        plt.YLabel("Średni czas rozwiązania [ms]");
        plt.Axes.Margins(bottom: 0.05, top: 0.15);

        save_png(plt, output_path);
    }

    public static void export_isolation_chart(IReadOnlyList<isolation_scenario_result> scenarios, string output_path)
    {
        var plt = new Plot();

        var avg_bars = new List<Bar>();
        var max_bars = new List<Bar>();
        var ticks = new List<Tick>();

        for (int i = 0; i < scenarios.Count; i++)
        {
            var s = scenarios[i];
            double center = i * 3.0;

            avg_bars.Add(new Bar
            {
                Position = center - 0.45,
                Value = s.avg_isolation_ms,
                FillColor = Colors.SteelBlue,
                Size = 0.8,
                Label = $"{s.avg_isolation_ms:F0} ms"
            });

            max_bars.Add(new Bar
            {
                Position = center + 0.45,
                Value = s.max_isolation_ms,
                FillColor = Colors.Crimson,
                Size = 0.8,
                Label = $"{s.max_isolation_ms:F0} ms"
            });

            ticks.Add(new Tick(center, $"{s.attacker_percent}% agresorów\n({s.attacker_count}/{s.total_nodes} węzłów)"));
        }

        var b1 = plt.Add.Bars(avg_bars);
        b1.LegendText = "Średni czas izolacji [ms]";

        var b2 = plt.Add.Bars(max_bars);
        b2.LegendText = "Czas pełnej izolacji sieci [ms]";

        plt.Axes.Bottom.TickGenerator = new ScottPlot.TickGenerators.NumericManual(ticks.ToArray());
        plt.Axes.Margins(bottom: 0, top: 0.2);
        plt.ShowLegend(Alignment.UpperLeft);

        plt.Title("Czas izolacji złośliwych węzłów w zależności od udziału agresorów");
        plt.XLabel("Scenariusz ataku");
        plt.YLabel("Czas od publikacji ataku do bana [ms]");

        save_png(plt, output_path);
    }

    public static void export_overhead_chart(IReadOnlyList<overhead_benchmark_point> stages, string output_path, int file_size_mb)
    {
        var plt = new Plot();

        Color[] palette = [Colors.SlateGray, Colors.SteelBlue, Colors.DarkOrange, Colors.MediumPurple, Colors.SeaGreen];
        var bars = new List<Bar>();
        var ticks = new List<Tick>();

        for (int i = 0; i < stages.Count; i++)
        {
            bars.Add(new Bar
            {
                Position = i,
                Value = stages[i].time_ms,
                FillColor = palette[i % palette.Length],
                Label = $"{stages[i].time_ms:F2} ms"
            });

            ticks.Add(new Tick(i, stages[i].stage_name));
        }

        plt.Add.Bars(bars);
        plt.Axes.Bottom.TickGenerator = new ScottPlot.TickGenerators.NumericManual(ticks.ToArray());
        plt.Axes.Margins(bottom: 0, top: 0.2);

        plt.Title($"Narzut czasowy etapów ochrony Zero Trust (plik {file_size_mb} MB)");
        plt.XLabel("Etap przetwarzania");
        plt.YLabel("Średni czas [ms]");

        save_png(plt, output_path);
    }

    public static void export_docker_events_chart(docker_analysis_result docker_stats, string output_path)
    {
        var plt = new Plot();

        Color[] palette = [Colors.Crimson, Colors.DarkOrange, Colors.SteelBlue, Colors.SeaGreen];
        var bars = new List<Bar>();
        var ticks = new List<Tick>();

        int i = 0;
        foreach (var (label, count) in docker_stats.event_counts)
        {
            bars.Add(new Bar
            {
                Position = i,
                Value = count,
                FillColor = palette[i % palette.Length],
                Label = count.ToString(CultureInfo.InvariantCulture)
            });

            ticks.Add(new Tick(i, label));
            i++;
        }

        plt.Add.Bars(bars);
        plt.Axes.Bottom.TickGenerator = new ScottPlot.TickGenerators.NumericManual(ticks.ToArray());
        plt.Axes.Margins(bottom: 0, top: 0.2);

        plt.Title($"Zdarzenia bezpieczeństwa w klastrze Docker ({docker_stats.total_nodes} węzłów + ClamAV)");
        plt.XLabel("Kategoria zdarzenia");
        plt.YLabel("Liczba zarejestrowanych zdarzeń");

        save_png(plt, output_path);
    }

    public static void export_markdown_report(
        string output_path,
        IReadOnlyList<pow_benchmark_point> pow_points,
        IReadOnlyList<overhead_benchmark_point> overhead_points,
        IReadOnlyList<isolation_scenario_result> isolation_results,
        docker_analysis_result docker_stats,
        int overhead_file_mb)
    {
        var sb = new StringBuilder();
        sb.AppendLine("# Raport wyników eksperymentalnych P2P Zero Trust");
        sb.AppendLine();

        sb.AppendLine("## 1. Koszt zagadki Proof-of-Work (SHA-256)");
        sb.AppendLine("| Trudność [bity] | Średnia liczba prób | Średni czas [ms] |");
        sb.AppendLine("| :---: | :---: | :---: |");
        foreach (var p in pow_points)
        {
            sb.AppendLine($"| {p.difficulty_bits} | {p.avg_attempts:F0} | {p.avg_ms:F2} |");
        }
        sb.AppendLine();

        sb.AppendLine($"## 2. Narzut wydajnościowy warstw ochrony (plik {overhead_file_mb} MB)");
        sb.AppendLine("| Etap | Średni czas [ms] |");
        sb.AppendLine("| :--- | :---: |");
        foreach (var o in overhead_points)
        {
            sb.AppendLine($"| {o.stage_name.Replace("\n", " ")} | {o.time_ms:F2} |");
        }
        sb.AppendLine();

        sb.AppendLine("## 3. Izolacja agresorów (scenariusze 10% / 20% / 30%)");
        sb.AppendLine("| Udział agresorów | Agresorzy / Wszystkie | Średni czas izolacji [ms] | Pełna izolacja [ms] | Skuteczność izolacji [%] | Blokady przed pobraniem [%] | Fałszywe bany |");
        sb.AppendLine("| :---: | :---: | :---: | :---: | :---: | :---: | :---: |");
        foreach (var s in isolation_results)
        {
            sb.AppendLine($"| {s.attacker_percent}% | {s.attacker_count}/{s.total_nodes} | {s.avg_isolation_ms:F1} | {s.max_isolation_ms:F1} | {s.isolation_rate_pct:F1}% | {s.pre_download_block_pct:F1}% | {s.false_positives} |");
        }
        sb.AppendLine();

        sb.AppendLine("## 4. Analiza logów z klastra Docker + ClamAV");
        if (docker_stats.has_data)
        {
            sb.AppendLine($"- Liczba węzłów: **{docker_stats.total_nodes}** (uczciwe: {docker_stats.honest_nodes}, agresorzy: {docker_stats.malicious_nodes})");
            sb.AppendLine($"- Średni czas PoW (12 bitów) przy starcie kontenera: **{docker_stats.avg_pow_ms:F2} ms**");
            sb.AppendLine($"- Wykrycia lokalne (ClamAV / MagicBytes): **{docker_stats.malware_detected_count}**");
            sb.AppendLine($"- Odebrane alerty `MALWARE_ALERT`: **{docker_stats.alerts_received_count}**");
            sb.AppendLine($"- Blokady przed pobraniem (czarna lista): **{docker_stats.blacklist_blocks_count}**");
            sb.AppendLine($"- Łączna liczba banów `PEER_BANNED`: **{docker_stats.ban_events_count}**");
            sb.AppendLine();
            sb.AppendLine("| Agresor | Pierwszy ban [ms] | Pełna izolacja [ms] | Liczba banujących węzłów |");
            sb.AppendLine("| :--- | :---: | :---: | :---: |");
            foreach (var a in docker_stats.attackers)
            {
                sb.AppendLine($"| {a.node_name} | {a.first_ban_ms:F0} | {a.full_isolation_ms:F0} | {a.banned_by_count} |");
            }
        }
        else
        {
            sb.AppendLine("Brak plików CSV w katalogu `experiment_logs/`.");
        }

        File.WriteAllText(output_path, sb.ToString(), new UTF8Encoding(false));
    }

    public static void export_metrics_csv(
        string output_path,
        IReadOnlyList<pow_benchmark_point> pow_points,
        IReadOnlyList<isolation_scenario_result> isolation_results)
    {
        var sb = new StringBuilder();
        sb.AppendLine("category,parameter,metric_1,metric_2,metric_3");

        foreach (var p in pow_points)
        {
            sb.AppendLine(string.Join(",",
                "POW",
                p.difficulty_bits.ToString(CultureInfo.InvariantCulture),
                p.avg_ms.ToString("F3", CultureInfo.InvariantCulture),
                p.avg_attempts.ToString("F1", CultureInfo.InvariantCulture),
                "0"));
        }

        foreach (var s in isolation_results)
        {
            sb.AppendLine(string.Join(",",
                "ISOLATION",
                s.attacker_percent.ToString(CultureInfo.InvariantCulture),
                s.avg_isolation_ms.ToString("F2", CultureInfo.InvariantCulture),
                s.isolation_rate_pct.ToString("F2", CultureInfo.InvariantCulture),
                s.pre_download_block_pct.ToString("F2", CultureInfo.InvariantCulture)));
        }

        File.WriteAllText(output_path, sb.ToString(), new UTF8Encoding(false));
    }
}