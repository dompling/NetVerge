using System;
using System.Diagnostics;
using System.IO;
using System.Text.Json;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

internal static class Program
{
    [STAThread]
    static int Main()
    {
        if (Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") != "github-hosted")
            throw new InvalidOperationException("Requires a fresh GitHub-hosted runner.");
        var root = Path.Combine(Environment.GetEnvironmentVariable("RUNNER_TEMP"), "nv-history");
        var profile = Path.Combine(root, "data");
        var configured = Environment.GetEnvironmentVariable("WEBVIEW2_USER_DATA_FOLDER");
        if (Directory.Exists(profile) || configured == null ||
            !Path.GetFullPath(configured).Equals(profile, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Requires a fresh disposable WebView2 profile.");

        using var host = new Form();
        using var view = new WebView2 { Dock = DockStyle.Fill };
        host.Controls.Add(view);
        Process browser = null;
        var success = false;
        host.Shown += async (_, _) =>
        {
            try
            {
                var env = await CoreWebView2Environment.CreateAsync(null, profile);
                await view.EnsureCoreWebView2Async(env);
                var web = view.CoreWebView2;
                browser = Process.GetProcessById((int)web.BrowserProcessId);
                // Only this helper maps the origin. The installed app loads its own embedded assets.
                web.SetVirtualHostNameToFolderMapping("tauri.localhost", Path.Combine(root, "site"),
                    CoreWebView2HostResourceAccessKind.Deny);
                var loaded = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                web.NavigationCompleted += (_, e) => loaded.TrySetResult(e.IsSuccess);
                web.Navigate("http://tauri.localhost/index.html");
                if (!await loaded.Task.WaitAsync(TimeSpan.FromSeconds(30)))
                    throw new InvalidOperationException("Local review writer did not load.");
                var result = await web.ExecuteScriptAsync("window.savedReceipt");
                using var json = JsonDocument.Parse(result);
                if (json.RootElement.ValueKind != JsonValueKind.Object ||
                    json.RootElement.GetProperty("version").GetString() != "8.8.37")
                    throw new InvalidOperationException("Failed to save and reread a review using product code.");
                File.WriteAllText(Path.Combine(root, "receipt.json"), result);
                await Task.Delay(1500);
                success = true;
            }
            catch (Exception e)
            {
                Console.Error.WriteLine(e);
            }
            finally
            {
                host.Close();
            }
        };
        Application.Run(host);
        view.Dispose();
        if (!success || browser == null || !browser.WaitForExit(20000)) return 1;
        Console.WriteLine("PASS: product saveReviewRecord persisted a synthetic comparison in an isolated WebView2 profile; writer exited.");
        return 0;
    }
}
